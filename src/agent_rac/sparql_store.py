"""D-149 — the permission store's five methods, over SPARQL 1.1 HTTP.

``PermissionGraph`` and everything under ``permissions/`` touch a store through
exactly five methods — ``query``, ``add``, ``remove``, ``quads_for_pattern``,
``update``. ``HttpSparqlStore`` implements those against an Oxigraph server so
the permission graph can stop being an embedded RocksDB directory that only one
process at a time may open.

``pyoxigraph.NamedNode`` / ``Quad`` / ``Literal`` are pure value objects with no
I/O and are unchanged. Only the STORE is swapped, and the swap is only safe if
callers cannot tell — hence ``tests/permissions/test_sparql_store_parity.py``,
which runs one set of assertions against both backends.

Two shapes carry that burden:

* An ASK returns ``QueryBoolean`` on pyoxigraph 0.5.6 — not a ``bool``, with no
  ``.value`` attribute, and ``__bool__`` correct in both directions.
  ``invariants.sparql_ask_bool`` reads ``.value`` first and falls through to
  ``bool(result)``, so ``HttpQueryBoolean`` deliberately exposes neither
  ``.value`` nor ``__iter__``.
* A SELECT row answers ``row["var"]`` with a pyoxigraph term, and ``None`` for
  an unbound OPTIONAL or a name that is not in the projection — which is what
  ``graph._optional_term`` is written against. ``row[variable]`` with a
  ``pyoxigraph.Variable`` (what ``QuerySolutions.variables`` yields, and what
  ``KgGraphStore.select_sparql`` indexes with) must resolve the same way, not
  silently miss and return ``None`` for every binding — ``HttpQuerySolution``
  unwraps ``Variable.value`` before the lookup so a caller iterating
  ``solutions.variables`` cannot tell which backend answered.

Terms are serialised into SPARQL through pyoxigraph's own N-Triples ``str()``,
never f-string concatenation. That is D-120's lesson arriving in a new place:
the AGE writer shipped for its whole life with SQL-style ``''`` doubling that
broke on the first apostrophe. Escaping is not something to re-derive.

**No fail-soft (D-149).** Every non-2xx and every transport error raises. There
is deliberately no ``except`` that returns an empty result or ``False``: in this
adapter a swallowed error denies every access check, and a customer cannot tell
a denial from their data having been deleted.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from typing import Any, Protocol, runtime_checkable

import httpx
import pyoxigraph

_RESULTS_JSON = "application/sparql-results+json"
_BODY_SNIPPET = 500


class SparqlStoreError(RuntimeError):
    """The SPARQL endpoint did not answer successfully.

    Raised, never swallowed — see the module docstring on fail-soft.
    """


@runtime_checkable
class SparqlStore(Protocol):
    """The five methods the permissions code actually uses.

    Both ``pyoxigraph.Store`` and ``HttpSparqlStore`` satisfy this.
    """

    def query(self, query: str) -> Any: ...

    def update(self, update: str) -> None: ...

    def add(self, quad: pyoxigraph.Quad) -> None: ...

    def remove(self, quad: pyoxigraph.Quad) -> None: ...

    def quads_for_pattern(
        self,
        subject: Any = None,
        predicate: Any = None,
        object: Any = None,
        graph_name: Any = None,
    ) -> Iterator[pyoxigraph.Quad]: ...


# ── Result shapes ──────────────────────────────────────────────────────────


class HttpQueryBoolean:
    """An ASK answer that behaves like ``pyoxigraph.QueryBoolean``.

    No ``.value`` and no ``__iter__``, on purpose: ``sparql_ask_bool`` branches
    on both, and the served store must take the same branch as the embedded one.
    """

    __slots__ = ("_value",)

    def __init__(self, value: bool) -> None:
        self._value = value

    def __bool__(self) -> bool:
        return self._value

    def __repr__(self) -> str:
        return f"<HttpQueryBoolean {self._value}>"


class HttpQuerySolution:
    """One SELECT row: ``row["var"]`` → term, or ``None`` when unbound."""

    __slots__ = ("_terms", "_variables")

    def __init__(self, variables: list[str], terms: dict[str, Any]) -> None:
        self._variables = variables
        self._terms = terms

    def __getitem__(self, key: str | int | pyoxigraph.Variable) -> Any:
        if isinstance(key, int):
            if 0 <= key < len(self._variables):
                return self._terms.get(self._variables[key])
            return None
        if isinstance(key, pyoxigraph.Variable):
            key = key.value
        return self._terms.get(key)

    def __len__(self) -> int:
        return len(self._variables)

    def __iter__(self) -> Iterator[Any]:
        return (self._terms.get(name) for name in self._variables)

    def __repr__(self) -> str:
        bound = " ".join(f"{n}={self._terms[n]!r}" for n in self._variables if n in self._terms)
        return f"<HttpQuerySolution {bound}>"


class HttpQuerySolutions:
    """The SELECT result set, iterable once like pyoxigraph's."""

    __slots__ = ("_rows", "variables")

    def __init__(self, variables: list[str], rows: list[HttpQuerySolution]) -> None:
        self.variables = [pyoxigraph.Variable(name) for name in variables]
        self._rows = rows

    def __iter__(self) -> Iterator[HttpQuerySolution]:
        return iter(self._rows)

    def __len__(self) -> int:
        return len(self._rows)


# ── Term (de)serialisation ─────────────────────────────────────────────────


def _term_from_json(binding: dict[str, Any]) -> Any:
    kind = binding["type"]
    value = binding["value"]
    if kind == "uri":
        return pyoxigraph.NamedNode(value)
    if kind in ("literal", "typed-literal"):
        language = binding.get("xml:lang")
        if language:
            return pyoxigraph.Literal(value, language=language)
        datatype = binding.get("datatype")
        if datatype:
            return pyoxigraph.Literal(value, datatype=pyoxigraph.NamedNode(datatype))
        return pyoxigraph.Literal(value)
    if kind == "bnode":
        return pyoxigraph.BlankNode(value)
    msg = f"Unsupported SPARQL JSON term type: {kind!r}"
    raise SparqlStoreError(msg)


def _graph_from(term: Any) -> Any:
    """An unbound ``?g`` in the UNION's default-graph branch means DEFAULT."""
    return pyoxigraph.DefaultGraph() if term is None else term


#: Quads per ``INSERT DATA`` round trip in :meth:`HttpSparqlStore.bulk_extend`.
#: Matches the batch size ``scripts/migrate_permission_store.py`` uses, so the
#: two bulk writers behave the same against one server.
_BULK_BATCH = 500


def _in_graph(graph_name: Any, triple: str) -> str:
    """Wrap a triple pattern in its graph, or leave it in the default graph."""
    if graph_name is None or isinstance(graph_name, pyoxigraph.DefaultGraph):
        return f"{{ {triple} }}"
    return f"{{ GRAPH {graph_name} {{ {triple} }} }}"


# ── The store ──────────────────────────────────────────────────────────────


class HttpSparqlStore:
    """``pyoxigraph.Store``'s five methods, against a SPARQL 1.1 HTTP endpoint."""

    def __init__(self, base_url: str, *, timeout: float = 30.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._client: httpx.Client | None = None
        self._client_pid: int | None = None

    @property
    def base_url(self) -> str:
        return self._base_url

    def __repr__(self) -> str:
        return f"<HttpSparqlStore {self._base_url}>"

    def _http(self) -> httpx.Client:
        """A pooled client, re-created after a fork.

        Celery's worker is prefork; a connection pool inherited across ``fork``
        hands two processes the same socket.
        """
        pid = os.getpid()
        if self._client is None or self._client_pid != pid:
            self._client = httpx.Client(timeout=self._timeout)
            self._client_pid = pid
        return self._client

    def _post(self, path: str, body: str, content_type: str, accept: str | None) -> httpx.Response:
        headers = {"Content-Type": content_type}
        if accept:
            headers["Accept"] = accept
        response = self._http().post(
            f"{self._base_url}{path}", content=body.encode("utf-8"), headers=headers
        )
        if not response.is_success:
            msg = (
                f"SPARQL {path} returned HTTP {response.status_code}: "
                f"{response.text[:_BODY_SNIPPET]}"
            )
            raise SparqlStoreError(msg)
        return response

    # ── The five methods ───────────────────────────────────────────────────

    def query(self, query: str) -> Any:
        """ASK → ``HttpQueryBoolean``; SELECT → ``HttpQuerySolutions``."""
        response = self._post("/query", query, "application/sparql-query", _RESULTS_JSON)
        payload = response.json()
        if "boolean" in payload:
            return HttpQueryBoolean(bool(payload["boolean"]))
        if "results" in payload:
            variables = list(payload.get("head", {}).get("vars", []))
            rows = [
                HttpQuerySolution(
                    variables,
                    {name: _term_from_json(term) for name, term in binding.items()},
                )
                for binding in payload["results"]["bindings"]
            ]
            return HttpQuerySolutions(variables, rows)
        msg = f"Unrecognised SPARQL results payload: {response.text[:_BODY_SNIPPET]}"
        raise SparqlStoreError(msg)

    def update(self, update: str) -> None:
        self._post("/update", update, "application/sparql-update", None)

    def add(self, quad: pyoxigraph.Quad) -> None:
        triple = f"{quad.subject} {quad.predicate} {quad.object} ."
        self.update(f"INSERT DATA {_in_graph(quad.graph_name, triple)}")

    def remove(self, quad: pyoxigraph.Quad) -> None:
        """Delete one quad. Absent is a no-op — SPARQL ``DELETE DATA`` says so."""
        triple = f"{quad.subject} {quad.predicate} {quad.object} ."
        self.update(f"DELETE DATA {_in_graph(quad.graph_name, triple)}")

    def bulk_extend(self, quads: Iterable[pyoxigraph.Quad]) -> None:
        """Insert many quads in batched ``INSERT DATA`` round trips.

        Named to match ``pyoxigraph.Store.bulk_extend`` on purpose:
        ``KgRdfStore._extend`` picks its write path by asking whether the store
        offers a bulk loader, so supplying one here is what keeps pass-6
        materialisation from issuing a POST per triple. A large RDF-mode graph
        is tens of thousands of quads; one round trip each would make the move
        to a served store a performance regression rather than a fix.

        Batched rather than one statement because a single ``INSERT DATA`` of
        every quad would be an unbounded request body. Quads are grouped by
        graph so each statement carries one ``GRAPH`` block.
        """
        by_graph: dict[Any, list[str]] = {}
        for quad in quads:
            triple = f"{quad.subject} {quad.predicate} {quad.object} ."
            by_graph.setdefault(quad.graph_name, []).append(triple)

        for graph_name, triples in by_graph.items():
            for start in range(0, len(triples), _BULK_BATCH):
                block = "\n".join(triples[start : start + _BULK_BATCH])
                self.update(f"INSERT DATA {_in_graph(graph_name, block)}")

    def extend(self, quads: Iterable[pyoxigraph.Quad]) -> None:
        """Insert an iterable of quads (parity with ``pyoxigraph.Store.extend``)."""
        self.bulk_extend(quads)

    def __contains__(self, quad: object) -> bool:
        """Check whether *quad* is present in the remote store via SPARQL ASK."""
        if not isinstance(quad, pyoxigraph.Quad):
            return False
        triple = f"{quad.subject} {quad.predicate} {quad.object} ."
        return bool(self.query(f"ASK WHERE {_in_graph(quad.graph_name, triple)}"))

    def quads_for_pattern(
        self,
        subject: Any = None,
        predicate: Any = None,
        object: Any = None,
        graph_name: Any = None,
    ) -> Iterator[pyoxigraph.Quad]:
        """Bound positions are inlined as terms, unbound ones become variables.

        Materialised before returning: callers iterate the result while calling
        ``remove`` on each quad, which would otherwise mutate under the cursor.
        """
        if subject is not None and not isinstance(subject, (pyoxigraph.NamedNode, pyoxigraph.BlankNode)):
            raise TypeError(f"subject must be a pyoxigraph NamedNode or BlankNode, got {type(subject).__name__}")
        if predicate is not None and not isinstance(predicate, pyoxigraph.NamedNode):
            raise TypeError(f"predicate must be a pyoxigraph NamedNode, got {type(predicate).__name__}")
        if object is not None and not isinstance(
            object, (pyoxigraph.NamedNode, pyoxigraph.BlankNode, pyoxigraph.Literal)
        ):
            raise TypeError(f"object must be a pyoxigraph RDF term, got {type(object).__name__}")
        if graph_name is not None and not isinstance(
            graph_name, (pyoxigraph.NamedNode, pyoxigraph.BlankNode, pyoxigraph.DefaultGraph)
        ):
            raise TypeError(f"graph_name must be a pyoxigraph graph term, got {type(graph_name).__name__}")

        s = str(subject) if subject is not None else "?s"
        p = str(predicate) if predicate is not None else "?p"
        o = str(object) if object is not None else "?o"
        triple = f"{s} {p} {o}"

        if graph_name is None:
            # Unbound graph means EVERY graph, default included — pyoxigraph's
            # semantics, and a bare `GRAPH ?g` never matches the default one.
            where = f"{{ {{ GRAPH ?g {{ {triple} }} }} UNION {{ {triple} }} }}"
        elif isinstance(graph_name, pyoxigraph.DefaultGraph):
            where = f"{{ {triple} }}"
        else:
            where = f"{{ GRAPH {graph_name} {{ {triple} }} }}"

        rows = self.query(f"SELECT ?s ?p ?o ?g WHERE {where}")
        return iter(
            [
                pyoxigraph.Quad(
                    subject if subject is not None else row["s"],
                    predicate if predicate is not None else row["p"],
                    object if object is not None else row["o"],
                    graph_name if graph_name is not None else _graph_from(row["g"]),
                )
                for row in rows
            ]
        )
