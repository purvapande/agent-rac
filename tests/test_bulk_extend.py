"""D-149 plan 4 — the served store keeps pass-6 materialisation viable.

``KgRdfStore._extend`` picks its write path by asking whether the store offers a
bulk loader. Without one on ``HttpSparqlStore`` the fallback is a POST per quad,
and an RDF-mode graph is tens of thousands of quads — the move to a served store
would have been a performance regression rather than a fix.

Both backends run the same assertions, as ``test_sparql_store_parity.py`` does,
because "the bulk path and the single path agree" is the property that matters.
"""

from __future__ import annotations

import os
import uuid

import pyoxigraph
import pytest

_URL = os.environ.get("KG_GRAPH_STORE_URL") or os.environ.get("PERMISSION_STORE_URL") or ""
_SKIP = (
    "No SPARQL server reachable. The http param did NOT run — a skipped run here "
    "must never be mistaken for a passing one. Run: docker compose run --rm "
    "--no-deps -w /app api python -m pytest tests/permissions/test_bulk_extend.py -q"
)


@pytest.fixture(params=["embedded", "http"])
def store(request):
    if request.param == "embedded":
        yield pyoxigraph.Store()
        return
    if not _URL:
        pytest.skip(_SKIP)
    from src.agent_framework.rdf.sparql_store import HttpSparqlStore

    served = HttpSparqlStore(_URL)
    graph = f"http://graph-weaver.io/kg/graph/{uuid.uuid4()}"
    request.node.graph_iri = graph
    try:
        yield served
    finally:
        served.update(f"DROP SILENT GRAPH <{graph}>")


def _graph_for(request, store) -> str:
    return getattr(request.node, "graph_iri", f"http://graph-weaver.io/kg/graph/{uuid.uuid4()}")


def _quads(graph: str, n: int) -> list[pyoxigraph.Quad]:
    return [
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(f"http://graph-weaver.io/kg/node/{i}"),
            pyoxigraph.NamedNode("http://www.w3.org/2000/01/rdf-schema#label"),
            pyoxigraph.Literal(f"node {i} — with an apostrophe ' and a backslash \\"),
            pyoxigraph.NamedNode(graph),
        )
        for i in range(n)
    ]


def test_bulk_extend_writes_every_quad(request, store) -> None:
    """More than one batch, so the chunking is actually exercised."""
    graph = _graph_for(request, store)
    quads = _quads(graph, 1200)  # > _BULK_BATCH (500) — three round trips
    store.bulk_extend(quads)

    found = len(list(store.quads_for_pattern(None, None, None, pyoxigraph.NamedNode(graph))))
    assert found == 1200, f"bulk_extend wrote {found} of 1200 quads"


def test_bulk_extend_agrees_with_add(request, store) -> None:
    """The bulk path must not escape differently from the single path.

    D-120's lesson: hand-rolled escaping in a second writer is how one path
    starts corrupting literals the other handles. The label carries a quote and
    a backslash for exactly that reason.
    """
    graph = _graph_for(request, store)
    bulk, single = _quads(graph, 3), _quads(graph, 3)

    store.bulk_extend(bulk)
    via_bulk = {str(q) for q in store.quads_for_pattern(None, None, None, pyoxigraph.NamedNode(graph))}
    for quad in bulk:
        store.remove(quad)
    for quad in single:
        store.add(quad)
    via_add = {str(q) for q in store.quads_for_pattern(None, None, None, pyoxigraph.NamedNode(graph))}

    assert via_bulk == via_add


def test_bulk_extend_handles_several_graphs(request, store) -> None:
    """Quads are grouped per graph, so one call may span buckets."""
    base = _graph_for(request, store)
    a, b = f"{base}/a", f"{base}/b"
    store.bulk_extend(_quads(a, 2) + _quads(b, 3))

    assert len(list(store.quads_for_pattern(None, None, None, pyoxigraph.NamedNode(a)))) == 2
    assert len(list(store.quads_for_pattern(None, None, None, pyoxigraph.NamedNode(b)))) == 3
    store.update(f"DROP SILENT GRAPH <{a}>")
    store.update(f"DROP SILENT GRAPH <{b}>")
