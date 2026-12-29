"""Multi-tenant named-graph isolation for shared Oxigraph stores.

In a multi-tenant deployment (such as a shared Oxigraph HTTP cluster serving
multiple teams), every tenant's RDF graphs are isolated under a dedicated
named-graph prefix:

- ``<urn:agent-rac/permissions>`` -> ``<urn:agent-rac/t/{tenant_id}/permissions>``
- ``<urn:agent-rac/config>`` -> ``<urn:agent-rac/t/{tenant_id}/config>``
- ``<urn:agent-rac/runs-index>`` -> ``<urn:agent-rac/t/{tenant_id}/runs-index>``
- ``<urn:agent-rac/run/{run_id}>`` -> ``<urn:agent-rac/t/{tenant_id}/run/{run_id}>``

``TenantScopedSparqlStore`` enforces this boundary at the ``SparqlStore``
protocol layer so ``PermissionGraph``, ``InvariantRegistry``, SHACL shape
audits, activity runs, and signed revocation lists operate identically while
making cross-tenant reads, writes, or unscoped graph scans impossible.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import pyoxigraph

from .sparql_store import SparqlStore
from .vocabulary import DEFAULT_IRI_BASE

_TENANT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_STATIC_GRAPH_SUFFIXES = frozenset({"permissions", "config", "runs-index", "errors"})
_RUN_SUFFIX_RE = re.compile(r"^run/[a-zA-Z0-9._:-]+$")

# Matches SPARQL comments, quoted literals (triple- or single-quoted), or
# keywords/IRIs outside literals so we never misinterpret text inside strings.
_SPARQL_TOKEN_RE = re.compile(
    r"""
    (?P<comment>\#[^\n]*)
    | (?P<triple_dq>\"\"\"(?:\\.|[^\\])*?\"\"\")
    | (?P<triple_sq>'''(?:\\.|[^\\])*?''')
    | (?P<dq>\"(?:\\.|[^\"\\\n])*\")
    | (?P<sq>'(?:\\.|[^'\\\n])*')
    | (?P<graph_iri>\bGRAPH\s*<(?P<iri>[^<>\s]+)>)
    | (?P<graph_var>\bGRAPH\s*[?$][a-zA-Z_][a-zA-Z0-9_]*)
    | (?P<forbidden>\b(?:FROM\s+NAMED|FROM|USING\s+NAMED|USING)\s*<[^<>\s]+>|\b(?:CLEAR|DROP)\s+(?:SILENT\s+)?(?:ALL|DEFAULT|NAMED)\b)
    """,
    re.IGNORECASE | re.VERBOSE,
)


class TenantIsolationError(RuntimeError):
    """Raised when a store operation violates tenant named-graph isolation."""


def validate_tenant_id(tenant_id: str) -> str:
    """Validate and return a canonical tenant identifier."""
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.match(tenant_id):
        msg = (
            f"Invalid tenant_id {tenant_id!r}: must match "
            "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$"
        )
        raise ValueError(msg)
    return tenant_id


@dataclass(frozen=True, slots=True)
class TenantNamespace:
    """Logical-to-physical named-graph mapping for a single tenant."""

    tenant_id: str
    base_iri: str = ""

    def __post_init__(self) -> None:
        validate_tenant_id(self.tenant_id)
        resolved_base = (
            self.base_iri.strip().rstrip("/")
            if self.base_iri
            else os.getenv("IRI_BASE_URL", DEFAULT_IRI_BASE).rstrip("/")
        )
        object.__setattr__(self, "base_iri", resolved_base)

    @property
    def prefix(self) -> str:
        return f"{self.base_iri}/t/{self.tenant_id}"

    @property
    def permissions_graph(self) -> str:
        return f"{self.prefix}/permissions"

    @property
    def config_graph(self) -> str:
        return f"{self.prefix}/config"

    @property
    def runs_index_graph(self) -> str:
        return f"{self.prefix}/runs-index"

    @property
    def static_physical_graphs(self) -> tuple[str, ...]:
        return (
            self.permissions_graph,
            self.config_graph,
            self.runs_index_graph,
        )

    def run_graph(self, run_id: str) -> str:
        suffix = f"run/{run_id}"
        if not _RUN_SUFFIX_RE.match(suffix):
            msg = f"Invalid run_id for tenant run graph: {run_id!r}"
            raise TenantIsolationError(msg)
        return f"{self.prefix}/{suffix}"

    def _is_valid_suffix(self, suffix: str) -> bool:
        return suffix in _STATIC_GRAPH_SUFFIXES or bool(_RUN_SUFFIX_RE.match(suffix))

    def is_owned_physical_graph(self, iri: str) -> bool:
        phys_prefix = f"{self.prefix}/"
        if not iri.startswith(phys_prefix):
            return False
        return self._is_valid_suffix(iri[len(phys_prefix) :])

    def to_physical_graph(self, iri: str) -> str:
        """Map a logical (or already tenant-owned physical) graph IRI to physical."""
        if self.is_owned_physical_graph(iri):
            return iri
        tenant_root = f"{self.base_iri}/t/"
        if iri.startswith(tenant_root):
            msg = f"Cross-tenant graph access denied for tenant {self.tenant_id!r}: {iri!r}"
            raise TenantIsolationError(msg)
        base_prefix = f"{self.base_iri}/"
        if iri.startswith(base_prefix):
            suffix = iri[len(base_prefix) :]
            if self._is_valid_suffix(suffix):
                return f"{self.prefix}/{suffix}"
        msg = f"Disallowed named graph IRI for tenant {self.tenant_id!r}: {iri!r}"
        raise TenantIsolationError(msg)

    def to_logical_graph(self, physical_iri: str) -> str:
        """Map a tenant-owned physical graph IRI back to its logical graph IRI."""
        phys_prefix = f"{self.prefix}/"
        if not physical_iri.startswith(phys_prefix):
            msg = (
                f"Refusing to expose non-owned graph {physical_iri!r} "
                f"to tenant {self.tenant_id!r}"
            )
            raise TenantIsolationError(msg)
        suffix = physical_iri[len(phys_prefix) :]
        if not self._is_valid_suffix(suffix):
            msg = f"Unexpected physical graph suffix {suffix!r} for tenant {self.tenant_id!r}"
            raise TenantIsolationError(msg)
        return f"{self.base_iri}/{suffix}"


class TenantScopedSparqlStore:
    """``SparqlStore`` proxy that isolates all quads and SPARQL to one tenant."""

    def __init__(self, inner: SparqlStore, namespace: TenantNamespace) -> None:
        self._inner = inner
        self._namespace = namespace

    @property
    def namespace(self) -> TenantNamespace:
        return self._namespace

    @property
    def inner(self) -> SparqlStore:
        return self._inner

    def _rewrite_sparql(self, sparql: str) -> str:
        graph_count = 0

        def _replace(match: re.Match[str]) -> str:
            nonlocal graph_count
            if match.group("graph_var") is not None:
                msg = (
                    f"Unscoped variable GRAPH clause {match.group('graph_var')!r} "
                    f"is forbidden in tenant-scoped store ({self._namespace.tenant_id!r})"
                )
                raise TenantIsolationError(msg)
            if match.group("forbidden") is not None:
                msg = (
                    f"Forbidden dataset/global clause {match.group('forbidden')!r} "
                    f"in tenant-scoped store ({self._namespace.tenant_id!r})"
                )
                raise TenantIsolationError(msg)
            iri = match.group("iri")
            if iri is not None:
                graph_count += 1
                physical = self._namespace.to_physical_graph(iri)
                return f"GRAPH <{physical}>"
            return match.group(0)

        rewritten = _SPARQL_TOKEN_RE.sub(_replace, sparql)
        if graph_count == 0:
            msg = (
                "Tenant-scoped SPARQL must explicitly specify at least one "
                f"GRAPH <...> clause (tenant={self._namespace.tenant_id!r})"
            )
            raise TenantIsolationError(msg)
        return rewritten

    def _to_physical_graph_node(self, graph_name: Any) -> pyoxigraph.NamedNode:
        if not isinstance(graph_name, pyoxigraph.NamedNode):
            msg = (
                "DefaultGraph and non-NamedNode graphs are forbidden in "
                f"tenant-scoped store (tenant={self._namespace.tenant_id!r})"
            )
            raise TenantIsolationError(msg)
        return pyoxigraph.NamedNode(self._namespace.to_physical_graph(graph_name.value))

    def _to_physical_quad(self, quad: pyoxigraph.Quad) -> pyoxigraph.Quad:
        phys_graph = self._to_physical_graph_node(quad.graph_name)
        return pyoxigraph.Quad(quad.subject, quad.predicate, quad.object, phys_graph)

    def _to_logical_quad(self, quad: pyoxigraph.Quad) -> pyoxigraph.Quad:
        if not isinstance(quad.graph_name, pyoxigraph.NamedNode):
            msg = (
                f"Encountered non-NamedNode graph in tenant {self._namespace.tenant_id!r} "
                "read result"
            )
            raise TenantIsolationError(msg)
        logical_graph = pyoxigraph.NamedNode(
            self._namespace.to_logical_graph(quad.graph_name.value)
        )
        return pyoxigraph.Quad(quad.subject, quad.predicate, quad.object, logical_graph)

    def query(self, query: str) -> Any:
        return self._inner.query(self._rewrite_sparql(query))

    def update(self, update: str) -> None:
        self._inner.update(self._rewrite_sparql(update))

    def add(self, quad: pyoxigraph.Quad) -> None:
        self._inner.add(self._to_physical_quad(quad))

    def remove(self, quad: pyoxigraph.Quad) -> None:
        self._inner.remove(self._to_physical_quad(quad))

    def extend(self, quads: Iterable[pyoxigraph.Quad]) -> None:
        phys_quads = [self._to_physical_quad(q) for q in quads]
        if hasattr(self._inner, "extend"):
            self._inner.extend(phys_quads)
        else:
            for q in phys_quads:
                self._inner.add(q)

    def __contains__(self, quad: object) -> bool:
        if not isinstance(quad, pyoxigraph.Quad):
            return False
        phys = self._to_physical_quad(quad)
        if hasattr(self._inner, "__contains__"):
            return bool(phys in self._inner)  # type: ignore[operator]
        return any(
            True
            for _ in self._inner.quads_for_pattern(
                phys.subject, phys.predicate, phys.object, phys.graph_name
            )
        )

    def _tenant_run_graphs(self) -> list[str]:
        idx_node = pyoxigraph.NamedNode(self._namespace.runs_index_graph)
        run_id_pred = pyoxigraph.NamedNode(f"{self._namespace.base_iri}/run/meta/runId")
        run_graphs: list[str] = []
        for q in self._inner.quads_for_pattern(None, run_id_pred, None, idx_node):
            if isinstance(q.object, pyoxigraph.Literal) and q.object.value:
                try:
                    run_graphs.append(self._namespace.run_graph(q.object.value))
                except TenantIsolationError:
                    continue
        return run_graphs

    def quads_for_pattern(
        self,
        subject: Any = None,
        predicate: Any = None,
        object: Any = None,
        graph_name: Any = None,
    ) -> Iterator[pyoxigraph.Quad]:
        if graph_name is not None:
            phys_graph = self._to_physical_graph_node(graph_name)
            for q in self._inner.quads_for_pattern(subject, predicate, object, phys_graph):
                yield self._to_logical_quad(q)
            return

        # Unscoped graph_name=None: iterate strictly across this tenant's graphs only.
        graphs = list(self._namespace.static_physical_graphs) + self._tenant_run_graphs()
        seen: set[str] = set()
        for g_iri in graphs:
            if g_iri in seen:
                continue
            seen.add(g_iri)
            g_node = pyoxigraph.NamedNode(g_iri)
            for q in self._inner.quads_for_pattern(subject, predicate, object, g_node):
                yield self._to_logical_quad(q)


__all__ = [
    "TenantIsolationError",
    "TenantNamespace",
    "TenantScopedSparqlStore",
    "validate_tenant_id",
]
