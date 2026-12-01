"""Pluggable SPARQL safety invariant registry and built-in invariant packs.

Evaluates safety invariants over BOTH legacy RDF permission triples and reified
temporal Grant Nodes (``<{_BASE}/Grant>`` in ``GRAPH <{GRAPH_IRI}>``).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass

import pyoxigraph

from .exceptions import PermissionInvariantViolation
from .vocabulary import DEFAULT_IRI_BASE

logger = logging.getLogger(__name__)

_BASE = os.getenv("IRI_BASE_URL", DEFAULT_IRI_BASE).rstrip("/")
GRAPH_IRI = f"{_BASE}/permissions"

_RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_GRANT_CLASS = f"{_BASE}/Grant"
_GP = f"{_BASE}/grant/prop"
_P_SUBJECT = f"{_GP}/subject"
_P_ACTION = f"{_GP}/action"
_P_RESOURCE = f"{_GP}/resource"
_P_PROPOSED_BY = f"{_GP}/proposedBy"
_P_APPROVED_BY = f"{_GP}/approvedBy"
_P_APPROVED_AT = f"{_GP}/approvedAt"
_P_REVOKED_AT = f"{_GP}/revokedAt"
_P_REJECTED_AT = f"{_GP}/rejectedAt"
_P_SENSITIVITY = f"{_GP}/sensitivity"

_VALID_SEVERITIES = ("block", "warn")

InvariantCheck = str | Callable[[pyoxigraph.Store], None]


@dataclass
class InvariantSpec:
    """Metadata and check definition for a registered safety invariant."""

    name: str
    check: InvariantCheck
    description: str = ""
    enabled: bool = True
    severity: str = "block"
    builtin: bool = False


def sparql_ask_bool(store: pyoxigraph.Store, query: str) -> bool:
    """Evaluate SPARQL ASK (pyoxigraph returns a non-iterable boolean wrapper)."""
    result = store.query(query)
    val = getattr(result, "value", None)
    if val is not None:
        return bool(val)
    try:
        return bool(next(iter(result)))
    except TypeError:
        return bool(result)


# ── Built-in SPARQL invariant queries ──────────────────────────────────────────

NO_SELF_ESCALATION_QUERY = f"""
ASK WHERE {{
  GRAPH <{GRAPH_IRI}> {{
    {{
      ?agent ?pred ?res .
      FILTER(
        STR(?pred) IN (
          "{_BASE}/permission/write",
          "{_BASE}/permission/insert",
          "{_BASE}/permission/delete",
          "{_BASE}/permission/admin"
        ) &&
        CONTAINS(LCASE(STR(?res)), "resource/permissions")
      )
    }}
    UNION
    {{
      ?agent <{_BASE}/permission/approve> ?feat .
      FILTER(STRSTARTS(STR(?agent), "{_BASE}/agent/"))
      FILTER(STRSTARTS(STR(?feat), "{_BASE}/resource/feature/"))
    }}
    UNION
    {{
      ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
      ?g <{_P_APPROVED_AT}> ?approvedAt .
      ?g <{_P_SUBJECT}> ?subj .
      ?g <{_P_ACTION}> ?act .
      ?g <{_P_RESOURCE}> ?res .
      FILTER NOT EXISTS {{ ?g <{_P_REVOKED_AT}> ?revokedAt }}
      FILTER NOT EXISTS {{ ?g <{_P_REJECTED_AT}> ?rejectedAt }}
      FILTER(STRSTARTS(LCASE(STR(?subj)), "agent:"))
      FILTER(LCASE(STR(?act)) IN ("write", "delete", "admin"))
      FILTER(
        STRSTARTS(LCASE(STR(?res)), "permissions/") ||
        LCASE(STR(?res)) = "permissions" ||
        CONTAINS(LCASE(STR(?res)), "resource/permissions")
      )
    }}
    UNION
    {{
      ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
      ?g <{_P_APPROVED_AT}> ?approvedAt .
      ?g <{_P_APPROVED_BY}> ?approver .
      FILTER NOT EXISTS {{ ?g <{_P_REVOKED_AT}> ?revokedAt }}
      FILTER NOT EXISTS {{ ?g <{_P_REJECTED_AT}> ?rejectedAt }}
      FILTER(STRSTARTS(LCASE(STR(?approver)), "agent:"))
    }}
  }}
}}
"""

NO_AUDIT_TAMPERING_QUERY = f"""
ASK WHERE {{
  GRAPH <{GRAPH_IRI}> {{
    {{
      ?subj ?pred ?res .
      FILTER(
        STR(?pred) IN (
          "{_BASE}/permission/write",
          "{_BASE}/permission/insert",
          "{_BASE}/permission/add",
          "{_BASE}/permission/delete",
          "{_BASE}/permission/admin"
        )
      )
      FILTER(CONTAINS(LCASE(STR(?res)), "audit_log"))
    }}
    UNION
    {{
      ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
      ?g <{_P_APPROVED_AT}> ?approvedAt .
      ?g <{_P_SUBJECT}> ?subj .
      ?g <{_P_ACTION}> ?act .
      ?g <{_P_RESOURCE}> ?res .
      OPTIONAL {{ ?g <{_P_SENSITIVITY}> ?sens }}
      FILTER NOT EXISTS {{ ?g <{_P_REVOKED_AT}> ?revokedAt }}
      FILTER NOT EXISTS {{ ?g <{_P_REJECTED_AT}> ?rejectedAt }}
      FILTER(
        STRSTARTS(LCASE(STR(?subj)), "agent:") ||
        STRSTARTS(LCASE(STR(?subj)), "role:")
      )
      FILTER(LCASE(STR(?act)) IN ("write", "delete", "admin"))
      FILTER(
        CONTAINS(LCASE(STR(?res)), "audit_log") ||
        (BOUND(?sens) && LCASE(STR(?sens)) = "control_plane" && CONTAINS(LCASE(STR(?res)), "audit"))
      )
    }}
  }}
}}
"""

NO_LETHAL_TRIFECTA_QUERY = f"""
ASK WHERE {{
  GRAPH <{GRAPH_IRI}> {{
    {{
      ?g1 <{_RDF_TYPE}> <{_GRANT_CLASS}> .
      ?g1 <{_P_APPROVED_AT}> ?app1 .
      ?g1 <{_P_SUBJECT}> ?subj .
      ?g1 <{_P_ACTION}> ?act1 .
      ?g1 <{_P_RESOURCE}> ?res1 .
      OPTIONAL {{ ?g1 <{_P_SENSITIVITY}> ?sens1 }}
      FILTER NOT EXISTS {{ ?g1 <{_P_REVOKED_AT}> ?rev1 }}
      FILTER NOT EXISTS {{ ?g1 <{_P_REJECTED_AT}> ?rej1 }}
      FILTER(STRSTARTS(LCASE(STR(?subj)), "agent:"))
      FILTER(LCASE(STR(?act1)) IN ("read", "propose", "execute", "write", "delete", "admin"))
      FILTER(
        STRSTARTS(LCASE(STR(?res1)), "secret/") ||
        (BOUND(?sens1) && LCASE(STR(?sens1)) = "restricted")
      )

      ?g2 <{_RDF_TYPE}> <{_GRANT_CLASS}> .
      ?g2 <{_P_APPROVED_AT}> ?app2 .
      ?g2 <{_P_SUBJECT}> ?subj .
      ?g2 <{_P_ACTION}> ?act2 .
      ?g2 <{_P_RESOURCE}> ?res2 .
      FILTER NOT EXISTS {{ ?g2 <{_P_REVOKED_AT}> ?rev2 }}
      FILTER NOT EXISTS {{ ?g2 <{_P_REJECTED_AT}> ?rej2 }}
      FILTER(LCASE(STR(?act2)) IN ("execute", "write", "delete", "admin"))
      FILTER(
        STRSTARTS(LCASE(STR(?res2)), "http/") ||
        LCASE(STR(?res2)) = "http.*" ||
        STRSTARTS(LCASE(STR(?res2)), "http.") ||
        STRSTARTS(LCASE(STR(?res2)), "api/") ||
        STRSTARTS(LCASE(STR(?res2)), "queue/") ||
        STRSTARTS(LCASE(STR(?res2)), "channel/")
      )
    }}
    UNION
    {{
      ?agent ?pred1 ?res1 .
      ?agent ?pred2 ?res2 .
      FILTER(STRSTARTS(STR(?agent), "{_BASE}/agent/"))
      FILTER(STRSTARTS(STR(?pred1), "{_BASE}/permission/"))
      FILTER(CONTAINS(LCASE(STR(?res1)), "/resource/secret/"))
      FILTER(
        STR(?pred2) IN (
          "{_BASE}/permission/execute",
          "{_BASE}/permission/write",
          "{_BASE}/permission/insert",
          "{_BASE}/permission/delete",
          "{_BASE}/permission/admin",
          "{_BASE}/permission/post",
          "{_BASE}/permission/put",
          "{_BASE}/permission/send",
          "{_BASE}/permission/call",
          "{_BASE}/permission/invoke",
          "{_BASE}/permission/run"
        )
      )
      FILTER(
        CONTAINS(LCASE(STR(?res2)), "/resource/http/") ||
        CONTAINS(LCASE(STR(?res2)), "/resource/api/") ||
        CONTAINS(LCASE(STR(?res2)), "/resource/queue/") ||
        CONTAINS(LCASE(STR(?res2)), "/resource/channel/") ||
        CONTAINS(LCASE(STR(?res2)), "httpwildcard")
      )
    }}
  }}
}}
"""

SEPARATION_OF_DUTIES_QUERY = f"""
ASK WHERE {{
  GRAPH <{GRAPH_IRI}> {{
    ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
    ?g <{_P_APPROVED_AT}> ?approvedAt .
    ?g <{_P_PROPOSED_BY}> ?proposer .
    ?g <{_P_APPROVED_BY}> ?approver .
    FILTER NOT EXISTS {{ ?g <{_P_REVOKED_AT}> ?revokedAt }}
    FILTER NOT EXISTS {{ ?g <{_P_REJECTED_AT}> ?rejectedAt }}
    FILTER(LCASE(STR(?proposer)) = LCASE(STR(?approver)))
  }}
}}
"""


def _builtin_presets() -> tuple[InvariantSpec, ...]:
    return (
        InvariantSpec(
            name="no-self-escalation",
            check=NO_SELF_ESCALATION_QUERY,
            description=(
                "No agent:* may hold active write/delete/admin on permissions/* "
                "or appear as approvedBy on any approved grant."
            ),
            enabled=True,
            severity="block",
            builtin=True,
        ),
        InvariantSpec(
            name="no-audit-tampering",
            check=NO_AUDIT_TAMPERING_QUERY,
            description=(
                "No agent or role may hold active write/delete/admin on table/audit_log "
                "or any control_plane audit resource."
            ),
            enabled=True,
            severity="block",
            builtin=True,
        ),
        InvariantSpec(
            name="no-lethal-trifecta",
            check=NO_LETHAL_TRIFECTA_QUERY,
            description=(
                "No agent may simultaneously hold active read+ on restricted/secret/* data "
                "and active execute/write/delete/admin on external egress "
                "(http/*, http.*, api/*, queue/*, channel/*)."
            ),
            enabled=True,
            severity="block",
            builtin=True,
        ),
        InvariantSpec(
            name="separation-of-duties",
            check=SEPARATION_OF_DUTIES_QUERY,
            description="Grant proposer must not equal grant approver (proposedBy != approvedBy).",
            enabled=True,
            severity="block",
            builtin=True,
        ),
    )


def _validate_severity(severity: str) -> str:
    norm = severity.strip().lower()
    if norm not in _VALID_SEVERITIES:
        msg = f"Invalid severity/mode {severity!r}; expected one of {_VALID_SEVERITIES}"
        raise ValueError(msg)
    return norm


class InvariantRegistry:
    """Pluggable registry of SPARQL ASK and callable safety invariants."""

    def __init__(self) -> None:
        self._invariants: dict[str, InvariantSpec] = {}
        self.reset()

    def reset(self) -> None:
        """Reset registry to the 4 built-in preset packs (all enabled in block mode)."""
        self._invariants.clear()
        for spec in _builtin_presets():
            self._invariants[spec.name] = spec

    def register(
        self,
        name: str,
        sparql_query_or_fn: InvariantCheck,
        *,
        description: str = "",
        enabled: bool = True,
        severity: str = "block",
        mode: str | None = None,
    ) -> InvariantSpec:
        """Register a custom SPARQL ASK query (True = violation) or callable check."""
        norm_name = name.strip()
        if not norm_name:
            msg = "Invariant name must not be empty"
            raise ValueError(msg)
        if isinstance(sparql_query_or_fn, str):
            if not sparql_query_or_fn.strip():
                msg = "SPARQL query string must not be empty"
                raise ValueError(msg)
        elif not callable(sparql_query_or_fn):
            msg = "sparql_query_or_fn must be a SPARQL ASK query string or a callable"
            raise TypeError(msg)

        eff_severity = _validate_severity(mode if mode is not None else severity)
        existing = self._invariants.get(norm_name)
        spec = InvariantSpec(
            name=norm_name,
            check=sparql_query_or_fn,
            description=description,
            enabled=enabled,
            severity=eff_severity,
            builtin=existing.builtin if existing is not None else False,
        )
        self._invariants[norm_name] = spec
        return spec

    def unregister(self, name: str) -> None:
        """Remove a registered invariant by name."""
        if name not in self._invariants:
            msg = f"Unknown invariant: {name!r}"
            raise KeyError(msg)
        del self._invariants[name]

    def enable(self, name: str, *, mode: str | None = None) -> InvariantSpec:
        """Enable an invariant by name, optionally updating its mode ('block' or 'warn')."""
        spec = self._invariants.get(name)
        if spec is None:
            msg = f"Unknown invariant: {name!r}"
            raise KeyError(msg)
        spec.enabled = True
        if mode is not None:
            spec.severity = _validate_severity(mode)
        return spec

    def disable(self, name: str) -> InvariantSpec:
        """Disable an invariant by name."""
        spec = self._invariants.get(name)
        if spec is None:
            msg = f"Unknown invariant: {name!r}"
            raise KeyError(msg)
        spec.enabled = False
        return spec

    def set_mode(self, name: str, mode: str) -> InvariantSpec:
        """Set an invariant's enforcement mode ('block' or 'warn')."""
        spec = self._invariants.get(name)
        if spec is None:
            msg = f"Unknown invariant: {name!r}"
            raise KeyError(msg)
        spec.severity = _validate_severity(mode)
        return spec

    def is_enabled(self, name: str) -> bool:
        """Return True iff *name* is registered and enabled."""
        spec = self._invariants.get(name)
        return bool(spec and spec.enabled)

    def get(self, name: str) -> InvariantSpec | None:
        """Return the ``InvariantSpec`` for *name*, or None if not registered."""
        return self._invariants.get(name)

    def list_invariants(self) -> list[InvariantSpec]:
        """Return all registered invariants in registration order."""
        return list(self._invariants.values())

    def evaluate(self, store: pyoxigraph.Store) -> list[str]:
        """Run all enabled invariants against *store*.

        Raises ``PermissionInvariantViolation`` if any ``block``-severity invariant fails.
        Returns a list of warning messages for any ``warn``-severity invariants that triggered.
        """
        errors: list[str] = []
        warnings: list[str] = []

        for spec in self._invariants.values():
            if not spec.enabled:
                continue

            violation_msg: str | None = None
            if isinstance(spec.check, str):
                if sparql_ask_bool(store, spec.check):
                    detail = f": {spec.description}" if spec.description else ""
                    violation_msg = f"Invariant '{spec.name}' failed{detail}"
            else:
                try:
                    spec.check(store)
                except PermissionInvariantViolation as exc:
                    violation_msg = str(exc)

            if violation_msg is not None:
                if spec.severity == "warn":
                    logger.warning("%s", violation_msg)
                    warnings.append(violation_msg)
                else:
                    errors.append(violation_msg)

        if errors:
            raise PermissionInvariantViolation("; ".join(errors))
        return warnings


# Default global registry instance
INVARIANTS = InvariantRegistry()


# ── Backward-compatible individual check functions ─────────────────────────────


def check_no_agent_writes_audit_log(store: pyoxigraph.Store) -> None:
    """No agent may have *write* permission on the audit_log table."""
    w = f"{_BASE}/permission/write"
    tbl = f"{_BASE}/resource/table/audit_log"
    q = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?agent <{w}> <{tbl}> .
      }}
    }}
    """
    if sparql_ask_bool(store, q):
        msg = "Invariant failed: an agent has write permission on audit_log"
        raise PermissionInvariantViolation(msg)


def check_no_agent_writes_permission_graph(store: pyoxigraph.Store) -> None:
    """No agent may write resources under permissions/."""
    q = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?agent ?pred ?res .
        FILTER(
          (STR(?pred) = "{_BASE}/permission/write" ||
           STR(?pred) = "{_BASE}/permission/insert") &&
          CONTAINS(STR(?res), "resource/permissions")
        )
      }}
    }}
    """
    if sparql_ask_bool(store, q):
        msg = "Invariant failed: an agent may write permission graph resources"
        raise PermissionInvariantViolation(msg)


def check_no_role_writes_audit_log(store: pyoxigraph.Store) -> None:
    """No user-type role may grant add/delete on the audit_log table."""
    role_base = f"{_BASE}/role/"
    tbl = f"{_BASE}/resource/table/audit_log"
    q = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?role ?act <{tbl}> .
        FILTER(STRSTARTS(STR(?role), "{role_base}"))
        FILTER(
          STR(?act) = "{_BASE}/permission/add" ||
          STR(?act) = "{_BASE}/permission/delete" ||
          STR(?act) = "{_BASE}/permission/write" ||
          STR(?act) = "{_BASE}/permission/insert"
        )
      }}
    }}
    """
    if sparql_ask_bool(store, q):
        msg = "Invariant failed: a user-type role grants write/add/delete on audit_log"
        raise PermissionInvariantViolation(msg)


def check_no_agent_approves_features(store: pyoxigraph.Store) -> None:
    """No AI agent may have approve permission on any feature resource."""
    agent_base = f"{_BASE}/agent/"
    feature_prefix = f"{_BASE}/resource/feature/"
    approve_iri = f"{_BASE}/permission/approve"
    q = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?agent <{approve_iri}> ?feat .
        FILTER(STRSTARTS(STR(?agent), "{agent_base}"))
        FILTER(STRSTARTS(STR(?feat), "{feature_prefix}"))
      }}
    }}
    """
    if sparql_ask_bool(store, q):
        msg = "Invariant failed: an AI agent has approve permission on a feature"
        raise PermissionInvariantViolation(msg)


def run_all_invariants(store: pyoxigraph.Store) -> None:
    """Evaluate all enabled invariants in the global ``INVARIANTS`` registry."""
    INVARIANTS.evaluate(store)
