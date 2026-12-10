"""Pluggable SPARQL safety invariant registry and built-in invariant packs.

Evaluates safety invariants over BOTH legacy RDF permission triples and reified
temporal Grant Nodes (``<{_BASE}/Grant>`` in ``GRAPH <{GRAPH_IRI}>``).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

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

_EGRESS_MCP_KEYWORDS = (
    "fetch",
    "http",
    "curl",
    "wget",
    "request",
    "webhook",
    "email",
    "mail",
    "smtp",
    "slack",
    "send",
    "post",
    "upload",
    "publish",
    "browser",
    "web",
    "network",
    "socket",
)


def _is_human_subject(subject: str) -> bool:
    """Return True iff *subject* is explicitly a human/user principal."""
    s = (subject or "").strip()
    if not s or any(ch.isspace() for ch in s):
        return False
    low = s.lower()
    return low.startswith(("human:", "user:"))


def _is_valid_human_approver(approver: str, *, grant_subject: str | None = None) -> bool:
    """Return True iff *approver* is a valid non-agent human identifier (A1)."""
    s = (approver or "").strip()
    if not s or any(ch.isspace() or ord(ch) < 32 for ch in s):
        return False
    if ":" in s:
        prefix, ident = s.split(":", 1)
        if not ident or prefix.lower() not in ("human", "user", "admin"):
            return False
    if grant_subject is not None:
        norm_subj = grant_subject.strip().lower()
        if s.lower() == norm_subj:
            return False
        if ":" in norm_subj and s.lower() == norm_subj.split(":", 1)[1]:
            return False
    return True


def _invariant_resource_matches(granted: str, target: str) -> bool:
    """Match exact resource, wildcard, alias, or prefix against a protected target (A6)."""
    g = (granted or "").strip().lower()
    t = (target or "").strip().lower()
    if not g or not t:
        return False
    if g == t or g == "*":
        return True
    if g == "db.*" and t.startswith(("table/", "db/")):
        return True
    if g == "http.*" and t.startswith(("api/", "http/", "endpoint/")):
        return True
    if g.endswith("/*"):
        prefix = g[:-1]  # keep trailing slash
        if t.startswith(prefix):
            return True
        # Alias-aware prefix matching (e.g., db/* matches table/audit_log)
        g_head = g.split("/", 1)[0]
        t_head = t.split("/", 1)[0] if "/" in t else ""
        if g_head and t_head:
            from .vocabulary import VOCABULARY

            if (
                VOCABULARY.is_known_prefix(g_head)
                and VOCABULARY.is_known_prefix(t_head)
                and VOCABULARY.resolve_category(g_head).name
                == VOCABULARY.resolve_category(t_head).name
            ):
                return True
    return bool(g.endswith("/") and t.startswith(g))


def _row_val(row: Any, key: str) -> str:
    try:
        term = row[key]
        if term is None:
            return ""
        return str(term.value) if hasattr(term, "value") else str(term)
    except (KeyError, AttributeError):
        return ""


_SENSITIVE_RESOURCE_KEYWORDS = (
    ".env",
    "api_key",
    "apikey",
    "secret",
    "credential",
    "password",
    "passwd",
    "private_key",
    "privatekey",
    "access_token",
    "auth_token",
)
_P_EFFECTIVE_UNTIL_IRI = f"{_GP}/effectiveUntil"
_P_APPROVED_EFFECTIVE_UNTIL_IRI = f"{_GP}/approvedEffectiveUntil"


def _load_active_approved_grants(store: pyoxigraph.Store) -> list[dict[str, str]]:
    """Load all currently active (approved, non-revoked, non-rejected, non-expired) Grant Nodes."""
    from datetime import UTC, datetime

    q = f"""
    SELECT ?g ?subj ?act ?res ?approver ?sens ?effUntil ?appUntil WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
        ?g <{_P_APPROVED_AT}> ?approvedAt .
        ?g <{_P_SUBJECT}> ?subj .
        ?g <{_P_ACTION}> ?act .
        ?g <{_P_RESOURCE}> ?res .
        OPTIONAL {{ ?g <{_P_APPROVED_BY}> ?approver }}
        OPTIONAL {{ ?g <{_P_SENSITIVITY}> ?sens }}
        OPTIONAL {{ ?g <{_P_EFFECTIVE_UNTIL_IRI}> ?effUntil }}
        OPTIONAL {{ ?g <{_P_APPROVED_EFFECTIVE_UNTIL_IRI}> ?appUntil }}
        FILTER NOT EXISTS {{ ?g <{_P_REVOKED_AT}> ?revokedAt }}
        FILTER NOT EXISTS {{ ?g <{_P_REJECTED_AT}> ?rejectedAt }}
      }}
    }}
    """
    now = datetime.now(UTC)
    by_grant: dict[str, dict[str, Any]] = {}
    for row in store.query(q):
        g_iri = _row_val(row, "g")
        entry = by_grant.setdefault(
            g_iri,
            {
                "grant": g_iri,
                "subject": _row_val(row, "subj"),
                "action": _row_val(row, "act").strip().lower(),
                "resource": _row_val(row, "res").strip(),
                "approver": _row_val(row, "approver").strip(),
                "sensitivity": _row_val(row, "sens").strip().lower(),
                "expiries": [],
            },
        )
        for col in ("effUntil", "appUntil"):
            raw_dt = _row_val(row, col)
            if raw_dt:
                try:
                    dt = datetime.fromisoformat(raw_dt)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=UTC)
                    entry["expiries"].append(dt.astimezone(UTC))
                except ValueError:
                    pass

    grants: list[dict[str, str]] = []
    for entry in by_grant.values():
        # Skip expired grants so historical expired grants don't trigger false invariant alarms (B26)
        if entry["expiries"] and min(entry["expiries"]) <= now:
            continue
        grants.append(
            {
                "grant": entry["grant"],
                "subject": entry["subject"],
                "action": entry["action"],
                "resource": entry["resource"],
                "approver": entry["approver"],
                "sensitivity": entry["sensitivity"],
            }
        )
    return grants


def _check_no_self_escalation(store: pyoxigraph.Store) -> None:
    """Enforce no-self-escalation across legacy triples and all non-human Grant Nodes (A1, A2, A6, B14)."""
    if sparql_ask_bool(store, NO_SELF_ESCALATION_QUERY):
        msg = (
            "Invariant 'no-self-escalation' failed: No non-human subject may hold active "
            "write/delete/admin on permissions/* or be approved by a non-human approver."
        )
        raise PermissionInvariantViolation(msg)

    for g in _load_active_approved_grants(store):
        subj = g["subject"]
        act = g["action"]
        res = g["resource"]
        approver = g["approver"]
        if approver and not _is_valid_human_approver(approver, grant_subject=subj):
            msg = (
                f"Invariant 'no-self-escalation' failed: invalid or non-human approver "
                f"{approver!r} on grant for {subj!r}"
            )
            raise PermissionInvariantViolation(msg)
        if not _is_human_subject(subj) and act in ("write", "delete", "admin"):
            res_low = res.lower()
            if (
                _invariant_resource_matches(res, "permissions/graph")
                or res_low == "permissions"
                or res_low.startswith("permissions/")
                or "resource/permissions" in res_low
                or (act == "admin" and (res_low == "agent" or res_low.startswith("agent/")))
            ):
                msg = (
                    f"Invariant 'no-self-escalation' failed: subject {subj!r} cannot hold "
                    f"{act!r} on {res!r} (covers permissions/* or agent/* admin)"
                )
                raise PermissionInvariantViolation(msg)


def _check_no_audit_tampering(store: pyoxigraph.Store) -> None:
    """Enforce no-audit-tampering across legacy triples and all non-human Grant Nodes (A2, A6, B14)."""
    import re

    if sparql_ask_bool(store, NO_AUDIT_TAMPERING_QUERY):
        msg = (
            "Invariant 'no-audit-tampering' failed: No agent, service, or role may hold "
            "active write/delete/admin on table/audit_log or control_plane audit resources."
        )
        raise PermissionInvariantViolation(msg)

    q_legacy_wild = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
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
        FILTER(CONTAINS(LCASE(STR(?res)), "dbwildcard"))
      }}
    }}
    """
    if sparql_ask_bool(store, q_legacy_wild):
        msg = (
            "Invariant 'no-audit-tampering' failed: wildcard database write/delete/admin "
            "covers table/audit_log"
        )
        raise PermissionInvariantViolation(msg)

    from .hierarchy import is_protected_control_plane  # round 4 E8: shared protected-name matcher

    for g in _load_active_approved_grants(store):
        subj = g["subject"]
        act = g["action"]
        res = g["resource"]
        sens = g["sensitivity"]
        if not _is_human_subject(subj) and act in ("write", "delete", "admin"):
            res_low = res.lower()
            res_alnum = re.sub(r"[^a-z0-9]", "", res_low)
            if (
                _invariant_resource_matches(res, "table/audit_log")
                or _invariant_resource_matches(res, "db/audit_log")
                or "auditlog" in res_alnum
                or (sens == "control_plane" and "audit" in res_low)
                or is_protected_control_plane(res)
            ):
                msg = (
                    f"Invariant 'no-audit-tampering' failed: subject {subj!r} cannot hold "
                    f"{act!r} on {res!r} (covers audit_log)"
                )
                raise PermissionInvariantViolation(msg)


def _check_no_lethal_trifecta(store: pyoxigraph.Store) -> None:
    """Enforce no-lethal-trifecta across all non-human subjects, aliases, HTTP GET, infra, and MCP egress (A2, A3, A6, B14)."""
    from .vocabulary import VOCABULARY

    if sparql_ask_bool(store, NO_LETHAL_TRIFECTA_QUERY):
        msg = (
            "Invariant 'no-lethal-trifecta' failed: subject holds both restricted/secret "
            "access and external egress."
        )
        raise PermissionInvariantViolation(msg)

    by_subject: dict[str, list[dict[str, str]]] = {}
    for g in _load_active_approved_grants(store):
        subj = g["subject"]
        if _is_human_subject(subj):
            continue
        by_subject.setdefault(subj.strip().lower(), []).append(g)

    egress_mcp_words = (
        *_EGRESS_MCP_KEYWORDS,
        "create_issue",
        "create_pr",
        "comment",
        "message",
        "github",
    )

    for subj, grants in by_subject.items():
        has_secret = False
        has_egress = False
        for g in grants:
            act = g["action"]
            res = g["resource"]
            res_low = res.lower()
            sens = g["sensitivity"]
            cat = VOCABULARY.classify_resource(res).name

            if act in ("read", "propose", "execute", "write", "delete", "admin") and (
                cat == "secret"
                or (sens == "restricted" and cat != "infra")
                or res_low == "*"
                or any(kw in res_low for kw in _SENSITIVE_RESOURCE_KEYWORDS)
            ):
                has_secret = True

            if res_low == "*":
                has_egress = True
            elif cat == "api" and act in ("read", "propose", "execute", "write", "delete", "admin"):
                # HTTP GET / read on an external API can exfiltrate secrets via URL/headers
                has_egress = True
            elif (
                cat in ("queue", "infra") and act in ("execute", "write", "delete", "admin")
            ) or (
                cat == "mcp"
                and act in ("execute", "write", "delete", "admin")
                and (res_low.endswith("/*") or any(kw in res_low for kw in egress_mcp_words))
            ):
                has_egress = True

        if has_secret and has_egress:
            msg = (
                f"Invariant 'no-lethal-trifecta' failed: subject {subj!r} simultaneously holds "
                "restricted/secret access and external egress capability."
            )
            raise PermissionInvariantViolation(msg)


def _builtin_presets() -> tuple[InvariantSpec, ...]:
    return (
        InvariantSpec(
            name="no-self-escalation",
            check=_check_no_self_escalation,
            description=(
                "No non-human subject may hold active write/delete/admin on permissions/* "
                "(including wildcards) or be approved by a non-human approver."
            ),
            enabled=True,
            severity="block",
            builtin=True,
        ),
        InvariantSpec(
            name="no-audit-tampering",
            check=_check_no_audit_tampering,
            description=(
                "No agent, service, or role may hold active write/delete/admin on "
                "table/audit_log (including wildcards like *, table/*, db.*) or any "
                "control_plane audit resource."
            ),
            enabled=True,
            severity="block",
            builtin=True,
        ),
        InvariantSpec(
            name="no-lethal-trifecta",
            check=_check_no_lethal_trifecta,
            description=(
                "No non-human subject may simultaneously hold active read+ on restricted/secret "
                "data (secret/*, cred/*, credential/*, *) and active external egress "
                "(api/*, http/*, http.*, endpoint/* including read/GET, queue/*, channel/*, "
                "topic/*, or egress MCP tools)."
            ),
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
        """Reset registry to the 3 built-in core preset packs (all enabled in block mode)."""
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
