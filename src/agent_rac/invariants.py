"""Pluggable SPARQL safety invariant registry and built-in invariant packs.

Evaluates safety invariants over BOTH legacy RDF permission triples and reified
temporal Grant Nodes (``<{_BASE}/Grant>`` in ``GRAPH <{GRAPH_IRI}>``).
"""

from __future__ import annotations

import logging
import os
import re
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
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
  }}
}}
"""
# Reified Grant Nodes are checked in Python (``_check_no_self_escalation``) so that only
# grants active now or at a future effective time count (B26).

NO_AUDIT_TAMPERING_QUERY = f"""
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
    FILTER(CONTAINS(LCASE(STR(?res)), "audit_log"))
  }}
}}
"""

NO_LETHAL_TRIFECTA_QUERY = f"""
ASK WHERE {{
  GRAPH <{GRAPH_IRI}> {{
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


# Strict approver identity: ``human:<lowercase name>`` only (no unicode, case or
# whitespace tricks). Legacy ``user:``/``admin:`` approvers are tolerated only when
# re-validating grants that are already stored (``allow_legacy=True``).
_HUMAN_APPROVER_RE = re.compile(r"human:[a-z0-9][a-z0-9._-]{0,63}")
# Legacy form (stored grants, reject / revoke): optional human/user/admin prefix, any case.
_LEGACY_APPROVER_RE = re.compile(
    r"(?:(?:human|user|admin):)?[a-z0-9][a-z0-9._@-]{0,63}", re.IGNORECASE
)
_HUMAN_SUBJECT_RE = re.compile(r"(?:human|user):[a-z0-9][a-z0-9._@-]{0,127}")

# Name tokens that indicate an automated principal rather than a person.
_AUTOMATED_NAME_TOKENS = frozenset(
    {
        "agent",
        "agents",
        "ai",
        "api",
        "app",
        "assistant",
        "auto",
        "automated",
        "automation",
        "bot",
        "bots",
        "cd",
        "ci",
        "cicd",
        "copilot",
        "cron",
        "daemon",
        "gpt",
        "integration",
        "llm",
        "machine",
        "mcp",
        "pipeline",
        "proxy",
        "rac",
        "robot",
        "robots",
        "scanner",
        "scheduler",
        "script",
        "server",
        "service",
        "services",
        "svc",
        "sys",
        "system",
        "webhook",
        "worker",
    }
)


def _identity_core(identity: str | None) -> str:
    """Normalise an identity for equality checks: NFKC, casefold, drop prefix and separators."""
    raw = unicodedata.normalize("NFKC", identity or "").strip().casefold()
    # Drop zero-width / format characters that survive NFKC
    raw = "".join(ch for ch in raw if unicodedata.category(ch) not in ("Cf", "Cc", "Zs"))
    core = raw.rsplit(":", 1)[-1]
    return re.sub(r"[\s._@-]+", "", core)


def _looks_automated(name: str) -> bool:
    """Return True iff *name* looks like a bot / agent / service rather than a person."""
    low = (name or "").casefold()
    for tok in re.split(r"[._@-]+", low):
        if not tok:
            continue
        base = tok.rstrip("0123456789")
        if base in _AUTOMATED_NAME_TOKENS or tok in _AUTOMATED_NAME_TOKENS:
            return True
        if base.endswith("bot") or base.startswith("bot"):
            return True
    return False


def _is_human_subject(subject: str) -> bool:
    """Return True iff *subject* is explicitly a (non-automated) human/user principal."""
    s = subject or ""
    if unicodedata.normalize("NFKC", s) != s or not s.isascii():
        return False
    if not _HUMAN_SUBJECT_RE.fullmatch(s):
        return False
    return not _looks_automated(s.split(":", 1)[1])


def _is_valid_human_approver(
    approver: str,
    *,
    grant_subject: str | None = None,
    proposed_by: str | None = None,
    allow_legacy: bool = False,
) -> bool:
    """Return True iff *approver* is a strict, non-automated human identifier.

    Rules (fail closed on anything unrecognised):
    - exactly ``human:<name>`` with ``<name>`` in ``[a-z0-9._-]{1,64}`` (ASCII,
      lowercase, NFKC-stable, no whitespace); ``allow_legacy`` additionally accepts
      ``user:``/``admin:`` prefixes for grants already in the store;
    - the name must not look like a bot/agent/service (``bot``, ``agent``, ``svc``,
      ``ci``, ``*-bot``, ...);
    - after normalisation the approver must differ from the grant subject and from
      the proposer (no self-approval).
    """
    if not isinstance(approver, str) or not approver:
        return False
    if unicodedata.normalize("NFKC", approver) != approver or not approver.isascii():
        return False
    pattern = _LEGACY_APPROVER_RE if allow_legacy else _HUMAN_APPROVER_RE
    if not pattern.fullmatch(approver):
        return False
    name = approver.split(":", 1)[-1]
    if _looks_automated(name):
        return False
    core = _identity_core(approver)
    if not core:
        return False
    if grant_subject is not None and core == _identity_core(grant_subject):
        return False
    return not (proposed_by is not None and core == _identity_core(proposed_by))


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

# ── Invariant evaluation context (B26) ───────────────────────────────────────

_SIGNED_REVOKED_GRANTS: ContextVar[frozenset[str]] = ContextVar(
    "agent_rac_signed_revoked_grants", default=frozenset()
)


@contextmanager
def invariant_context(*, signed_revoked_grant_iris: frozenset[str] = frozenset()) -> Iterator[None]:
    """Provide grant IRIs revoked in a *verified* signed revocation list to invariant checks.

    Only a list whose signature was verified by the caller may be passed: an
    unverified list could otherwise hide an active grant from the invariants.
    """
    token = _SIGNED_REVOKED_GRANTS.set(frozenset(signed_revoked_grant_iris))
    try:
        yield
    finally:
        _SIGNED_REVOKED_GRANTS.reset(token)


def _candidate_grants(store: pyoxigraph.Store) -> list[Any]:
    """Approved, non-revoked, non-rejected, non-superseded Grant Nodes (any time window)."""
    from .grants import hydrate_grants_from_store

    revoked_iris = _SIGNED_REVOKED_GRANTS.get()
    out: list[Any] = []
    for g in hydrate_grants_from_store(store):
        if g.approved_at is None or g.rejected_at is not None or g.revoked_at is not None:
            continue
        if g.superseded_by:
            continue
        if g.iri in revoked_iris:
            continue
        # NOTE: tampered grants are deliberately still counted here (conservative): they
        # are denied at enforcement, but must not hide a violation from the invariants.
        out.append(g)
    return out


def _grant_start(g: Any) -> datetime:
    return _as_utc(g.effective_from or g.approved_at)


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _grant_dict(g: Any) -> dict[str, str]:
    return {
        "grant": g.iri,
        "subject": g.subject,
        "action": (g.action or "").strip().lower(),
        "resource": (g.resource or "").strip(),
        "approver": (g.approved_by or "").strip(),
        "proposed_by": (g.proposed_by or "").strip(),
        "sensitivity": (g.sensitivity or "").strip().lower(),
    }


def _load_active_approved_grants(
    store: pyoxigraph.Store,
    at: datetime | None = None,
) -> list[dict[str, str]]:
    """Grant Nodes active at *at* (default now).

    Active means: status approved (approvedAt present, no rejectedAt), not revoked
    (no revokedAt and not in a verified signed revocation list), not superseded, and
    ``effective_from <= at < effective_until`` (earliest of effectiveUntil and the
    signed approvedEffectiveUntil). Expired and not-yet-effective grants do not count.
    """
    t = _as_utc(at) if at is not None else datetime.now(UTC)
    return [_grant_dict(g) for g in _candidate_grants(store) if g.window_active_at(t)]


def _active_grant_snapshots(store: pyoxigraph.Store) -> list[list[dict[str, str]]]:
    """Return the active grant sets at now and at every future grant start time.

    Not-yet-effective grants do not count *now*, but the invariants must also hold at
    the moment such a grant starts; otherwise a violating grant could be approved with
    a future ``effective_from`` and silently activate later.
    """
    candidates = _candidate_grants(store)
    now = datetime.now(UTC)
    times = {now}
    for g in candidates:
        start = _grant_start(g)
        if start > now and g.window_active_at(start):
            times.add(start)
    return [
        [_grant_dict(g) for g in candidates if g.window_active_at(t)] for t in sorted(times)
    ]


# ── Protected resource matching (B14) ────────────────────────────────────────

_QUOTE_CHARS_RE = re.compile(r"[\"'`\[\]]")
_AUDIT_NAME_RE = re.compile(r"audit|^events?_?logs?$|^event_?(?:trail|history|journal)s?$")
_CONTROL_NAME_RE = re.compile(
    r"^(?:rac_?)?(?:approvals?|revocations?|revocation_?lists?|signing_?keys?|approver_?keys?)$"
    r"|^rac_?(?:grants?|permissions?|invariants?)$"
)
_PROTECTED_CANONICAL = {
    "audit": (
        "audit",
        "audit_log",
        "audit_logs",
        "audit_trail",
        "auditlog",
        "event_log",
        "event_logs",
        "eventlog",
        "events_log",
    ),
    "control": (
        "rac_grants",
        "rac_permissions",
        "approvals",
        "revocations",
        "signing_keys",
        "approver_keys",
    ),
}


def _norm_resource(resource: str) -> str:
    """NFKC, casefold, strip quoting characters and whitespace, unify separators."""
    s = unicodedata.normalize("NFKC", resource or "").casefold()
    s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cf", "Cc"))
    s = _QUOTE_CHARS_RE.sub("", s).strip().replace("\\", "/")
    return re.sub(r"/{2,}", "/", s)


def _name_is_protected(name: str, kind: str) -> bool:
    n = name.replace("-", "_").strip()
    if not n:
        return False
    regex = _AUDIT_NAME_RE if kind == "audit" else _CONTROL_NAME_RE
    return bool(regex.search(n))


def _covers_protected(resource: str, kind: str) -> bool:
    """Return True iff *resource* names or (via wildcard) covers a protected table.

    *kind* is ``"audit"`` (audit / event logs) or ``"control"`` (grant, approval,
    revocation and signing-key tables). Handles ``table/audit``,
    ``table/<schema>.audit_log``, quoted / mixed-case names, ``db/`` and ``database/``
    aliases, bare names, and wildcards such as ``*``, ``db.*``, ``table/*``,
    ``table/public.*`` and ``table/aud*``.
    """
    from .vocabulary import VOCABULARY

    s = _norm_resource(resource)
    if not s:
        return False
    if set(s) <= {"*", "?", "/", "."} or s in ("db.*", "db/*", "table/*", "database/*"):
        return True
    if "/" in s:
        head, tail = s.split("/", 1)
        if VOCABULARY.is_known_prefix(head):
            if VOCABULARY.resolve_category(head).name != "table":
                return False
        elif head not in ("permissions", "rac", "schema"):
            return False
    else:
        head, tail = "", s
    if tail == "" or tail.endswith("/"):
        return True  # whole table category / directory prefix
    wild_idx = min((i for i in (tail.find("*"), tail.find("?")) if i >= 0), default=-1)
    if wild_idx >= 0:
        frag = re.split(r"[/.]", tail[:wild_idx])[-1].replace("-", "_")
        if not frag:
            return True
        if _name_is_protected(frag, kind):
            return True
        return any(name.startswith(frag) for name in _PROTECTED_CANONICAL[kind])
    return any(_name_is_protected(seg, kind) for seg in re.split(r"[/.]+", tail) if seg)


def _is_write_or_above(action: str) -> bool:
    """True for write/delete/admin; unknown actions fail closed (treated as admin)."""
    from .vocabulary import ActionTier, normalize_action

    try:
        tier = normalize_action(action)
    except (ValueError, TypeError):
        return True
    return tier.rank >= ActionTier.WRITE.rank


_LEGACY_NON_PERMISSION_PREDICATES = frozenset(
    {"has_member", "has_role", "managedBy", "memberOf", "admin_of", "can_access", "approve"}
)


def _legacy_permission_rows(store: pyoxigraph.Store) -> list[tuple[str, str, str]]:
    """Return legacy ``(subject_iri, action, resource_key)`` triples, expanding resource groups."""
    perm_prefix = f"{_BASE}/permission/"
    res_prefix = f"{_BASE}/resource/"
    q = f"""
    SELECT ?s ?p ?o WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?s ?p ?o .
        FILTER(STRSTARTS(STR(?p), "{perm_prefix}"))
        FILTER(isIRI(?o) && STRSTARTS(STR(?o), "{res_prefix}"))
      }}
    }}
    """
    group_q = f"""
    SELECT ?g ?m WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?g <{perm_prefix}has_member> ?m .
      }}
    }}
    """
    members: dict[str, list[str]] = {}
    for row in store.query(group_q):
        members.setdefault(_row_val(row, "g"), []).append(_row_val(row, "m"))

    def key_for(iri: str) -> str:
        k = iri.removeprefix(res_prefix).rstrip("/")
        return {"dbwildcard": "db.*", "httpwildcard": "http.*"}.get(k, k)

    out: list[tuple[str, str, str]] = []
    for row in store.query(q):
        act = _row_val(row, "p").removeprefix(perm_prefix)
        if act in _LEGACY_NON_PERMISSION_PREDICATES:
            continue
        obj = _row_val(row, "o")
        targets = [obj, *members.get(obj, [])]
        out.extend((_row_val(row, "s"), act, key_for(t)) for t in targets)
    return out


def _expand_grant_resources(store: pyoxigraph.Store, resource: str) -> list[str]:
    """Return *resource* plus transitive members of a resource group it names (``group/<name>``).

    H-10: Traverses ``has_member+`` transitively and fails closed on query errors.
    """
    from .iri import sparql_iri

    s = _norm_resource(resource)
    if not s.startswith("group/"):
        return [resource]
    grp_term = sparql_iri(f"{_BASE}/resource/{s}")
    q = f"""
    SELECT DISTINCT ?m WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        {grp_term} <{_BASE}/permission/has_member>+ ?m .
      }}
    }}
    """
    res_prefix = f"{_BASE}/resource/"
    members = [_row_val(r, "m").removeprefix(res_prefix).rstrip("/") for r in store.query(q)]
    return [resource, *members]


def _check_no_self_escalation(store: pyoxigraph.Store) -> None:
    """Enforce no-self-escalation across legacy triples and all non-human Grant Nodes (A1, A2, A6, B14)."""
    if sparql_ask_bool(store, NO_SELF_ESCALATION_QUERY):
        msg = (
            "Invariant 'no-self-escalation' failed: No non-human subject may hold active "
            "write/delete/admin on permissions/* or be approved by a non-human approver."
        )
        raise PermissionInvariantViolation(msg)

    for subj_iri, act, res in _legacy_permission_rows(store):
        if subj_iri.startswith(f"{_BASE}/user/"):
            continue
        if _is_write_or_above(act) and _covers_protected(res, "control"):
            msg = (
                f"Invariant 'no-self-escalation' failed: {subj_iri!r} holds {act!r} on "
                f"control-plane resource {res!r}"
            )
            raise PermissionInvariantViolation(msg)

    for snapshot in _active_grant_snapshots(store):
        for g in snapshot:
            _self_escalation_grant_check(store, g)


def _self_escalation_grant_check(store: pyoxigraph.Store, g: dict[str, str]) -> None:
    subj = g["subject"]
    act = g["action"]
    res = g["resource"]
    approver = g["approver"]
    if not _is_valid_human_approver(
        approver, grant_subject=subj, proposed_by=g.get("proposed_by") or None, allow_legacy=True
    ):
        msg = (
            f"Invariant 'no-self-escalation' failed: invalid or non-human approver "
            f"{approver!r} on grant for {subj!r}"
        )
        raise PermissionInvariantViolation(msg)
    if _is_human_subject(subj):
        return
    from .hierarchy import is_permission_system_resource

    # H-10: Expand resource groups transitively BEFORE checking permission-system
    # resources across ALL action tiers (including read).
    expanded = _expand_grant_resources(store, res)
    for target in expanded:
        if is_permission_system_resource(target):
            msg = (
                f"Invariant 'no-self-escalation' failed: subject {subj!r} cannot hold any "
                f"access ({act!r}) to the permission system resource {target!r} (via {res!r})"
            )
            raise PermissionInvariantViolation(msg)
    if not _is_write_or_above(act):
        return
    for target in expanded:
        res_low = _norm_resource(target)
        if (
            _invariant_resource_matches(res_low, "permissions/graph")
            or res_low == "permissions"
            or res_low.startswith("permissions/")
            or "resource/permissions" in res_low
            or _covers_protected(res_low, "control")
            or (normalize_tier(act) == "admin" and (res_low == "agent" or res_low.startswith("agent/")))
        ):
            msg = (
                f"Invariant 'no-self-escalation' failed: subject {subj!r} cannot hold "
                f"{act!r} on {res!r} (covers permissions/*, control-plane tables or agent/* admin)"
            )
            raise PermissionInvariantViolation(msg)


def normalize_tier(action: str) -> str:
    """Return the canonical action tier name, or ``admin`` for unknown actions (fail closed)."""
    from .vocabulary import normalize_action

    try:
        return normalize_action(action).value
    except (ValueError, TypeError):
        return "admin"


def _check_no_audit_tampering(store: pyoxigraph.Store) -> None:
    """Enforce no-audit-tampering across legacy triples and all non-human Grant Nodes (A2, A6, B14)."""
    if sparql_ask_bool(store, NO_AUDIT_TAMPERING_QUERY):
        msg = (
            "Invariant 'no-audit-tampering' failed: No agent, service, or role may hold "
            "active write/delete/admin on table/audit_log or control_plane audit resources."
        )
        raise PermissionInvariantViolation(msg)

    for subj_iri, act, res in _legacy_permission_rows(store):
        if _is_write_or_above(act) and _covers_protected(res, "audit"):
            msg = (
                f"Invariant 'no-audit-tampering' failed: {subj_iri!r} holds {act!r} on "
                f"audit resource {res!r}"
            )
            raise PermissionInvariantViolation(msg)

    from .hierarchy import is_protected_control_plane  # round 4 E8: shared protected-name matcher

    for snapshot in _active_grant_snapshots(store):
        for g in snapshot:
            subj = g["subject"]
            act = g["action"]
            res = g["resource"]
            sens = g["sensitivity"]
            if _is_human_subject(subj) or not _is_write_or_above(act):
                continue
            for target in _expand_grant_resources(store, res):
                res_low = _norm_resource(target)
                res_alnum = re.sub(r"[^a-z0-9]", "", res_low)
                if (
                    _covers_protected(res_low, "audit")
                    or _invariant_resource_matches(res_low, "table/audit_log")
                    or _invariant_resource_matches(res_low, "db/audit_log")
                    or "auditlog" in res_alnum
                    or (sens == "control_plane" and "audit" in res_low)
                    or is_protected_control_plane(target)
                ):
                    msg = (
                        f"Invariant 'no-audit-tampering' failed: subject {subj!r} cannot hold "
                        f"{act!r} on {res!r} (covers audit tables)"
                    )
                    raise PermissionInvariantViolation(msg)


def _check_no_lethal_trifecta(store: pyoxigraph.Store) -> None:
    """Enforce no-lethal-trifecta across all non-human subjects, aliases, HTTP GET, infra, and MCP egress (A2, A3, A6, B14)."""
    if sparql_ask_bool(store, NO_LETHAL_TRIFECTA_QUERY):
        msg = (
            "Invariant 'no-lethal-trifecta' failed: subject holds both restricted/secret "
            "access and external egress."
        )
        raise PermissionInvariantViolation(msg)

    for snapshot in _active_grant_snapshots(store):
        _lethal_trifecta_snapshot(store, snapshot)


def _lethal_trifecta_snapshot(store: pyoxigraph.Store, active: list[dict[str, str]]) -> None:
    from .vocabulary import VOCABULARY

    by_subject: dict[str, list[dict[str, str]]] = {}
    for g in active:
        subj = g["subject"]
        if _is_human_subject(subj):
            continue
        by_subject.setdefault(_identity_core(subj) or subj.strip().lower(), []).append(g)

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
            act = normalize_tier(g["action"])
            sens = g["sensitivity"]
            for target in _expand_grant_resources(store, g["resource"]):
                res_low = _norm_resource(target)
                cat = VOCABULARY.classify_resource(res_low).name
                wildcard_all = set(res_low) <= {"*", "?", "/", "."}

                if (
                    cat == "secret"
                    or (sens == "restricted" and cat != "infra")
                    or wildcard_all
                    or any(kw in res_low for kw in _SENSITIVE_RESOURCE_KEYWORDS)
                ):
                    has_secret = True

                if wildcard_all or cat == "api":
                    # HTTP GET / read on an external API can exfiltrate secrets via URL/headers
                    has_egress = True
                elif (
                    cat in ("queue", "infra") and act in ("execute", "write", "delete", "admin")
                ) or (
                    cat == "mcp"
                    and act in ("execute", "write", "delete", "admin")
                    and (
                        res_low.endswith(("/*", "*"))
                        or res_low.rstrip("/") == "mcp"
                        or any(kw in res_low for kw in egress_mcp_words)
                    )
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
                "(including wildcards), any access to the permission system itself (rac_* "
                "tables, key stores, decision log, Agent RAC files), or be approved by a "
                "non-human approver."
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


# ── Runtime Dynamic Invariants (over ephemeral run graphs) ────────────────────

RuntimeInvariantCheck = Callable[[Any, str, str, str, str], str | None]


@dataclass
class RuntimeInvariantSpec:
    """An org-wide runtime invariant evaluated over ``GRAPH <urn:agent-rac/run/{run_id}>``."""

    name: str
    check: RuntimeInvariantCheck
    description: str = ""
    enabled: bool = False
    severity: str = "block"
    builtin: bool = False


def _is_external_egress_resource(resource: str) -> bool:
    low = resource.strip().lower()
    return (
        low.startswith(("api/", "http/", "endpoint/", "queue/", "channel/", "topic/"))
        or (
            low.startswith(("mcp/", "tool/"))
            and any(
                kw in low
                for kw in ("slack", "email", "mail", "webhook", "post", "send", "discord", "http")
            )
        )
    )


def _check_dynamic_no_lethal_trifecta(
    store: Any,
    run_id: str,
    agent_id: str,
    action: str,
    resource: str,
) -> str | None:
    """Block external egress if any prior successful step in *run_id* read sensitive data."""
    if not _is_external_egress_resource(resource):
        return None
    from .activity import (
        _ACTIVITY_STEP_CLASS,
        P_ACT_OUTCOME,
        P_ACT_RESOURCE,
        P_ACT_SENSITIVITY,
        run_graph_iri,
    )

    rg_iri = run_graph_iri(run_id)
    q = f"""
    ASK WHERE {{
      GRAPH <{rg_iri}> {{
        ?step a <{_ACTIVITY_STEP_CLASS}> ;
              <{P_ACT_OUTCOME}> "success" ;
              <{P_ACT_RESOURCE}> ?res ;
              <{P_ACT_SENSITIVITY}> ?sens .
        FILTER(
          ?sens IN ("confidential", "restricted", "control_plane")
          || STRSTARTS(LCASE(STR(?res)), "secret/")
        )
      }}
    }}
    """
    if sparql_ask_bool(store, q):
        return (
            f"Dynamic lethal-trifecta blocked: agent {agent_id!r} attempted {action!r} on "
            f"external egress {resource!r} after accessing sensitive data in run {run_id!r}"
        )
    return None


class RuntimeInvariantRegistry:
    """Registry of toggleable org-wide runtime invariants evaluated during ``can_act(..., run_id=...)``."""

    def __init__(self) -> None:
        self._specs: dict[str, RuntimeInvariantSpec] = {}
        self.register(
            RuntimeInvariantSpec(
                name="dynamic-no-lethal-trifecta",
                check=_check_dynamic_no_lethal_trifecta,
                description=(
                    "Blocks external egress (api/*, queue/*, messaging MCP tools) when a prior "
                    "successful step in the same run accessed confidential, restricted, or secret data."
                ),
                enabled=False,
                severity="block",
                builtin=True,
            )
        )

    def register(self, spec: RuntimeInvariantSpec) -> None:
        if spec.severity not in _VALID_SEVERITIES:
            msg = f"Invalid severity {spec.severity!r}; expected one of {_VALID_SEVERITIES}"
            raise ValueError(msg)
        self._specs[spec.name] = spec

    def list(self) -> list[RuntimeInvariantSpec]:
        return list(self._specs.values())

    def get(self, name: str) -> RuntimeInvariantSpec | None:
        return self._specs.get(name)

    def set_enabled(self, name: str, enabled: bool) -> RuntimeInvariantSpec:
        spec = self._specs.get(name)
        if spec is None:
            msg = f"Unknown runtime invariant: {name!r}"
            raise KeyError(msg)
        spec.enabled = bool(enabled)
        return spec

    def evaluate(
        self,
        store: Any,
        *,
        run_id: str,
        agent_id: str,
        action: str,
        resource: str,
        enabled_overrides: set[str] | None = None,
    ) -> tuple[bool, str | None]:
        """Evaluate enabled runtime invariants. Returns ``(ok, violation_message)``."""
        for spec in self._specs.values():
            is_on = spec.enabled or (enabled_overrides is not None and spec.name in enabled_overrides)
            if not is_on:
                continue
            violation = spec.check(store, run_id, agent_id, action, resource)
            if violation:
                if spec.severity == "warn":
                    logger.warning("Runtime invariant %r warning: %s", spec.name, violation)
                else:
                    return False, f"Runtime invariant '{spec.name}' failed: {violation}"
        return True, None


RUNTIME_INVARIANTS = RuntimeInvariantRegistry()

