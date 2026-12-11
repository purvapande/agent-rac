"""Screening of proposed grants during onboarding.

Every proposal gets an advisory recommendation for the human admin:

- ``review``: nothing stands out; a person still decides.
- ``reject``: the system recommends not permitting this. A person may still approve it,
  but must confirm they read the reasons.
- ``blocked``: a permanent rule refuses it. No one can approve it for an agent.

The recommendation is computed by the system itself when the proposal is staged. A
proposer (a scanner, or Claude running the onboarding skill) may add its own flags, but
flags can only make the recommendation stricter, never looser. The recommendation is
advisory: it never changes what ``evaluate_access`` decides.
"""

from __future__ import annotations

import re
from typing import Any, Literal

Recommendation = Literal["review", "reject", "blocked"]
RECOMMENDATIONS: tuple[Recommendation, ...] = ("review", "reject", "blocked")
_RANK = {r: i for i, r in enumerate(RECOMMENDATIONS)}

_EGRESS_CATEGORIES = frozenset({"api", "queue"})

# Names of settings that usually hold an admin ("master") database key: one that skips
# every row rule, for example a Supabase service_role key or a superuser login.
_ADMIN_KEY_NAME_RE = re.compile(
    r"(SERVICE[_-]?ROLE|SUPABASE[_-]?(SERVICE|SECRET)[_-]?KEY|SUPER[_-]?USER"
    r"|(^|_)ADMIN[_-]?(KEY|TOKEN|PASSWORD|PASS|SECRET|DATABASE[_-]?URL|DB[_-]?URL|DSN)"
    r"|(DB|DATABASE|PG|POSTGRES)[_-]?ADMIN|POSTGRES[_-]?PASSWORD|ROOT[_-]?PASSWORD"
    r"|MASTER[_-]?(KEY|PASSWORD))",
    re.IGNORECASE,
)
ADMIN_KEY_REASON = (
    "This is a master key that skips all row rules. Give the agent a key limited to one user."
)
ROW_PROTECTION_OFF_REASON = (
    "This table does not protect rows. The agent would see every customer's rows until the "
    "database rules are applied."
)
WHOLE_TABLE_SENSITIVE_REASON = "This agent will see every customer's records."
NO_COLUMNS_REASON = (
    "No columns are listed, so the agent would see every column and every row. List the "
    "columns it needs; every other column stays hidden."
)
NO_ROW_LINK_REASON = "Choose how a row links to a person before approving."


def is_admin_key_name(name: str) -> bool:
    """True when a setting's name says it holds an admin database key."""
    return bool(_ADMIN_KEY_NAME_RE.search(name or ""))


_ADMIN_DB_USERS = frozenset({"postgres", "supabase_admin", "root", "admin", "rdsadmin", "sa"})
_ADMIN_JWT_ROLES = frozenset({"service_role", "supabase_admin", "postgres"})
_DB_URL_RE = re.compile(
    r"^\s*['\"]?(?:postgres(?:ql)?|mysql|mssql|sqlserver)(?:\+\w+)?://([^:@/\s]+)[:@]",
    re.IGNORECASE,
)


def is_admin_key_value(value: str) -> bool:
    """True when a setting's value is an admin database key.

    Recognises a JSON Web Token whose ``role`` is ``service_role`` (Supabase) and database
    URLs that log in as a superuser account such as ``postgres``. The value itself is never
    stored or shown.
    """
    import base64
    import json

    v = (value or "").strip().strip("'\"")
    if not v:
        return False
    m = _DB_URL_RE.match(v)
    if m:
        return m.group(1).lower() in _ADMIN_DB_USERS
    parts = v.split(".")
    if len(parts) == 3 and all(parts):
        try:
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        except (ValueError, TypeError):
            return False
        if isinstance(payload, dict):
            role = payload.get("role")
            return isinstance(role, str) and role.lower() in _ADMIN_JWT_ROLES
    return False


def admin_key_resource(resource: str) -> bool:
    """True for ``secret/<NAME>`` resources whose name marks an admin database key."""
    res = (resource or "").strip()
    return res.lower().startswith("secret/") and is_admin_key_name(res.split("/", 1)[1])


def stricter(a: Recommendation, b: Recommendation) -> Recommendation:
    return a if _RANK[a] >= _RANK[b] else b


def normalize_recommendation(raw: Any) -> Recommendation | None:
    if not isinstance(raw, str):
        return None
    v = raw.strip().lower()
    aliases = {"approve": "review", "ok": "review", "deny": "reject", "cross": "reject"}
    v = aliases.get(v, v)
    return v if v in _RANK else None  # type: ignore[return-value]


def assess_proposal(
    subject: str,
    action: str,
    resource: str,
    *,
    sensitivity: str | None = None,
    existing_grants: list[Any] | None = None,
    proposer_recommendation: str | None = None,
    proposer_reasons: list[str] | None = None,
    row_scope: Any = None,
    table_security: dict[str, Any] | None = None,
) -> tuple[Recommendation, list[str]]:
    """Return ``(recommendation, reasons)`` for one proposed grant.

    *row_scope* is the grant's ``RowScope`` (or ``None``); *table_security* is what
    onboarding read from the database catalog (``{"row_security": bool}``), if anything.
    """
    from .hierarchy import (
        is_permission_system_resource,
        is_protected_control_plane,
        resource_sensitivity,
    )
    from .invariants import _is_human_subject
    from .vocabulary import VOCABULARY, ActionTier, normalize_action

    reasons: list[str] = []
    level: Recommendation = "review"
    res = (resource or "").strip()
    human = _is_human_subject(subject)
    try:
        tier = normalize_action(action)
    except ValueError:
        tier = ActionTier.ADMIN
    try:
        category = VOCABULARY.classify_resource(res).name
    except ValueError:
        category = "unknown"

    try:
        # Name-based detection (.env, id_rsa, ssn columns...) can only raise sensitivity.
        detected = resource_sensitivity(res).value
    except (ValueError, TypeError):
        detected = None
    if detected in ("restricted", "secret") and sensitivity not in ("restricted", "secret"):
        sensitivity = detected

    def flag(lvl: Recommendation, why: str) -> None:
        nonlocal level
        level = stricter(level, lvl)
        reasons.append(why)

    # Permanent rules: approval is impossible for an agent.
    if not human and is_permission_system_resource(res):
        flag("blocked", "Agents may never access the permission system itself.")
    if not human and tier.rank >= ActionTier.WRITE.rank and is_protected_control_plane(res):
        flag("blocked", "Agents may never change protected system tables such as audit logs.")

    # Strong recommendations: a person may still approve after reading the reason.
    if not human:
        if res == "*" or "*" in res:
            flag("reject", "Wildcard resource: it covers far more than the agent was seen using.")
        if tier == ActionTier.ADMIN:
            flag("reject", "Admin rights: agents rarely need full control.")
        if tier == ActionTier.DELETE:
            flag("reject", "Delete rights: data loss cannot be undone.")
        if admin_key_resource(res):
            flag("reject", ADMIN_KEY_REASON)
        elif category == "secret":
            flag("reject", "Secrets or credentials: agents should get scoped tokens, not raw secrets.")
        elif sensitivity in ("restricted", "secret"):
            flag("reject", f"Highly sensitive resource (sensitivity: {sensitivity}).")
        if category == "infra" and tier.rank >= ActionTier.EXECUTE.rank:
            flag("reject", "Runs commands or changes infrastructure.")
        # Lethal trifecta: sensitive data plus a way to send it out.
        if existing_grants:
            mine = [
                g
                for g in existing_grants
                if getattr(g, "subject", None) == subject
                and getattr(getattr(g, "status", None), "value", None) in ("approved", "proposed")
            ]
            sensitive_here = category == "secret" or sensitivity in ("restricted", "secret")
            egress_here = category in _EGRESS_CATEGORIES
            for g in mine:
                try:
                    g_cat = VOCABULARY.classify_resource(g.resource).name
                except ValueError:
                    continue
                g_sensitive = g_cat == "secret" or getattr(g, "sensitivity", None) in (
                    "restricted",
                    "secret",
                )
                if (sensitive_here and g_cat in _EGRESS_CATEGORIES) or (egress_here and g_sensitive):
                    flag(
                        "reject",
                        "Together with this agent's other grants it would mix sensitive data "
                        f"with outbound access ({g.resource}). The lethal-trifecta rule may "
                        "block approval.",
                    )
                    break

    # Row and column scope on tables (advisory; approval rules are enforced elsewhere).
    if not human and res.lower().startswith("table/"):
        sensitive = sensitivity in ("confidential", "restricted", "secret")
        if row_scope is None:
            flag("review", NO_COLUMNS_REASON)
            if sensitive:
                flag("review", WHOLE_TABLE_SENSITIVE_REASON)
        else:
            rows = getattr(row_scope, "rows", "all")
            if rows == "all" and sensitive:
                flag("review", WHOLE_TABLE_SENSITIVE_REASON)
            if rows == "person" and getattr(row_scope, "person_source", None) is None:
                flag("review", NO_ROW_LINK_REASON)
            if (
                rows in ("person", "filter")
                and isinstance(table_security, dict)
                and table_security.get("row_security") is False
            ):
                flag("reject", ROW_PROTECTION_OFF_REASON)

    # The proposer may only make it stricter.
    extra = normalize_recommendation(proposer_recommendation)
    if extra is not None and _RANK[extra] > _RANK["review"]:
        given = [r.strip() for r in proposer_reasons or [] if isinstance(r, str) and r.strip()]
        lvl: Recommendation = "reject" if extra == "blocked" else extra
        # A proposer cannot invent a permanent block; it is shown as a strong "reject".
        flag(lvl, "Flagged during onboarding: " + ("; ".join(given) if given else "no reason given"))
    elif proposer_reasons and level != "review":
        reasons.extend(r for r in proposer_reasons if isinstance(r, str) and r.strip())

    return level, reasons[:12]


__all__ = [
    "ADMIN_KEY_REASON",
    "NO_COLUMNS_REASON",
    "NO_ROW_LINK_REASON",
    "RECOMMENDATIONS",
    "ROW_PROTECTION_OFF_REASON",
    "WHOLE_TABLE_SENSITIVE_REASON",
    "Recommendation",
    "admin_key_resource",
    "assess_proposal",
    "is_admin_key_name",
    "is_admin_key_value",
    "normalize_recommendation",
    "stricter",
]
