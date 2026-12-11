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

from typing import Any, Literal

Recommendation = Literal["review", "reject", "blocked"]
RECOMMENDATIONS: tuple[Recommendation, ...] = ("review", "reject", "blocked")
_RANK = {r: i for i, r in enumerate(RECOMMENDATIONS)}

_EGRESS_CATEGORIES = frozenset({"api", "queue"})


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
    data_scope: Any = None,
    onboarding_facts: Any = None,
) -> tuple[Recommendation, list[str]]:
    """Return ``(recommendation, reasons)`` for one proposed grant.

    *data_scope* is the requested row/column scope (``DataScope`` or None).
    *onboarding_facts* is a set of facts found while onboarding the agent's database:
    ``admin_key`` (the agent holds a key that skips row rules) and
    ``row_protection_off`` (the table has row-level security turned off).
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
        if category == "secret":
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

    # Row and column scope (onboarding warnings; a person decides).
    facts = {str(f) for f in (onboarding_facts or ())}
    if not human and "admin_key" in facts:
        flag(
            "reject",
            "This is a master key that skips all row rules. Give the agent a key limited "
            "to one user.",
        )
    if not human and category == "table":
        rows = getattr(getattr(data_scope, "rows", None), "value", None)
        if rows in ("person", "filter") and "row_protection_off" in facts:
            flag(
                "reject",
                "This table does not protect rows. The agent would see every customer's rows "
                "until the database rules are applied.",
            )
        if rows in (None, "all") and sensitivity in ("confidential", "restricted", "secret"):
            flag("review", "This agent will see every customer's records.")
        if data_scope is None:
            flag(
                "review",
                "Whole table: every row and every column. Narrow it with a row and column "
                "scope, or choose all columns on purpose.",
            )
        if data_scope is not None and data_scope.missing_link():
            flag("review", "Choose how a row links to a person before approving.")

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
    "RECOMMENDATIONS",
    "Recommendation",
    "assess_proposal",
    "normalize_recommendation",
    "stricter",
]
