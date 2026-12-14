"""The one place that decides whether a stored grant counts at a given time.

Three readers used to repeat these checks, each with a different subset: the access
decision (``GrantStore._subject_decision_detail``), the row/column scope check and the
PostgreSQL compiler. A grant that one of them skipped (revoked, unsigned, too long) could
still count in another. All of them now call ``resolve_grant_policy`` once and
``grant_refusal`` per grant.

What stays with each reader is what it does with the grants that count: the decision
picks allow / approval_required / deny, the scope check reads the scopes of the grants
the decision matched, and the compiler keeps only standing grants.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import decision_log as dl


@dataclass(frozen=True)
class GrantPolicy:
    """Signature, revocation-list and TTL policy, resolved once per evaluation."""

    require_signed: bool
    trusted_keys: dict[str, Any] = field(default_factory=dict)
    max_ttl: int | None = None
    revoked: dict[str, datetime | None] = field(default_factory=dict)
    store_id: str | None = None
    # (rule, detail) when nothing may count at all (fail closed).
    stop: tuple[str, str] | None = None


def resolve_grant_policy(graph: Any) -> GrantPolicy:
    """Read the graph's signing policy and, when signing is required, its verified SRL."""
    require_signed, trusted_keys, max_ttl = graph._resolve_signature_policy()
    if not require_signed:
        return GrantPolicy(require_signed=False, max_ttl=max_ttl)
    if not trusted_keys:
        return GrantPolicy(
            require_signed=True,
            max_ttl=max_ttl,
            stop=(dl.RULE_NO_TRUSTED_KEYS, "Signed approvals required but no trusted keys"),
        )
    ok, revoked = graph.grant_store._verified_revoked_grant_map(trusted_keys)
    if not ok:
        return GrantPolicy(
            require_signed=True,
            trusted_keys=trusted_keys,
            max_ttl=max_ttl,
            stop=(
                dl.RULE_REVOCATION_LIST_UNVERIFIED,
                "Signed revocation list or its watermark could not be verified",
            ),
        )
    return GrantPolicy(
        require_signed=True,
        trusted_keys=trusted_keys,
        max_ttl=max_ttl,
        revoked=revoked,
        store_id=graph.store_id,
    )


def grant_refusal(g: Any, policy: GrantPolicy, t: datetime) -> tuple[str, str] | None:
    """Why grant *g* does not count at *t* under *policy*, or None when it counts.

    Checks, in order: the signed revocation list, the active window (status, start, end,
    revocation), the approval signature, and the signed maximum duration. It does not
    check the subject, resource or action: those depend on the request.
    """
    from .grants import _ensure_utc, _iso_opt

    if g.grant_id in policy.revoked:
        revoked_at = policy.revoked[g.grant_id]
        if revoked_at is None or t >= _ensure_utc(revoked_at):
            return (
                dl.CAND_REVOKED,
                "In signed revocation list"
                + (f" since {revoked_at.isoformat()}" if revoked_at else ""),
            )
    if not g.is_active_at(t):
        return (
            dl.CAND_OUTSIDE_WINDOW,
            (
                f"status={g.status.value} from={_iso_opt(g.effective_from)} "
                f"until={_iso_opt(g.effective_until)} revoked_at={_iso_opt(g.revoked_at)}"
            ),
        )
    if policy.require_signed and (
        g.approval_signed is False
        or not g.verify_signature(policy.trusted_keys, store_id=policy.store_id)
    ):
        return (
            dl.CAND_SIGNATURE_INVALID,
            "Approval unsigned" if g.approval_signed is False else "Signature did not verify",
        )
    if policy.max_ttl is not None:
        if g.approved_effective_until is None or g.effective_from is None:
            return (dl.CAND_TTL_EXCEEDED, "Grant has no signed start or end date")
        duration = (
            _ensure_utc(g.approved_effective_until) - _ensure_utc(g.effective_from)
        ).total_seconds()
        if duration > policy.max_ttl:
            return (
                dl.CAND_TTL_EXCEEDED,
                f"Signed duration {int(duration)}s exceeds max {policy.max_ttl}s",
            )
    return None


__all__ = ["GrantPolicy", "grant_refusal", "resolve_grant_policy"]
