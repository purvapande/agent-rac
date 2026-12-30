"""Reified temporal Grant Nodes and immutable permission lifecycle engine.

Every permission grant is stored as an RDF node ``<{_BASE}/grant/{uuid}>`` inside
``GRAPH <{GRAPH_IRI}>``. Lifecycle transitions (approve, reject, revoke, supersede)
are strictly append-only: triples are never deleted from committed grants, so
``can_act(..., at=past_timestamp)`` and ``list_grants(as_of=past_timestamp)``
reconstruct historical access decisions accurately.
"""

from __future__ import annotations

import logging
import re
import unicodedata
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote as _url_quote

import pyoxigraph
from pydantic import BaseModel, Field

from .data_scope import (
    DATA_SCOPE_INVALID,
    DataScope,
    coerce_data_scope,
)
from .decision_log import CandidateOutcome, DecisionRecord, SubjectDecision
from .invariants import _BASE, GRAPH_IRI, run_all_invariants
from .paths import OUTSIDE_PREFIX, canonical_code_path
from .vocabulary import ActionTier, SensitivityLevel, action_satisfies, normalize_action

if TYPE_CHECKING:
    from .graph import PermissionGraph
    from .sparql_store import SparqlStore

logger = logging.getLogger(__name__)

# E11: bound proposal growth. Override per graph by setting
# ``graph.max_pending_proposals_per_subject`` / ``graph.max_proposal_text_length``.
DEFAULT_MAX_PENDING_PROPOSALS_PER_SUBJECT = 50
DEFAULT_MAX_PROPOSAL_TEXT_LENGTH = 4096


class ProposalLimitExceededError(ValueError):
    """Raised when a subject already has the maximum number of pending proposals."""

_GRANT_NS = f"{_BASE}/grant"
_GP = f"{_BASE}/grant/prop"
_RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_GRANT_CLASS = f"{_BASE}/Grant"
_XSD_DATETIME = pyoxigraph.NamedNode("http://www.w3.org/2001/XMLSchema#dateTime")

# Grant node property IRIs
P_SUBJECT = f"{_GP}/subject"
P_SUBJECT_NODE = f"{_GP}/subjectNode"
P_ACTION = f"{_GP}/action"
P_RESOURCE = f"{_GP}/resource"
P_RESOURCE_NODE = f"{_GP}/resourceNode"


def _agent_node_iri(subject: str) -> str | None:
    """Return canonical ``urn:agent-rac/agent/<slug>`` IRI for an agent subject."""
    if not subject.startswith("agent:"):
        return None
    slug = _url_quote(subject.removeprefix("agent:"), safe="@-._~")
    return f"{_BASE}/agent/{slug}"


def _resource_node_iri(resource: str) -> str:
    """Return canonical ``urn:agent-rac/resource/<key>`` IRI for any resource.

    Wildcard folder patterns ending in ``/*`` or ``/**`` resolve to their
    owning directory resource node so folder grants link directly to the
    registered directory node instead of creating a duplicate ``%2A`` node.
    The global wildcard ``*`` has no owning directory, so it links to the
    resource root.
    """
    if resource == "*":
        return f"{_BASE}/resource"
    base = resource
    while base.endswith(("/**", "/*")):
        base = base.rsplit("/", 1)[0]
    key = _url_quote(base, safe="/:@-._~")
    return f"{_BASE}/resource/{key}"
P_STATUS = f"{_GP}/status"
P_EFFECTIVE_FROM = f"{_GP}/effectiveFrom"
P_EFFECTIVE_UNTIL = f"{_GP}/effectiveUntil"
P_PROPOSED_BY = f"{_GP}/proposedBy"
P_PROPOSED_AT = f"{_GP}/proposedAt"
P_APPROVED_BY = f"{_GP}/approvedBy"
P_APPROVED_AT = f"{_GP}/approvedAt"
P_REVOKED_BY = f"{_GP}/revokedBy"
P_REVOKED_AT = f"{_GP}/revokedAt"
P_REJECTED_BY = f"{_GP}/rejectedBy"
P_REJECTED_AT = f"{_GP}/rejectedAt"
P_REJECTION_REASON = f"{_GP}/rejectionReason"
P_SUPERSEDES = f"{_GP}/supersedes"
P_SUPERSEDED_BY = f"{_GP}/supersededBy"
P_RISK_LEVEL = f"{_GP}/riskLevel"
P_EVIDENCE = f"{_GP}/evidence"
P_REASONING = f"{_GP}/reasoning"
P_SENSITIVITY = f"{_GP}/sensitivity"
P_APPROVAL_SIGNATURE = f"{_GP}/approvalSignature"
P_APPROVAL_KEY_ID = f"{_GP}/approvalKeyId"
P_APPROVED_EFFECTIVE_FROM = f"{_GP}/approvedEffectiveFrom"
P_APPROVED_EFFECTIVE_UNTIL = f"{_GP}/approvedEffectiveUntil"
P_EXECUTION_MODE = f"{_GP}/executionMode"
# E14: the proposer's requested risk / execution mode are stored separately and are
# never inherited by an approval. The effective P_RISK_LEVEL / P_EXECUTION_MODE triples
# are written only by the approver.
P_REQUESTED_RISK_LEVEL = f"{_GP}/requestedRiskLevel"
P_REQUESTED_EXECUTION_MODE = f"{_GP}/requestedExecutionMode"
# Records whether the approval carried an Ed25519 signature ("signed") or not ("unsigned").
P_APPROVAL_SIGNED = f"{_GP}/approvalSigned"
# Advisory onboarding screening ("review" | "reject" | "blocked") and its reasons (JSON list).
# Never read by evaluation; only shown to the human admin.
P_RECOMMENDATION = f"{_GP}/recommendation"
P_RECOMMENDATION_REASONS = f"{_GP}/recommendationReasons"
# Column scope (data_scope.py): requested by the proposer, final at approval.
P_DATA_SCOPE = f"{_GP}/dataScope"
P_REQUESTED_DATA_SCOPE = f"{_GP}/requestedDataScope"
# Parameter-level ABAC constraints (param_constraints.py) stored as JSON literal on GrantNode.
P_PARAM_CONSTRAINTS = f"{_GP}/paramConstraints"
_REVOCATION_LIST_IRI = f"{_BASE}/revocation-list"
P_REVOCATION_LIST_JSON = f"{_GP}/revocationListJson"


class GrantStatus(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ExecutionMode(StrEnum):
    """Runtime execution policy for an approved grant."""

    STANDING = "standing"
    REQUIRE_HUMAN_APPROVAL = "require_human_approval"


# One onboarding flow: once startup has switched the rule on, only an open onboarding
# run (a per-run onboarding agent, limited to one agent and started by a person) may file
# grant proposals. The rule is kept in the store's config graph.
CONFIG_GRAPH_IRI = f"{_BASE}/config"
P_ONBOARDING_REQUIRED = f"{_BASE}/config/onboardingRunsRequired"
# Retired: the store-wide onboarding agent of earlier builds. Read only to retire it.
P_ONBOARDING_AGENT = f"{_BASE}/config/onboardingAgent"
_CONFIG_NODE = f"{_BASE}/config/system"
ONBOARDING_AGENT_PREFIX = "agent:rac-onboarding-"

# Proposal refusal codes (also written to the decision log).
PROPOSAL_REFUSED_PERMISSION_SYSTEM = "PERMISSION_SYSTEM_REFUSED"
PROPOSAL_REFUSED_PROPOSER = "PROPOSER_NOT_ALLOWED"
PROPOSAL_REFUSED_SELF_GRANT = "ONBOARDING_AGENT_SELF_GRANT"
PROPOSAL_REFUSED_SCOPE = "ONBOARDING_SCOPE"
PROPOSAL_REFUSED_SESSION_CLOSED = "ONBOARDING_SESSION_CLOSED"
PROPOSAL_ONBOARDING_RUN_REQUIRED = "ONBOARDING_RUN_REQUIRED"

# Per-run onboarding agents (one per "Onboard Agent" run). Each may propose only for the
# agent it was created for, and only until it is closed or expires.
_ONB_SESSION_NS = f"{_BASE}/config/onboarding/"
P_ONB_ID = f"{_BASE}/config/onboarding/id"
P_ONB_SCOPE = f"{_BASE}/config/onboarding/scope"
P_ONB_AGENT_NODE = f"{_BASE}/config/onboarding/agentNode"
P_ONB_CREATED_AT = f"{_BASE}/config/onboarding/createdAt"
P_ONB_CREATED_BY = f"{_BASE}/config/onboarding/createdBy"
P_ONB_EXPIRES_AT = f"{_BASE}/config/onboarding/expiresAt"
P_ONB_CLOSED_AT = f"{_BASE}/config/onboarding/closedAt"
DEFAULT_ONBOARDING_SESSION_TTL = timedelta(hours=1)


class OnboardingSession(BaseModel):
    """An onboarding agent created for one onboarding run."""

    agent_id: str
    scope: str
    created_at: datetime
    created_by: str
    expires_at: datetime
    closed_at: datetime | None = None

    def active(self, at: datetime | None = None) -> bool:
        t = _ensure_utc(at or _utcnow())
        return self.closed_at is None and t < _ensure_utc(self.expires_at)


def _propose_gate_mark(
    subject: str, action: str, resource: str, sensitivity: str | None
) -> tuple[str, list[str]]:
    """Screen a proposal before it is stored. ``blocked`` means refuse it outright."""
    from .screening import assess_proposal

    return assess_proposal(subject, action, resource, sensitivity=sensitivity)


@contextmanager
def proposer_for(
    graph: Any, subject: str, proposed_by: str, *, created_by: str | None = None
) -> Iterator[str]:
    """Yield the identity to file proposals for *subject* as.

    - *proposed_by* is an onboarding run already: use it.
    - The store requires onboarding runs: open one for *subject*, started by
      *created_by*, and close it on exit. This is the same flow as the Onboard button.
    - Otherwise (a library graph that never ran startup): use *proposed_by*.
    """
    if proposed_by.startswith(ONBOARDING_AGENT_PREFIX):
        yield proposed_by
        return
    required = getattr(graph, "onboarding_runs_required", None)
    if not (callable(required) and required()):
        yield proposed_by
        return
    run = graph.start_onboarding_session(subject, created_by=created_by or "human:unknown")
    try:
        yield run.agent_id
    finally:
        graph.close_onboarding_session(run.agent_id)


class ProposalRefusedError(ValueError):
    """A proposal was refused outright and never reached the review queue."""

    def __init__(self, code: str, message: str, decision_id: str | None = None) -> None:
        super().__init__(f"{message} (decision {decision_id})" if decision_id else message)
        self.code = code
        self.decision_id = decision_id


class DataScopeError(ValueError):
    """A column scope cannot be used (for example it is not on one named table)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _read_scope(value: Any) -> DataScope | None:
    """``coerce_data_scope`` with any unreadable scope refused as ``DATA_SCOPE_INVALID``."""
    try:
        return coerce_data_scope(value)
    except (ValueError, TypeError) as exc:
        errors = getattr(exc, "errors", None)
        if callable(errors):
            first = errors()[0] if errors() else {}
            where = ".".join(str(p) for p in first.get("loc", ()))
            detail = f"{where}: {first.get('msg', exc)}" if where else str(first.get("msg", exc))
        else:
            detail = str(exc)
        raise DataScopeError(DATA_SCOPE_INVALID, f"Invalid column scope ({detail})") from exc


def _parse_param_constraints_checked(raw: str | None, reasons: list[str]) -> list[Any]:
    if not raw:
        return []
    try:
        from .param_constraints import coerce_param_constraints

        return [c.model_dump(mode="json") for c in coerce_param_constraints(raw)]
    except Exception:  # noqa: BLE001
        reasons.append("unparsable paramConstraints")
        return []


def _canonical_param_constraints_json(constraints: Any) -> str | None:
    if not constraints:
        return None
    from .param_constraints import coerce_param_constraints, serialize_param_constraints

    return serialize_param_constraints(coerce_param_constraints(constraints))


def _validate_scope_for(resource: str, scope: DataScope | None) -> DataScope | None:
    """Column scope applies to one named table only."""
    if scope is None:
        return None
    from .vocabulary import VOCABULARY

    res = resource.strip()
    if VOCABULARY.classify_resource(res).name != "table" or "*" in res:
        raise DataScopeError(
            DATA_SCOPE_INVALID, "Column scope applies to one named table only"
        )
    return scope


class GrantNode(BaseModel):
    """Pydantic representation of a reified temporal RDF Grant Node."""

    grant_id: str
    iri: str
    subject: str
    action: str
    resource: str
    status: GrantStatus = GrantStatus.PROPOSED
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    proposed_by: str
    proposed_at: datetime
    approved_by: str | None = None
    approved_at: datetime | None = None
    revoked_by: str | None = None
    revoked_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    rejection_reason: str | None = None
    supersedes: str | None = None
    superseded_by: str | None = None
    risk_level: RiskLevel = RiskLevel.MEDIUM
    evidence: str | None = None
    reasoning: str | None = None
    sensitivity: str | None = None
    execution_mode: ExecutionMode = ExecutionMode.STANDING
    approval_signature: str | None = None
    approval_key_id: str | None = None
    approved_effective_until: datetime | None = None
    approval_signed: bool | None = None
    requested_risk_level: RiskLevel | None = None
    requested_execution_mode: ExecutionMode | None = None
    recommendation: str | None = None
    recommendation_reasons: list[str] = Field(default_factory=list)
    data_scope: DataScope | None = None
    requested_data_scope: DataScope | None = None
    param_constraints: list[Any] = Field(default_factory=list)
    step_conditions: list[Any] = Field(default_factory=list)
    tampered: bool = False
    tamper_reasons: list[str] = Field(default_factory=list)
    all_subjects: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def verify_signature(
        self,
        trusted_keys: dict[str, Any],
        *,
        store_id: str | None = None,
    ) -> bool:
        """Verify this grant's Ed25519 approval signature against *trusted_keys*."""
        if self.tampered:
            return False
        if not self.approval_signature or not self.approved_by or self.approved_at is None:
            return False
        # Deny if the unsigned effectiveUntil triple was stripped when a signed expiry exists
        if self.approved_effective_until is not None and self.effective_until is None:
            return False
        from .activity import canonical_step_conditions_json, coerce_step_conditions
        from .signing import canonical_approval_payload, verify_approval_signature

        sc_canon = (
            canonical_step_conditions_json(coerce_step_conditions(self.step_conditions))
            if self.step_conditions
            else None
        )
        pc_canon = _canonical_param_constraints_json(self.param_constraints)
        payload = canonical_approval_payload(
            grant_id=self.grant_id,
            subject=self.subject,
            action=self.action,
            resource=self.resource,
            approved_by=self.approved_by,
            approved_at=self.approved_at,
            effective_from=self.effective_from,
            approved_effective_until=self.approved_effective_until,
            risk_level=self.risk_level.value,
            sensitivity=self.sensitivity,
            status=GrantStatus.APPROVED.value,
            store_id=store_id,
            execution_mode=self.execution_mode.value,
            data_scope=self.data_scope.to_json() if self.data_scope is not None else None,
            step_conditions=sc_canon,
            param_constraints=pc_canon,
        )
        if verify_approval_signature(
            payload,
            self.approval_signature,
            trusted_keys=trusted_keys,
            key_id=self.approval_key_id,
        ):
            return True
        # C14: Backwards compatibility for pre-execution_mode signed standing grants
        # (those predate data scopes, step conditions, and param constraints).
        if (
            self.execution_mode == ExecutionMode.STANDING
            and self.data_scope is None
            and not self.step_conditions
            and not self.param_constraints
        ):
            legacy_payload = canonical_approval_payload(
                grant_id=self.grant_id,
                subject=self.subject,
                action=self.action,
                resource=self.resource,
                approved_by=self.approved_by,
                approved_at=self.approved_at,
                effective_from=self.effective_from,
                approved_effective_until=self.approved_effective_until,
                risk_level=self.risk_level.value,
                sensitivity=self.sensitivity,
                status=GrantStatus.APPROVED.value,
                store_id=store_id,
                include_execution_mode=False,
            )
            return verify_approval_signature(
                legacy_payload,
                self.approval_signature,
                trusted_keys=trusted_keys,
                key_id=self.approval_key_id,
            )
        return False

    def status_as_of(self, at: datetime) -> GrantStatus | None:
        """Return this grant's status at timestamp *at*, or None if not yet proposed."""
        t = _ensure_utc(at)
        if _ensure_utc(self.proposed_at) > t:
            return None
        if self.revoked_at is not None and _ensure_utc(self.revoked_at) <= t:
            return GrantStatus.REVOKED
        if self.rejected_at is not None and _ensure_utc(self.rejected_at) <= t:
            return GrantStatus.REJECTED
        if self.approved_at is not None and _ensure_utc(self.approved_at) <= t:
            return GrantStatus.APPROVED
        return GrantStatus.PROPOSED

    def is_active_at(self, at: datetime) -> bool:
        """Return True iff this grant is approved, untampered, and effective at *at*.

        C13: a grant whose stored triples are invalid, duplicated, or mutually
        inconsistent (``tampered``) is never active, whether or not signing is on.
        """
        if self.tampered:
            return False
        return self.window_active_at(at)

    def window_active_at(self, at: datetime) -> bool:
        """Return True iff the approval window covers *at* (ignores integrity checks)."""
        t = _ensure_utc(at)
        if self.approved_at is None or self.rejected_at is not None:
            return False
        if self.revoked_at is not None and _ensure_utc(self.revoked_at) <= t:
            return False
        start = _ensure_utc(self.effective_from or self.approved_at)
        if t < start:
            return False
        # Enforce the earliest of effective_until and signed approved_effective_until
        upper_bounds = [
            _ensure_utc(d)
            for d in (self.effective_until, self.approved_effective_until)
            if d is not None
        ]
        return not (upper_bounds and t >= min(upper_bounds))


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _iso(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat()


def _iso_opt(dt: datetime | None) -> str | None:
    return _iso(dt) if dt is not None else None


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    dt = datetime.fromisoformat(raw)
    return _ensure_utc(dt)


def _normalize_subject(subject: str) -> str:
    s = subject.strip()
    if not s:
        msg = "subject must not be empty"
        raise ValueError(msg)
    if ":" in s:
        return s
    return f"agent:{s}"


def _validate_human_approver(
    approver_id: str,
    *,
    grant_subject: str | None = None,
    proposed_by: str | None = None,
) -> str:
    """Validate a lifecycle actor (approver / reviewer / revoker); raise ``ValueError`` if invalid.

    The id must match ``human:<name>`` exactly (``<name>`` in ``[a-z0-9._-]{1,64}``),
    must not look like a bot/agent/service, and (for approvals) must differ from the
    grant subject and the proposer after normalisation. Nothing is stripped or
    lower-cased first: ``" human:alice"`` or ``"human:Alice"`` are rejected, not fixed.
    """
    from .invariants import _is_valid_human_approver

    if not isinstance(approver_id, str) or not approver_id.strip():
        msg = "approver_id must be a non-empty human identifier"
        raise ValueError(msg)
    if not _is_valid_human_approver(
        approver_id, grant_subject=grant_subject, proposed_by=proposed_by
    ):
        msg = (
            "Agents cannot approve grants; invalid or non-human approver (expected "
            "'human:<name>' with <name> in [a-z0-9._-]{1,64}, not a bot/agent/service "
            f"name, and different from the grant subject and proposer): {approver_id!r}"
        )
        raise ValueError(msg)
    return approver_id


def _validate_lifecycle_actor(actor_id: str) -> str:
    """Validate a rejecting / revoking actor.

    Rejection and revocation only ever reduce access, so legacy ``user:``/``admin:``
    human prefixes remain accepted here; the id must still be a strict ASCII
    identifier that does not look like an agent/bot/service.
    """
    from .invariants import _is_valid_human_approver

    if not isinstance(actor_id, str) or not actor_id.strip():
        msg = "approver_id must be a non-empty human identifier"
        raise ValueError(msg)
    if not _is_valid_human_approver(actor_id, allow_legacy=True):
        msg = (
            "Agents cannot approve, reject or revoke grants; invalid or non-human "
            f"identifier: {actor_id!r}"
        )
        raise ValueError(msg)
    return actor_id


_PROPOSER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}")
_HUMAN_CLAIM_PREFIXES = ("human:", "user:", "admin:")


def _normalize_proposer(proposed_by: str) -> str:
    """Validate the caller identity recorded as ``proposedBy`` (provenance).

    The proposer is whoever calls ``propose_grant`` (an agent, scanner, proxy, CI job,
    or the local UI). It is stored verbatim only if it is a plain ASCII identifier;
    unicode look-alikes, whitespace and control characters are rejected. A proposal
    may never claim a human identity (``human:``/``user:``/``admin:``): human identity
    is recorded only by an approval, so a proposer cannot spoof human provenance.
    """
    raw = proposed_by if isinstance(proposed_by, str) else ""
    cleaned = raw.strip()
    if not cleaned:
        msg = "proposed_by must not be empty"
        raise ValueError(msg)
    if unicodedata.normalize("NFKC", cleaned) != cleaned or not _PROPOSER_RE.fullmatch(cleaned):
        msg = f"Invalid proposed_by identity: {proposed_by!r}"
        raise ValueError(msg)
    if cleaned.lower().startswith(_HUMAN_CLAIM_PREFIXES):
        msg = (
            "proposed_by must identify the calling agent/service, not a human principal "
            f"(human provenance is recorded only by approval): {proposed_by!r}"
        )
        raise ValueError(msg)
    return cleaned


_ACTION_RISK: dict[str, RiskLevel] = {
    "read": RiskLevel.LOW,
    "propose": RiskLevel.LOW,
    "execute": RiskLevel.MEDIUM,
    "write": RiskLevel.MEDIUM,
    "delete": RiskLevel.HIGH,
    "admin": RiskLevel.CRITICAL,
}
_SENSITIVITY_RISK: dict[str, RiskLevel] = {
    "public": RiskLevel.LOW,
    "internal": RiskLevel.LOW,
    "confidential": RiskLevel.MEDIUM,
    "restricted": RiskLevel.HIGH,
    "control_plane": RiskLevel.CRITICAL,
}
_RISK_ORDER = (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)


def _compute_risk_level(action: str, resource: str, sensitivity: str | None) -> RiskLevel:
    """Server-side risk for an approval (E14): derived from action + resource sensitivity.

    Never derived from the proposer's requested risk. Unknown inputs map to CRITICAL.
    """
    a_risk = _ACTION_RISK.get((action or "").strip().lower(), RiskLevel.CRITICAL)
    s_risk = _SENSITIVITY_RISK.get((sensitivity or "").strip().lower(), RiskLevel.CRITICAL)
    risk = max(a_risk, s_risk, key=_RISK_ORDER.index)
    res_low = (resource or "").strip().lower()
    if (
        (action or "").strip().lower() == "execute"
        and res_low.startswith(("mcp/", "tool/", "api/", "http/", "endpoint/"))
        and _RISK_ORDER.index(risk) < _RISK_ORDER.index(RiskLevel.HIGH)
    ):
        risk = RiskLevel.HIGH
    return risk


def _coerce_execution_mode(value: ExecutionMode | str | None, *, what: str) -> ExecutionMode:
    if value is None:
        msg = (
            f"{what}: execution_mode must be passed explicitly by the approver "
            "('standing' or 'require_human_approval'); the proposer's requested mode "
            "is never inherited"
        )
        raise ValueError(msg)
    if isinstance(value, ExecutionMode):
        return value
    if not isinstance(value, str):
        msg = f"Invalid execution_mode: {value!r}"
        raise TypeError(msg)
    try:
        return ExecutionMode(value.strip().lower())
    except ValueError:
        msg = f"Invalid execution_mode: {value!r}"
        raise ValueError(msg) from None


def _coerce_risk_level(value: RiskLevel | str) -> RiskLevel:
    if isinstance(value, RiskLevel):
        return value
    try:
        return RiskLevel(str(value).strip().lower())
    except ValueError:
        msg = f"Invalid risk_level: {value!r}"
        raise ValueError(msg) from None


def _derive_sensitivity(
    resource: str,
    requested: SensitivityLevel | str | None = None,
) -> str:
    """Compute server-side sensitivity floor for *resource* and never allow downgrades (A5)."""
    from .vocabulary import VOCABULARY

    res_low = (resource or "").strip().lower()
    if (
        res_low == "*"
        or res_low == "permissions"
        or res_low.startswith("permissions/")
        or "audit_log" in res_low
    ):
        floor = SensitivityLevel.CONTROL_PLANE
    else:
        floor = VOCABULARY.classify_resource(resource).default_sensitivity

    if requested is None:
        return floor.value
    req_level = (
        requested
        if isinstance(requested, SensitivityLevel)
        else SensitivityLevel(requested.strip().lower())
    )
    return req_level.value if req_level.rank >= floor.rank else floor.value


def _grant_iri(grant_id: str) -> str:
    cleaned = (grant_id or "").strip()
    if not cleaned or any(ch.isspace() or ch in '<>"{}|^`\\' for ch in cleaned):
        msg = f"Invalid grant_id: {grant_id!r}"
        raise ValueError(msg)
    if cleaned.startswith(f"{_GRANT_NS}/"):
        return cleaned
    return f"{_GRANT_NS}/{cleaned}"


def _extract_grant_id(iri: str) -> str:
    prefix = f"{_GRANT_NS}/"
    if iri.startswith(prefix):
        return iri.removeprefix(prefix)
    return iri.rsplit("/", 1)[-1]


def _lit(val: str) -> pyoxigraph.Literal:
    return pyoxigraph.Literal(val)


def _dt_lit(dt: datetime) -> pyoxigraph.Literal:
    return pyoxigraph.Literal(_iso(dt), datatype=_XSD_DATETIME)


def _term_str(term: Any) -> str:
    return str(term.value) if hasattr(term, "value") else str(term)


def _resource_matches(granted: str, requested: str) -> bool:
    """Match exact resource, wildcard (``*``, ``cat/*``, ``db.*``, ``http.*``), or directory prefix."""
    g = granted.strip()
    r = requested.strip()
    if g == r or g == "*":
        return True
    if g == "db.*" and (r.startswith(("table/", "db/"))):
        return True
    if g == "http.*" and (r.startswith(("api/", "http/"))):
        return True
    if g.endswith("/*"):
        if g.startswith("code/") and r == g[:-2]:
            return True  # everything under a folder includes the folder itself
        prefix = g[:-1]  # keep trailing slash
        if r.startswith(prefix):
            return True
    return bool(g.endswith("/") and r.startswith(g))


# Single-valued predicates: more than one distinct value means the stored grant was
# edited outside the lifecycle API (C13). Such grants are never active and poison
# every decision for their subject (deny).
_SINGLE_VALUED_PREDICATES = (
    P_SUBJECT,
    P_ACTION,
    P_RESOURCE,
    P_PROPOSED_BY,
    P_PROPOSED_AT,
    P_APPROVED_BY,
    P_APPROVED_AT,
    P_REVOKED_BY,
    P_REVOKED_AT,
    P_REJECTED_BY,
    P_REJECTED_AT,
    P_APPROVED_EFFECTIVE_FROM,
    P_APPROVED_EFFECTIVE_UNTIL,
    P_APPROVAL_SIGNATURE,
    P_APPROVAL_KEY_ID,
    P_APPROVAL_SIGNED,
    P_RISK_LEVEL,
    P_SENSITIVITY,
    P_EXECUTION_MODE,
    P_REQUESTED_RISK_LEVEL,
    P_REQUESTED_EXECUTION_MODE,
    P_SUPERSEDES,
    P_SUPERSEDED_BY,
    P_DATA_SCOPE,
    P_REQUESTED_DATA_SCOPE,
    P_PARAM_CONSTRAINTS,
)
_STATUS_VALUES = frozenset(s.value for s in GrantStatus)


def _safe_parse_dt(raw: str | None, reasons: list[str], pred: str) -> datetime | None:
    try:
        return _parse_dt(raw)
    except (TypeError, ValueError):
        reasons.append(f"unparsable datetime on {pred.rsplit('/', 1)[-1]}")
        return None


def _hydrate_recommendation(
    stored: str | None,
    stored_reasons: str | None,
    *,
    pending: bool,
    subject: str | None,
    action: str | None,
    resource: str | None,
    sensitivity: str | None,
    data_scope: DataScope | None = None,
) -> tuple[str | None, list[str]]:
    """Advisory screening for a grant. For pending proposals the live rules are re-applied,
    so an edited store can make a recommendation stricter but never looser."""
    import json as _json

    from .screening import assess_proposal, normalize_recommendation, stricter

    reasons: list[str] = []
    if stored_reasons:
        try:
            loaded = _json.loads(stored_reasons)
            if isinstance(loaded, list):
                reasons = [str(r) for r in loaded][:12]
        except (ValueError, TypeError):
            reasons = []
    rec = normalize_recommendation(stored) if stored is not None else None
    if stored is not None and rec is None:
        rec = "reject"
        reasons.append("Stored recommendation was unreadable; treated as reject.")
    if not pending or not subject or not action or not resource:
        return rec, reasons
    try:
        live, live_reasons = assess_proposal(
            subject, action, resource, sensitivity=sensitivity, data_scope=data_scope
        )
    except Exception:  # noqa: BLE001 - advisory only
        return rec, reasons
    merged = stricter(rec or "review", live)
    for r in live_reasons:
        if r not in reasons:
            reasons.append(r)
    return merged, reasons[:12]


def _hydrate_one(g_iri: str, props: dict[str, list[str]]) -> GrantNode:
    """Build a ``GrantNode`` from raw predicate values, recording integrity failures.

    C13 policy (documented choice: DENY): any invalid enum value, unparsable timestamp,
    duplicate value on a single-valued predicate, or lifecycle inconsistency marks the
    grant ``tampered``. Tampered grants are never active (``is_active_at`` is False) and
    ``evaluate_access`` denies every request for the grant's subject while one exists.
    """
    reasons: list[str] = []
    for pred in _SINGLE_VALUED_PREDICATES:
        if len(set(props.get(pred, []))) > 1:
            reasons.append(f"multiple values for {pred.rsplit('/', 1)[-1]}")

    def first(pred: str) -> str | None:
        vals = props.get(pred) or []
        return min(set(vals)) if vals else None

    subjects = sorted(set(props.get(P_SUBJECT, [])))
    subject = subjects[0] if subjects else ""
    action = first(P_ACTION) or ""
    resource = first(P_RESOURCE) or ""
    if not subject or not action or not resource:
        reasons.append("missing subject/action/resource")
    elif action not in {t.value for t in ActionTier}:
        reasons.append("invalid action")
    proposed_by = first(P_PROPOSED_BY) or "unknown"
    proposed_at = _safe_parse_dt(first(P_PROPOSED_AT), reasons, P_PROPOSED_AT) or _utcnow()

    approved_by = first(P_APPROVED_BY)
    approved_at = _safe_parse_dt(first(P_APPROVED_AT), reasons, P_APPROVED_AT)
    revoked_by = first(P_REVOKED_BY)
    revoked_dts = [
        d for v in props.get(P_REVOKED_AT, []) if (d := _safe_parse_dt(v, reasons, P_REVOKED_AT))
    ]
    revoked_at = min(revoked_dts) if revoked_dts else None
    rejected_by = first(P_REJECTED_BY)
    rejected_dts = [
        d
        for v in props.get(P_REJECTED_AT, [])
        if (d := _safe_parse_dt(v, reasons, P_REJECTED_AT))
    ]
    rejected_at = min(rejected_dts) if rejected_dts else None

    # Because triples are append-only, multiple effectiveFrom/effectiveUntil may exist:
    # take the signed approvedEffectiveFrom (or latest effectiveFrom) and the earliest
    # effectiveUntil (revocation closes it).
    app_from_dts = [
        d
        for v in props.get(P_APPROVED_EFFECTIVE_FROM, [])
        if (d := _safe_parse_dt(v, reasons, P_APPROVED_EFFECTIVE_FROM))
    ]
    eff_from_dts = [
        d
        for v in props.get(P_EFFECTIVE_FROM, [])
        if (d := _safe_parse_dt(v, reasons, P_EFFECTIVE_FROM))
    ]
    eff_until_dts = [
        d
        for v in props.get(P_EFFECTIVE_UNTIL, [])
        if (d := _safe_parse_dt(v, reasons, P_EFFECTIVE_UNTIL))
    ]
    eff_from = (
        max(app_from_dts) if app_from_dts else (max(eff_from_dts) if eff_from_dts else None)
    )
    eff_until = min(eff_until_dts) if eff_until_dts else None
    app_until_raw = first(P_APPROVED_EFFECTIVE_UNTIL)
    approved_effective_until = _safe_parse_dt(
        app_until_raw, reasons, P_APPROVED_EFFECTIVE_UNTIL
    )

    # Derive canonical current status from immutable lifecycle timestamps
    if revoked_at is not None:
        status = GrantStatus.REVOKED
    elif rejected_at is not None:
        status = GrantStatus.REJECTED
    elif approved_at is not None:
        status = GrantStatus.APPROVED
    else:
        status = GrantStatus.PROPOSED

    # Lifecycle consistency: every status triple must be backed by its timestamp and
    # actor, and vice versa (a forged "approved" status or approvedBy fails closed).
    status_vals = set(props.get(P_STATUS, []))
    if not status_vals <= _STATUS_VALUES:
        reasons.append("invalid status value")
    for st, ts, actor in (
        (GrantStatus.APPROVED, approved_at, approved_by),
        (GrantStatus.REVOKED, revoked_at, revoked_by),
        (GrantStatus.REJECTED, rejected_at, rejected_by),
    ):
        present = st.value in status_vals
        if present != (ts is not None) or (ts is not None) != (actor is not None):
            reasons.append(f"inconsistent {st.value} lifecycle triples")

    supersedes_raw = first(P_SUPERSEDES)
    superseded_by_raw = first(P_SUPERSEDED_BY)
    if superseded_by_raw and revoked_at is None and rejected_at is None:
        reasons.append("supersededBy without revocation/rejection")

    def parse_enum(pred: str, enum_cls: Any) -> Any:
        raw = first(pred)
        if raw is None:
            return None
        try:
            return enum_cls(raw)
        except ValueError:
            reasons.append(f"invalid value for {pred.rsplit('/', 1)[-1]}")
            return None

    risk_eff = parse_enum(P_RISK_LEVEL, RiskLevel)
    risk_req = parse_enum(P_REQUESTED_RISK_LEVEL, RiskLevel)
    mode_eff = parse_enum(P_EXECUTION_MODE, ExecutionMode)
    mode_req = parse_enum(P_REQUESTED_EXECUTION_MODE, ExecutionMode)
    sens = first(P_SENSITIVITY)
    if sens is not None and sens not in {lvl.value for lvl in SensitivityLevel}:
        reasons.append("invalid sensitivity value")

    has_requested = P_REQUESTED_RISK_LEVEL in props or P_REQUESTED_EXECUTION_MODE in props
    if approved_at is not None:
        if has_requested and (P_EXECUTION_MODE not in props or P_RISK_LEVEL not in props):
            # Approval always writes both effective values; one missing means deletion.
            reasons.append("approved grant missing executionMode/riskLevel")
        signed_flag = first(P_APPROVAL_SIGNED)
        if signed_flag is not None and signed_flag not in ("signed", "unsigned"):
            reasons.append("invalid approvalSigned value")
    elif P_EXECUTION_MODE in props and has_requested:
        reasons.append("unapproved grant carries an effective executionMode")

    tampered = bool(reasons)
    if mode_eff is not None:
        exec_mode_val = mode_eff
    elif P_EXECUTION_MODE in props:
        exec_mode_val = ExecutionMode.REQUIRE_HUMAN_APPROVAL  # invalid value (tampered)
    elif approved_at is None and mode_req is not None:
        exec_mode_val = mode_req  # proposal: show the requested mode
    elif approved_at is None and P_REQUESTED_EXECUTION_MODE in props:
        exec_mode_val = ExecutionMode.REQUIRE_HUMAN_APPROVAL
    else:
        exec_mode_val = ExecutionMode.STANDING  # legacy grant predating execution modes
    if risk_eff is not None:
        risk_val = risk_eff
    elif P_RISK_LEVEL not in props and approved_at is None and risk_req is not None:
        risk_val = risk_req
    elif P_RISK_LEVEL in props or P_REQUESTED_RISK_LEVEL in props:
        risk_val = RiskLevel.CRITICAL  # invalid value (tampered)
    else:
        risk_val = RiskLevel.MEDIUM

    signed_raw = first(P_APPROVAL_SIGNED)
    approval_signed: bool | None
    if approved_at is None:
        approval_signed = None
    elif signed_raw is not None:
        approval_signed = signed_raw == "signed" and bool(first(P_APPROVAL_SIGNATURE))
    else:
        approval_signed = bool(first(P_APPROVAL_SIGNATURE))

    def parse_scope(pred: str) -> DataScope | None:
        raw = first(pred)
        if raw is None:
            return None
        try:
            return DataScope.from_json(raw)
        except (ValueError, TypeError):
            reasons.append(f"invalid value for {pred.rsplit('/', 1)[-1]}")
            return None

    scope_eff = parse_scope(P_DATA_SCOPE)
    scope_req = parse_scope(P_REQUESTED_DATA_SCOPE)
    if P_DATA_SCOPE in props and approved_at is None:
        reasons.append("unapproved grant carries an effective dataScope")
    parsed_param_constraints = _parse_param_constraints_checked(first(P_PARAM_CONSTRAINTS), reasons)
    tampered = bool(reasons)

    rec_val, rec_reasons = _hydrate_recommendation(
        first(P_RECOMMENDATION),
        first(P_RECOMMENDATION_REASONS),
        pending=approved_at is None and rejected_at is None,
        subject=subject,
        action=action,
        resource=resource,
        sensitivity=sens,
        data_scope=scope_req,
    )

    return GrantNode(
        grant_id=_extract_grant_id(g_iri),
        iri=g_iri,
        subject=subject,
        action=action,
        resource=resource,
        status=status,
        effective_from=eff_from,
        effective_until=eff_until,
        proposed_by=proposed_by,
        proposed_at=proposed_at,
        approved_by=approved_by,
        approved_at=approved_at,
        revoked_by=revoked_by,
        revoked_at=revoked_at,
        rejected_by=rejected_by,
        rejected_at=rejected_at,
        rejection_reason=first(P_REJECTION_REASON),
        supersedes=_extract_grant_id(supersedes_raw) if supersedes_raw else None,
        superseded_by=_extract_grant_id(superseded_by_raw) if superseded_by_raw else None,
        risk_level=risk_val,
        evidence=first(P_EVIDENCE),
        reasoning=first(P_REASONING),
        sensitivity=sens,
        execution_mode=exec_mode_val,
        approval_signature=first(P_APPROVAL_SIGNATURE),
        approval_key_id=first(P_APPROVAL_KEY_ID),
        approved_effective_until=approved_effective_until,
        approval_signed=approval_signed,
        requested_risk_level=risk_req,
        requested_execution_mode=mode_req,
        recommendation=rec_val,
        recommendation_reasons=rec_reasons,
        data_scope=scope_eff,
        requested_data_scope=scope_req,
        param_constraints=parsed_param_constraints,
        tampered=tampered,
        tamper_reasons=reasons,
        all_subjects=subjects,
    )


def hydrate_grants_from_store(
    store: Any, grant_iris: list[str] | None = None
) -> list[GrantNode]:
    """Load ``GrantNode`` objects (newest first) from a raw Oxigraph-compatible store."""
    filter_clause = ""
    if grant_iris is not None:
        if not grant_iris:
            return []
        values = " ".join(f"<{iri}>" for iri in grant_iris)
        filter_clause = f"VALUES ?g {{ {values} }}"

    q = f"""
    SELECT ?g ?p ?o WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        {filter_clause}
        ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
        ?g ?p ?o .
      }}
    }}
    """
    grouped: dict[str, dict[str, list[str]]] = {}
    for row in store.query(q):
        g_iri = _term_str(row["g"])
        p_iri = _term_str(row["p"])
        o_val = _term_str(row["o"])
        grouped.setdefault(g_iri, {}).setdefault(p_iri, []).append(o_val)

    out = [_hydrate_one(g_iri, props) for g_iri, props in grouped.items()]
    if out:
        from .activity import hydrate_step_conditions

        conds_by_gid = hydrate_step_conditions(store, [g.grant_id for g in out])
        for g in out:
            conds = conds_by_gid.get(g.grant_id)
            if conds:
                g.step_conditions = [c.model_dump(mode="json", exclude_none=True) for c in conds]
    out.sort(key=lambda g: g.proposed_at, reverse=True)
    return out


class GrantStore:
    """Temporal reified grant lifecycle manager backed by an Oxigraph store."""

    def __init__(self, graph: PermissionGraph) -> None:
        self._graph = graph

    @property
    def _store(self) -> SparqlStore:
        return self._graph.store

    def _add_quads_atomic(
        self,
        quads: list[pyoxigraph.Quad],
        *,
        check_invariants: bool = False,
        remove_quads: list[pyoxigraph.Quad] | None = None,
    ) -> None:
        """Append (and optionally remove) quads, validating invariants with atomic rollback."""
        removed = list(remove_quads or [])
        for q in removed:
            self._store.remove(q)
        self._store.extend(quads)
        if check_invariants:
            try:
                self._run_invariants()
            except Exception:
                for q in quads:
                    self._store.remove(q)
                if removed:
                    self._store.extend(removed)
                raise

    # ── Proposal limits & active-grant index (E11) ────────────────────────

    def _max_pending_proposals(self) -> int:
        raw = getattr(self._graph, "max_pending_proposals_per_subject", None)
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            return raw
        return DEFAULT_MAX_PENDING_PROPOSALS_PER_SUBJECT

    def _max_proposal_text_length(self) -> int:
        raw = getattr(self._graph, "max_proposal_text_length", None)
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            return raw
        return DEFAULT_MAX_PROPOSAL_TEXT_LENGTH

    def count_pending_proposals(self, subject: str) -> int:
        """Count grants for *subject* that are still pending (never approved/rejected/revoked)."""
        norm_subject = _normalize_subject(subject)
        q = f"""
        SELECT (COUNT(DISTINCT ?g) AS ?n) WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> ;
               <{P_SUBJECT}> {_lit(norm_subject)} .
            FILTER NOT EXISTS {{ ?g <{P_APPROVED_AT}> ?a }}
            FILTER NOT EXISTS {{ ?g <{P_REJECTED_AT}> ?r }}
            FILTER NOT EXISTS {{ ?g <{P_REVOKED_AT}> ?v }}
          }}
        }}
        """
        for row in self._store.query(q):
            return int(_term_str(row["n"]))
        return 0

    def _enforce_proposal_limits(
        self,
        norm_subject: str,
        *,
        evidence: str | None,
        reasoning: str | None,
    ) -> None:
        max_text = self._max_proposal_text_length()
        for label, text in (("evidence", evidence), ("reasoning", reasoning)):
            if text is not None and len(text) > max_text:
                msg = f"{label} length exceeds maximum ({max_text} characters)"
                raise ValueError(msg)
        limit = self._max_pending_proposals()
        pending = self.count_pending_proposals(norm_subject)
        if pending >= limit:
            msg = (
                f"Subject {norm_subject!r} already has {pending} pending proposal(s) "
                f"(limit {limit}); approve or reject existing proposals first"
            )
            raise ProposalLimitExceededError(msg)

    def _active_candidate_grant_iris(self, norm_subject: str) -> list[str]:
        """Return IRIs of *norm_subject*'s grants that were ever approved and never rejected.

        Pending proposals are filtered out inside the SPARQL query, so runtime evaluation
        never hydrates or scans them (revoked grants stay: they may be active for past ``at``).
        """
        q = f"""
        SELECT DISTINCT ?g WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> ;
               <{P_SUBJECT}> {_lit(norm_subject)} .
            {{ ?g <{P_APPROVED_AT}> ?approved . FILTER NOT EXISTS {{ ?g <{P_REJECTED_AT}> ?r }} }}
            UNION
            {{
              # C13: a non-pending status without an approval timestamp is tampering; load it
              # so the integrity check can fail closed for this subject.
              ?g <{P_STATUS}> ?st .
              FILTER(STR(?st) NOT IN ("proposed", "rejected"))
              FILTER NOT EXISTS {{ ?g <{P_APPROVED_AT}> ?a2 }}
            }}
          }}
        }}
        """
        return [_term_str(row["g"]) for row in self._store.query(q)]

    def _hydrate_active_candidate_grants(self, norm_subject: str) -> list[GrantNode]:
        return self._hydrate_grants(self._active_candidate_grant_iris(norm_subject))

    def _run_invariants(self) -> None:
        """Run invariants, excluding only grants revoked in a *verified* signed revocation list (B26)."""
        from .invariants import invariant_context

        revoked_ids: frozenset[str] = frozenset()
        try:
            require_signed, trusted_keys, _ = self._graph._resolve_signature_policy()
        except Exception:  # noqa: BLE001
            require_signed, trusted_keys = False, {}
        if require_signed and trusted_keys:
            ok, revoked_map = self._verified_revoked_grant_map(trusted_keys)
            if ok:
                now = _utcnow()
                revoked_ids = frozenset(
                    _grant_iri(gid)
                    for gid, ts in revoked_map.items()
                    if ts is None or _ensure_utc(ts) <= now
                )
        with invariant_context(signed_revoked_grant_iris=revoked_ids):
            run_all_invariants(self._store)  # type: ignore[arg-type]

    # ── Lifecycle operations ───────────────────────────────────────────────

    def propose_grant(
        self,
        subject: str,
        action: str,
        resource: str,
        *,
        proposed_by: str,
        risk_level: RiskLevel | str = RiskLevel.MEDIUM,
        evidence: str | None = None,
        reasoning: str | None = None,
        sensitivity: SensitivityLevel | str | None = None,
        effective_from: datetime | None = None,
        effective_until: datetime | None = None,
        supersedes: str | None = None,
        proposed_at: datetime | None = None,
        execution_mode: ExecutionMode | str = ExecutionMode.STANDING,
        recommendation: str | None = None,
        recommendation_reasons: list[str] | None = None,
        data_scope: DataScope | dict[str, Any] | str | None = None,
        param_constraints: Any = None,
        step_conditions: Any = None,
        onboarding_facts: list[str] | set[str] | None = None,
    ) -> GrantNode:
        """Stage a new Grant Node with ``status='proposed'`` (never active until approved).

        The system screens every proposal and stores an advisory recommendation
        (``review``, ``reject`` or ``blocked``) with reasons for the human admin. A proposer
        may pass its own *recommendation* and *recommendation_reasons*; they can only make
        the result stricter.
        """
        norm_subject = _normalize_subject(subject)
        norm_action = normalize_action(action).value
        norm_resource = resource.strip()
        if norm_resource.startswith("code/") and norm_resource.endswith("/**"):
            norm_resource = norm_resource[:-1]  # ``src/**`` and ``src/*`` mean the same
        if not norm_resource:
            msg = "resource must not be empty"
            raise ValueError(msg)
        from .hierarchy import MAX_HIERARCHY_DEPTH, MAX_RESOURCE_LENGTH

        if len(norm_resource) > MAX_RESOURCE_LENGTH:
            msg = f"resource length exceeds maximum ({MAX_RESOURCE_LENGTH} characters)"
            raise ValueError(msg)
        if ".." in norm_resource.split("/"):
            msg = "resource must not contain '..' path traversal segments"
            raise ValueError(msg)
        if len([s for s in norm_resource.split("/") if s]) > MAX_HIERARCHY_DEPTH:
            msg = f"resource hierarchy depth exceeds maximum ({MAX_HIERARCHY_DEPTH} segments)"
            raise ValueError(msg)
        req_scope = _validate_scope_for(norm_resource, _read_scope(data_scope))
        proposer = _normalize_proposer(proposed_by)
        norm_action_early = normalize_action(action).value
        session = (
            self.get_onboarding_session(proposer)
            if proposer.startswith(ONBOARDING_AGENT_PREFIX)
            else None
        )
        if session is not None:
            # An onboarding run: only for its own agent, only while open.
            if not session.active():
                self._refuse_proposal(
                    PROPOSAL_REFUSED_SESSION_CLOSED,
                    f"onboarding agent {proposer} is closed or expired",
                    subject=norm_subject,
                    action=norm_action_early,
                    resource=norm_resource,
                    proposer=proposer,
                )
            if norm_subject != session.scope:
                self._refuse_proposal(
                    PROPOSAL_REFUSED_SCOPE,
                    f"onboarding agent {proposer} may only propose for {session.scope}, "
                    f"not {norm_subject}",
                    subject=norm_subject,
                    action=norm_action_early,
                    resource=norm_resource,
                    proposer=proposer,
                )
        elif proposer.startswith(ONBOARDING_AGENT_PREFIX) or self.onboarding_runs_required():
            self._refuse_proposal(
                PROPOSAL_REFUSED_PROPOSER,
                "only an open onboarding run may file grant proposals; start one with the "
                f"Onboard Agent button or `rac onboard-agent`. {proposer!r} may not",
                subject=norm_subject,
                action=norm_action_early,
                resource=norm_resource,
                proposer=proposer,
            )
        if norm_subject.startswith(ONBOARDING_AGENT_PREFIX):
            self._refuse_proposal(
                PROPOSAL_REFUSED_SELF_GRANT,
                "onboarding agents cannot receive grants",
                subject=norm_subject,
                action=norm_action_early,
                resource=norm_resource,
                proposer=proposer,
            )
        early_mark, early_reasons = _propose_gate_mark(
            norm_subject, norm_action_early, norm_resource, _derive_sensitivity(norm_resource, sensitivity)
        )
        if early_mark == "blocked":
            self._refuse_proposal(
                PROPOSAL_REFUSED_PERMISSION_SYSTEM,
                "denied: agents may not change or use the permission system "
                f"({'; '.join(early_reasons) or 'permission system resource'})",
                subject=norm_subject,
                action=norm_action_early,
                resource=norm_resource,
                proposer=proposer,
            )
        self._enforce_proposal_limits(norm_subject, evidence=evidence, reasoning=reasoning)

        # E14: these are only the proposer's *requested* values; approval never inherits them.
        risk = _coerce_risk_level(risk_level)
        exec_mode = _coerce_execution_mode(execution_mode, what="propose_grant")
        sens_val = _derive_sensitivity(norm_resource, sensitivity)
        now = _ensure_utc(proposed_at or _utcnow())
        grant_id = str(uuid.uuid4())
        g_iri = _grant_iri(grant_id)
        g_node = pyoxigraph.NamedNode(g_iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)

        quads: list[pyoxigraph.Quad] = [
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(_RDF_TYPE), pyoxigraph.NamedNode(_GRANT_CLASS), graph_node
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_SUBJECT), _lit(norm_subject), graph_node),
            *(
                [
                    pyoxigraph.Quad(
                        g_node,
                        pyoxigraph.NamedNode(P_SUBJECT_NODE),
                        pyoxigraph.NamedNode(agent_iri),
                        graph_node,
                    )
                ]
                if (agent_iri := _agent_node_iri(norm_subject)) is not None
                else []
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_ACTION), _lit(norm_action), graph_node),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_RESOURCE), _lit(norm_resource), graph_node),
            pyoxigraph.Quad(
                g_node,
                pyoxigraph.NamedNode(P_RESOURCE_NODE),
                pyoxigraph.NamedNode(_resource_node_iri(norm_resource)),
                graph_node,
            ),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_STATUS), _lit(GrantStatus.PROPOSED.value), graph_node
            ),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_PROPOSED_BY), _lit(proposer), graph_node
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_PROPOSED_AT), _dt_lit(now), graph_node),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_REQUESTED_RISK_LEVEL), _lit(risk.value), graph_node
            ),
            pyoxigraph.Quad(
                g_node,
                pyoxigraph.NamedNode(P_REQUESTED_EXECUTION_MODE),
                _lit(exec_mode.value),
                graph_node,
            ),
        ]
        if effective_from is not None:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_EFFECTIVE_FROM), _dt_lit(effective_from), graph_node
                )
            )
        if effective_until is not None:
            quads.append(
                pyoxigraph.Quad(
                    g_node,
                    pyoxigraph.NamedNode(P_EFFECTIVE_UNTIL),
                    _dt_lit(effective_until),
                    graph_node,
                )
            )
        if evidence:
            quads.append(
                pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_EVIDENCE), _lit(evidence), graph_node)
            )
        if reasoning:
            quads.append(
                pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_REASONING), _lit(reasoning), graph_node)
            )
        if sens_val:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_SENSITIVITY), _lit(sens_val), graph_node
                )
            )
        if supersedes:
            quads.append(
                pyoxigraph.Quad(
                    g_node,
                    pyoxigraph.NamedNode(P_SUPERSEDES),
                    pyoxigraph.NamedNode(_grant_iri(supersedes)),
                    graph_node,
                )
            )
        if req_scope is not None:
            quads.append(
                pyoxigraph.Quad(
                    g_node,
                    pyoxigraph.NamedNode(P_REQUESTED_DATA_SCOPE),
                    _lit(req_scope.to_json()),
                    graph_node,
                )
            )

        import json as _json

        from .screening import assess_proposal

        try:
            existing_for_subject = self.list_grants(subject=norm_subject)
        except Exception:  # noqa: BLE001 - screening is advisory
            existing_for_subject = []
        rec, rec_reasons = assess_proposal(
            norm_subject,
            norm_action,
            norm_resource,
            sensitivity=sens_val,
            existing_grants=existing_for_subject,
            data_scope=req_scope,
            onboarding_facts=onboarding_facts,
            proposer_recommendation=recommendation,
            proposer_reasons=[str(r)[:500] for r in (recommendation_reasons or [])][:6],
        )
        quads.append(
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_RECOMMENDATION), _lit(rec), graph_node)
        )
        if rec_reasons:
            quads.append(
                pyoxigraph.Quad(
                    g_node,
                    pyoxigraph.NamedNode(P_RECOMMENDATION_REASONS),
                    _lit(_json.dumps(rec_reasons)),
                    graph_node,
                )
            )
        if param_constraints:
            from .param_constraints import coerce_param_constraints, serialize_param_constraints

            pc_list = coerce_param_constraints(param_constraints)
            pc_json = serialize_param_constraints(pc_list)
            if pc_json:
                quads.append(
                    pyoxigraph.Quad(
                        g_node,
                        pyoxigraph.NamedNode(P_PARAM_CONSTRAINTS),
                        _lit(pc_json),
                        graph_node,
                    )
                )
        if step_conditions:
            from .activity import coerce_step_conditions, step_condition_quads

            sc_list = coerce_step_conditions(step_conditions)
            if sc_list:
                quads.extend(step_condition_quads(grant_id, sc_list, graph_node))

        from .shapes import validate_grant_quads

        validate_grant_quads(
            [q for q in quads if q.subject == g_node],
            operation="propose_grant",
            error_log=getattr(self._graph, "error_log", None),
        )
        self._add_quads_atomic(quads, check_invariants=False)
        from .hierarchy import materialize_resource_hierarchy

        try:
            # E3: proposals never declare MCP tool modes (only approvals may).
            materialize_resource_hierarchy(self._store, norm_resource, declare_tool_mode=False)
        except Exception:
            logger.debug("Skipping hierarchy materialization for %r", norm_resource, exc_info=True)
        node = self.get_grant(grant_id)
        assert node is not None
        return node

    def onboarding_runs_required(self) -> bool:
        """True once startup has switched on "only an open onboarding run may propose"."""
        q = (
            f"ASK {{ GRAPH <{CONFIG_GRAPH_IRI}> {{ <{_CONFIG_NODE}> "
            f"<{P_ONBOARDING_REQUIRED}> ?v }} }}"
        )
        try:
            return bool(self._store.query(q))
        except Exception:  # noqa: BLE001 - a store without the graph has no rule yet
            return False

    def require_onboarding_runs(self) -> None:
        """Startup: switch on "only an open onboarding run may propose". Creates no identity.

        A store-wide onboarding agent left by an earlier build is retired here, with a log
        entry. Requests it already filed stay in the queue for a person to decide.
        """
        cfg = pyoxigraph.NamedNode(CONFIG_GRAPH_IRI)
        node = pyoxigraph.NamedNode(_CONFIG_NODE)
        log = getattr(self._graph, "decision_log", None)
        legacy = list(
            self._store.quads_for_pattern(node, pyoxigraph.NamedNode(P_ONBOARDING_AGENT), None, cfg)
        )
        for q in legacy:
            self._store.remove(q)
            if log is not None:
                log.write(
                    {
                        "record_version": 1,
                        "record_type": "onboarding_agent_retired",
                        "timestamp": _utcnow().isoformat(),
                        "agent_id": q.object.value,
                    }
                )
        if self.onboarding_runs_required():
            return
        self._store.add(
            pyoxigraph.Quad(
                node, pyoxigraph.NamedNode(P_ONBOARDING_REQUIRED), _lit("true"), cfg
            )
        )
        if log is not None:
            log.write(
                {
                    "record_version": 1,
                    "record_type": "onboarding_runs_required",
                    "timestamp": _utcnow().isoformat(),
                }
            )

    def start_onboarding_session(
        self,
        subject: str,
        *,
        created_by: str,
        ttl: timedelta = DEFAULT_ONBOARDING_SESSION_TTL,
    ) -> OnboardingSession:
        """Create a new onboarding agent for one onboarding run.

        It may file proposals only for *subject* (the agent being onboarded), and only
        until :meth:`close_onboarding_session` or *ttl*. A person still approves each one.
        """
        import secrets

        scope = _normalize_subject(subject)
        if scope.startswith(ONBOARDING_AGENT_PREFIX):
            msg = "cannot onboard an onboarding agent"
            raise ValueError(msg)
        if ttl <= timedelta(0) or ttl > timedelta(days=1):
            msg = "onboarding session ttl must be between 0 and 24 hours"
            raise ValueError(msg)
        now = _utcnow()
        hexid = secrets.token_hex(8)
        sess = OnboardingSession(
            agent_id=f"{ONBOARDING_AGENT_PREFIX}{hexid}",
            scope=scope,
            created_at=now,
            created_by=str(created_by)[:200],
            expires_at=now + ttl,
        )
        cfg = pyoxigraph.NamedNode(CONFIG_GRAPH_IRI)
        node = pyoxigraph.NamedNode(_ONB_SESSION_NS + hexid)
        agent_iri = _agent_node_iri(scope)
        onb_quads = [
            pyoxigraph.Quad(node, pyoxigraph.NamedNode(pred), val, cfg)
            for pred, val in (
                (P_ONB_ID, _lit(sess.agent_id)),
                (P_ONB_SCOPE, _lit(scope)),
                *(
                    [(P_ONB_AGENT_NODE, pyoxigraph.NamedNode(agent_iri))]
                    if agent_iri is not None
                    else []
                ),
                (P_ONB_CREATED_AT, _dt_lit(now)),
                (P_ONB_CREATED_BY, _lit(sess.created_by)),
                (P_ONB_EXPIRES_AT, _dt_lit(sess.expires_at)),
            )
        ]
        from .shapes import validate_onboarding_session_quads

        validate_onboarding_session_quads(
            onb_quads,
            operation="start_onboarding_session",
            error_log=getattr(self._graph, "error_log", None),
        )
        for q in onb_quads:
            self._store.add(q)
        log = getattr(self._graph, "decision_log", None)
        if log is not None:
            log.write(
                {
                    "record_version": 1,
                    "record_type": "onboarding_session_started",
                    "timestamp": now.isoformat(),
                    "agent_id": sess.agent_id,
                    "scope": scope,
                    "created_by": sess.created_by,
                    "expires_at": sess.expires_at.isoformat(),
                }
            )
        return sess

    def get_onboarding_session(self, agent_id: str) -> OnboardingSession | None:
        """Return the per-run onboarding agent with this ID, or None."""
        if not agent_id.startswith(ONBOARDING_AGENT_PREFIX):
            return None
        hexid = agent_id[len(ONBOARDING_AGENT_PREFIX) :]
        if not re.fullmatch(r"[0-9a-f]{16}", hexid):
            return None
        cfg = pyoxigraph.NamedNode(CONFIG_GRAPH_IRI)
        node = pyoxigraph.NamedNode(_ONB_SESSION_NS + hexid)
        props: dict[str, str] = {}
        for q in self._store.quads_for_pattern(node, None, None, cfg):
            props[q.predicate.value] = q.object.value
        if props.get(P_ONB_ID) != agent_id:
            return None
        try:
            return OnboardingSession(
                agent_id=agent_id,
                scope=props[P_ONB_SCOPE],
                created_at=datetime.fromisoformat(props[P_ONB_CREATED_AT]),
                created_by=props.get(P_ONB_CREATED_BY, ""),
                expires_at=datetime.fromisoformat(props[P_ONB_EXPIRES_AT]),
                closed_at=(
                    datetime.fromisoformat(props[P_ONB_CLOSED_AT])
                    if P_ONB_CLOSED_AT in props
                    else None
                ),
            )
        except (KeyError, ValueError):
            return None  # malformed: treat as unknown, so it cannot propose

    def close_onboarding_session(self, agent_id: str) -> None:
        """Close a per-run onboarding agent. It can file no more proposals."""
        sess = self.get_onboarding_session(agent_id)
        if sess is None or sess.closed_at is not None:
            return
        hexid = agent_id[len(ONBOARDING_AGENT_PREFIX) :]
        now = _utcnow()
        self._store.add(
            pyoxigraph.Quad(
                pyoxigraph.NamedNode(_ONB_SESSION_NS + hexid),
                pyoxigraph.NamedNode(P_ONB_CLOSED_AT),
                _dt_lit(now),
                pyoxigraph.NamedNode(CONFIG_GRAPH_IRI),
            )
        )
        log = getattr(self._graph, "decision_log", None)
        if log is not None:
            log.write(
                {
                    "record_version": 1,
                    "record_type": "onboarding_session_closed",
                    "timestamp": now.isoformat(),
                    "agent_id": agent_id,
                    "scope": sess.scope,
                }
            )

    def _refuse_proposal(
        self,
        code: str,
        message: str,
        *,
        subject: str,
        action: str,
        resource: str,
        proposer: str,
    ) -> None:
        """Log a refused proposal and raise. Nothing is written to the review queue.

        The refusal gets its own decision ID, so a person can look it up with
        ``rac decision <id>`` or in the dashboard.
        """
        from .decision_log import new_decision_id

        decision_id = new_decision_id()
        log = getattr(self._graph, "decision_log", None)
        if log is not None:
            log.write(
                {
                    "record_version": 1,
                    "record_type": "proposal",
                    "decision_id": decision_id,
                    "timestamp": _utcnow().isoformat(),
                    "agent_id": subject,
                    "action": action,
                    "resource": resource,
                    "status": "refused",
                    "code": code,
                    "proposed_by": proposer,
                    "detail": message[:500],
                }
            )
        raise ProposalRefusedError(code, message, decision_id=decision_id)

    def approve_grant(
        self,
        grant_id: str,
        approver_id: str,
        *,
        execution_mode: ExecutionMode | str | None = None,
        risk_level: RiskLevel | str | None = None,
        effective_from: datetime | None = None,
        effective_until: datetime | None = None,
        ttl_seconds: int | None = None,
        approved_at: datetime | None = None,
        signer: Any = None,
        inherit_proposed_expiry: bool = False,
        acknowledge_recommendation: bool = False,
        data_scope: DataScope | dict[str, Any] | str | None = None,
    ) -> GrantNode:
        """Approve a proposed grant (append-only, never deletes committed triples).

        If screening recommended ``reject``, the approval still goes ahead (the human
        decides), and an ``approval_override`` record naming the approver and the reasons
        is written to the decision log. Interfaces for people (the dashboard) require
        ``acknowledge_recommendation=True`` first.

        E14: the approver must pass ``execution_mode`` explicitly (``ValueError`` if
        omitted). ``risk_level`` is the approver's choice, or recomputed server-side
        from the action and resource sensitivity; the proposer's requested risk and
        execution mode are never inherited.

        By default, proposer-supplied ``effective_until`` values are NOT inherited
        (the approver must explicitly pass ``ttl_seconds`` or ``effective_until``,
        or set ``inherit_proposed_expiry=True``).

        Unsigned approvals (no ``signer``) are recorded with ``approvalSigned=unsigned``
        and are refused by ``evaluate_access`` whenever signed approvals are required.
        """
        eff_exec_mode = _coerce_execution_mode(execution_mode, what="approve_grant")
        existing = self.get_grant(grant_id)
        if existing is None:
            msg = f"Grant not found: {grant_id!r}"
            raise LookupError(msg)
        approver = _validate_human_approver(
            approver_id, grant_subject=existing.subject, proposed_by=existing.proposed_by
        )
        if existing.tampered:
            msg = f"Grant {grant_id!r} failed integrity checks and cannot be approved"
            raise ValueError(msg)
        if existing.status != GrantStatus.PROPOSED:
            msg = f"Only proposed grants can be approved (current status: {existing.status.value})"
            raise ValueError(msg)

        now = _ensure_utc(approved_at or _utcnow())
        if effective_from is not None:
            eff_from = _ensure_utc(effective_from)
        elif inherit_proposed_expiry and existing.effective_from is not None:
            eff_from = _ensure_utc(existing.effective_from)
        else:
            eff_from = now
        if ttl_seconds is not None:
            if ttl_seconds <= 0:
                msg = "ttl_seconds must be positive"
                raise ValueError(msg)
            eff_until: datetime | None = eff_from + timedelta(seconds=ttl_seconds)
        elif effective_until is not None:
            eff_until = _ensure_utc(effective_until)
        elif inherit_proposed_expiry:
            eff_until = existing.effective_until
        else:
            eff_until = None

        if eff_until is not None and eff_until <= eff_from:
            msg = "effective_until must be after effective_from"
            raise ValueError(msg)

        _, _, max_ttl = self._graph._resolve_signature_policy()
        if max_ttl is not None:
            if eff_until is None:
                msg = (
                    f"max_approval_ttl_seconds={max_ttl} is configured; approver must specify "
                    "ttl_seconds or effective_until"
                )
                raise ValueError(msg)
            if (eff_until - eff_from).total_seconds() > max_ttl:
                msg = (
                    f"Approval TTL exceeds max_approval_ttl_seconds={max_ttl}s"
                )
                raise ValueError(msg)

        # Column scope: the approver's choice, else what was requested. "All
        # columns" must be chosen on purpose, so a requested all-columns scope is never
        # carried into the approval silently; the approver passes data_scope for it.
        requested = existing.requested_data_scope
        if data_scope is None and requested is not None and requested.all_columns:
            raise DataScopeError(
                DATA_SCOPE_INVALID,
                "The request asks for all columns. Pass data_scope to approve it, "
                "with all_columns=True only if every column is meant.",
            )
        eff_scope = _validate_scope_for(
            existing.resource,
            _read_scope(data_scope) if data_scope is not None else existing.requested_data_scope,
        )

        eff_sens = _derive_sensitivity(existing.resource, existing.sensitivity)
        eff_risk = (
            _coerce_risk_level(risk_level)
            if risk_level is not None
            else _compute_risk_level(existing.action, existing.resource, eff_sens)
        )

        g_node = pyoxigraph.NamedNode(existing.iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)

        # Legacy proposals (written before E14) stored the proposer's values directly in
        # P_RISK_LEVEL / P_EXECUTION_MODE. Move them to the P_REQUESTED_* predicates so the
        # approver's values are the only effective ones.
        remove_quads: list[pyoxigraph.Quad] = []
        migrate_quads: list[pyoxigraph.Quad] = []
        for eff_pred, req_pred in (
            (P_RISK_LEVEL, P_REQUESTED_RISK_LEVEL),
            (P_EXECUTION_MODE, P_REQUESTED_EXECUTION_MODE),
        ):
            legacy = list(
                self._store.quads_for_pattern(
                    g_node, pyoxigraph.NamedNode(eff_pred), None, graph_node
                )
            )
            has_requested = any(
                True
                for _ in self._store.quads_for_pattern(
                    g_node, pyoxigraph.NamedNode(req_pred), None, graph_node
                )
            )
            remove_quads.extend(legacy)
            if not has_requested:
                migrate_quads.extend(
                    pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(req_pred), q.object, graph_node)
                    for q in legacy
                )

        quads: list[pyoxigraph.Quad] = [
            *migrate_quads,
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_STATUS), _lit(GrantStatus.APPROVED.value), graph_node
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_APPROVED_BY), _lit(approver), graph_node),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_APPROVED_AT), _dt_lit(now), graph_node),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_EFFECTIVE_FROM), _dt_lit(eff_from), graph_node
            ),
            pyoxigraph.Quad(
                g_node,
                pyoxigraph.NamedNode(P_APPROVED_EFFECTIVE_FROM),
                _dt_lit(eff_from),
                graph_node,
            ),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_RISK_LEVEL), _lit(eff_risk.value), graph_node
            ),
            pyoxigraph.Quad(
                g_node,
                pyoxigraph.NamedNode(P_EXECUTION_MODE),
                _lit(eff_exec_mode.value),
                graph_node,
            ),
        ]
        if existing.sensitivity is None:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_SENSITIVITY), _lit(eff_sens), graph_node
                )
            )
        if eff_scope is not None:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_DATA_SCOPE), _lit(eff_scope.to_json()), graph_node
                )
            )
        if eff_until is not None:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_EFFECTIVE_UNTIL), _dt_lit(eff_until), graph_node
                )
            )
            quads.append(
                pyoxigraph.Quad(
                    g_node,
                    pyoxigraph.NamedNode(P_APPROVED_EFFECTIVE_UNTIL),
                    _dt_lit(eff_until),
                    graph_node,
                )
            )

        eff_signer = signer or self._graph._approval_signer
        if eff_signer is not None:
            from .activity import canonical_step_conditions_json, coerce_step_conditions
            from .signing import canonical_approval_payload

            sc_canon = (
                canonical_step_conditions_json(coerce_step_conditions(existing.step_conditions))
                if existing.step_conditions
                else None
            )
            pc_canon = _canonical_param_constraints_json(existing.param_constraints)
            payload = canonical_approval_payload(
                grant_id=existing.grant_id,
                subject=existing.subject,
                action=existing.action,
                resource=existing.resource,
                approved_by=approver,
                approved_at=now,
                effective_from=eff_from,
                approved_effective_until=eff_until,
                risk_level=eff_risk.value,
                sensitivity=eff_sens,
                status=GrantStatus.APPROVED.value,
                store_id=self._graph.store_id,
                execution_mode=eff_exec_mode.value,
                data_scope=eff_scope.to_json() if eff_scope is not None else None,
                step_conditions=sc_canon,
                param_constraints=pc_canon,
            )
            sig_b64 = eff_signer.sign(payload)
            quads.extend(
                [
                    pyoxigraph.Quad(
                        g_node,
                        pyoxigraph.NamedNode(P_APPROVAL_SIGNATURE),
                        _lit(sig_b64),
                        graph_node,
                    ),
                    pyoxigraph.Quad(
                        g_node,
                        pyoxigraph.NamedNode(P_APPROVAL_KEY_ID),
                        _lit(eff_signer.key_id),
                        graph_node,
                    ),
                ]
            )
        quads.append(
            pyoxigraph.Quad(
                g_node,
                pyoxigraph.NamedNode(P_APPROVAL_SIGNED),
                _lit("signed" if eff_signer is not None else "unsigned"),
                graph_node,
            )
        )

        self._add_quads_atomic(quads, check_invariants=True, remove_quads=remove_quads)
        self._materialize_approved_resource(existing.resource, signed=eff_signer is not None)
        updated = self.get_grant(grant_id)
        assert updated is not None
        if existing.recommendation == "reject":
            log = getattr(self._graph, "decision_log", None)
            if log is not None:
                log.write(
                    {
                        "record_version": 1,
                        "record_type": "approval_override",
                        "timestamp": _utcnow().isoformat(),
                        "grant_id": existing.grant_id,
                        "agent_id": existing.subject,
                        "action": existing.action,
                        "resource": existing.resource,
                        "approved_by": approver,
                        "recommendation": existing.recommendation,
                        "reasons": existing.recommendation_reasons,
                        "acknowledged": bool(acknowledge_recommendation),
                    }
                )
        return updated

    def _materialize_approved_resource(self, resource: str, *, signed: bool) -> None:
        """Materialise hierarchy for an approved grant, declaring MCP tool modes (E3).

        Tool modes are declared only by approvals; when signed approvals are required,
        only by signed approvals.
        """
        from .hierarchy import materialize_resource_hierarchy

        require_signed, _, _ = self._graph._resolve_signature_policy()
        try:
            materialize_resource_hierarchy(
                self._graph.store,
                resource,
                declare_tool_mode=(signed or not require_signed),
            )
        except Exception:
            logger.debug("Skipping hierarchy materialization for %r", resource, exc_info=True)

    def reject_grant(
        self,
        grant_id: str,
        reviewer_id: str,
        *,
        reason: str = "",
        rejected_at: datetime | None = None,
    ) -> GrantNode:
        """Reject a proposed grant (append-only)."""
        reviewer = _validate_lifecycle_actor(reviewer_id)
        existing = self.get_grant(grant_id)
        if existing is None:
            msg = f"Grant not found: {grant_id!r}"
            raise LookupError(msg)
        if existing.status != GrantStatus.PROPOSED:
            msg = f"Only proposed grants can be rejected (current status: {existing.status.value})"
            raise ValueError(msg)

        now = _ensure_utc(rejected_at or _utcnow())
        g_node = pyoxigraph.NamedNode(existing.iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        quads = [
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_STATUS), _lit(GrantStatus.REJECTED.value), graph_node
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_REJECTED_BY), _lit(reviewer), graph_node),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_REJECTED_AT), _dt_lit(now), graph_node),
        ]
        if reason:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_REJECTION_REASON), _lit(reason), graph_node
                )
            )
        self._add_quads_atomic(quads, check_invariants=False)
        updated = self.get_grant(grant_id)
        assert updated is not None
        return updated

    def revoke_grant(
        self,
        grant_id: str,
        revoker_id: str,
        *,
        reason: str = "",
        revoked_at: datetime | None = None,
        signer: Any = None,
    ) -> GrantNode:
        """Revoke an approved grant by closing ``effectiveUntil = now`` (never deletes triples)."""
        revoker = _validate_lifecycle_actor(revoker_id)
        existing = self.get_grant(grant_id)
        if existing is None:
            msg = f"Grant not found: {grant_id!r}"
            raise LookupError(msg)
        if existing.status != GrantStatus.APPROVED:
            msg = f"Only approved grants can be revoked (current status: {existing.status.value})"
            raise ValueError(msg)

        eff_signer = signer or self._graph._approval_signer
        require_signed, _, _ = self._graph._resolve_signature_policy()
        if (require_signed or existing.approval_signature) and eff_signer is None:
            msg = (
                "Cannot revoke a signed grant without an approval_signer: "
                "an unsigned revocation can be undone by deleting revocation triples. "
                "Pass signer= or configure approval_signer on PermissionGraph."
            )
            raise ValueError(msg)

        now = _ensure_utc(revoked_at or _utcnow())
        g_node = pyoxigraph.NamedNode(existing.iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        quads = [
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_STATUS), _lit(GrantStatus.REVOKED.value), graph_node
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_REVOKED_BY), _lit(revoker), graph_node),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_REVOKED_AT), _dt_lit(now), graph_node),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_EFFECTIVE_UNTIL), _dt_lit(now), graph_node
            ),
        ]
        if reason:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_REJECTION_REASON), _lit(reason), graph_node
                )
            )
        self._add_quads_atomic(quads, check_invariants=False)
        if eff_signer is not None:
            self._record_signed_revocation(existing.grant_id, eff_signer, now)
        updated = self.get_grant(grant_id)
        assert updated is not None
        return updated

    def edit_and_supersede_grant(
        self,
        grant_id: str,
        approver_id: str,
        *,
        action: str | None = None,
        resource: str | None = None,
        effective_from: datetime | None = None,
        effective_until: datetime | None = None,
        ttl_seconds: int | None = None,
        risk_level: RiskLevel | str | None = None,
        reasoning: str | None = None,
        sensitivity: SensitivityLevel | str | None = None,
        execution_mode: ExecutionMode | str | None = None,
        data_scope: DataScope | dict[str, Any] | str | None = None,
        param_constraints: Any = None,
        step_conditions: Any = None,
        at: datetime | None = None,
        signer: Any = None,
        acknowledge_recommendation: bool = False,
    ) -> GrantNode:
        """Close *grant_id* and append a new approved Grant Node with ``supersedes`` link.

        Never deletes any triples from the original grant node. If invariants fail
        on the replacement grant, both the close quads and the new node are rolled back.

        E14: like ``approve_grant``, the approver must pass ``execution_mode``
        explicitly, and ``risk_level`` is the approver's value or recomputed from the
        action and sensitivity (never copied from the superseded grant or proposal).

        Column scope: *data_scope* when given, else the scope the superseded
        grant carries (its approved scope, or for a proposal the requested one, under
        the same rules as ``approve_grant``). A replacement never loses the scope.

        Screening: the replacement is screened like a new proposal; a permission-system
        target is refused, and replacing a grant flagged "reject" (or replacing any grant
        with one that would be flagged) is recorded as an approval override, as in
        ``approve_grant``.
        """
        new_exec_mode = _coerce_execution_mode(execution_mode, what="edit_and_supersede_grant")
        existing = self.get_grant(grant_id)
        if existing is None:
            msg = f"Grant not found: {grant_id!r}"
            raise LookupError(msg)
        approver = _validate_human_approver(
            approver_id, grant_subject=existing.subject, proposed_by=existing.proposed_by
        )
        if existing.tampered:
            msg = f"Grant {grant_id!r} failed integrity checks and cannot be superseded"
            raise ValueError(msg)
        if existing.status not in (GrantStatus.PROPOSED, GrantStatus.APPROVED):
            msg = f"Cannot supersede grant in status {existing.status.value!r}"
            raise ValueError(msg)

        eff_signer = signer or self._graph._approval_signer
        require_signed, _, max_ttl = self._graph._resolve_signature_policy()
        if (
            existing.status == GrantStatus.APPROVED
            and (require_signed or existing.approval_signature)
            and eff_signer is None
        ):
            msg = (
                "Cannot supersede a signed approved grant without an approval_signer: "
                "pass signer= or configure approval_signer on PermissionGraph."
            )
            raise ValueError(msg)

        now = _ensure_utc(at or _utcnow())
        new_action = normalize_action(action or existing.action).value
        new_resource = (resource or existing.resource).strip()
        if not new_resource:
            msg = "resource must not be empty"
            raise ValueError(msg)
        new_sens = _derive_sensitivity(
            new_resource,
            sensitivity if sensitivity is not None else existing.sensitivity,
        )
        new_mark, new_reasons = _propose_gate_mark(existing.subject, new_action, new_resource, new_sens)
        if new_mark == "blocked":
            msg = (
                "denied: agents may not change or use the permission system "
                f"({'; '.join(new_reasons) or 'permission system resource'})"
            )
            raise PermissionError(msg)
        new_risk = (
            _coerce_risk_level(risk_level)
            if risk_level is not None
            else _compute_risk_level(new_action, new_resource, new_sens)
        )

        eff_from = _ensure_utc(effective_from or now)
        if ttl_seconds is not None:
            if ttl_seconds <= 0:
                msg = "ttl_seconds must be positive"
                raise ValueError(msg)
            eff_until: datetime | None = eff_from + timedelta(seconds=ttl_seconds)
        else:
            eff_until = _ensure_utc(effective_until) if effective_until is not None else None
        if eff_until is not None and eff_until <= eff_from:
            msg = "effective_until must be after effective_from"
            raise ValueError(msg)
        if max_ttl is not None:
            if eff_until is None:
                msg = (
                    f"max_approval_ttl_seconds={max_ttl} is configured; approver must specify "
                    "ttl_seconds or effective_until"
                )
                raise ValueError(msg)
            if (eff_until - eff_from).total_seconds() > max_ttl:
                msg = f"Approval TTL exceeds max_approval_ttl_seconds={max_ttl}s"
                raise ValueError(msg)

        # Column scope carries over unless the approver passes a new one.
        if data_scope is not None:
            carried = _read_scope(data_scope)
        elif existing.status == GrantStatus.APPROVED:
            carried = existing.data_scope
        else:
            carried = existing.requested_data_scope
            if carried is not None and carried.all_columns:
                raise DataScopeError(
                    DATA_SCOPE_INVALID,
                    "The request asks for all columns. Pass data_scope to approve it, "
                    "with all_columns=True only if every column is meant.",
                )
        new_scope = _validate_scope_for(new_resource, carried)

        new_id = str(uuid.uuid4())
        new_iri = _grant_iri(new_id)
        old_node = pyoxigraph.NamedNode(existing.iri)
        new_node = pyoxigraph.NamedNode(new_iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)

        quads: list[pyoxigraph.Quad] = []

        # 1. Close old grant without deleting triples
        quads.append(
            pyoxigraph.Quad(old_node, pyoxigraph.NamedNode(P_SUPERSEDED_BY), new_node, graph_node)
        )
        if existing.status == GrantStatus.APPROVED:
            quads.extend(
                [
                    pyoxigraph.Quad(
                        old_node,
                        pyoxigraph.NamedNode(P_STATUS),
                        _lit(GrantStatus.REVOKED.value),
                        graph_node,
                    ),
                    pyoxigraph.Quad(
                        old_node, pyoxigraph.NamedNode(P_REVOKED_BY), _lit(approver), graph_node
                    ),
                    pyoxigraph.Quad(
                        old_node, pyoxigraph.NamedNode(P_REVOKED_AT), _dt_lit(now), graph_node
                    ),
                    pyoxigraph.Quad(
                        old_node, pyoxigraph.NamedNode(P_EFFECTIVE_UNTIL), _dt_lit(now), graph_node
                    ),
                ]
            )
        else:
            quads.extend(
                [
                    pyoxigraph.Quad(
                        old_node,
                        pyoxigraph.NamedNode(P_STATUS),
                        _lit(GrantStatus.REJECTED.value),
                        graph_node,
                    ),
                    pyoxigraph.Quad(
                        old_node, pyoxigraph.NamedNode(P_REJECTED_BY), _lit(approver), graph_node
                    ),
                    pyoxigraph.Quad(
                        old_node, pyoxigraph.NamedNode(P_REJECTED_AT), _dt_lit(now), graph_node
                    ),
                    pyoxigraph.Quad(
                        old_node,
                        pyoxigraph.NamedNode(P_REJECTION_REASON),
                        _lit(f"Superseded by {new_id}"),
                        graph_node,
                    ),
                ]
            )

        # 2. Append new approved grant node with supersedes pointer
        quads.extend(
            [
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(_RDF_TYPE),
                    pyoxigraph.NamedNode(_GRANT_CLASS),
                    graph_node,
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_SUBJECT), _lit(existing.subject), graph_node
                ),
                *(
                    [
                        pyoxigraph.Quad(
                            new_node,
                            pyoxigraph.NamedNode(P_SUBJECT_NODE),
                            pyoxigraph.NamedNode(agent_iri),
                            graph_node,
                        )
                    ]
                    if (agent_iri := _agent_node_iri(existing.subject)) is not None
                    else []
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_ACTION), _lit(new_action), graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_RESOURCE), _lit(new_resource), graph_node
                ),
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(P_RESOURCE_NODE),
                    pyoxigraph.NamedNode(_resource_node_iri(new_resource)),
                    graph_node,
                ),
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(P_STATUS),
                    _lit(GrantStatus.APPROVED.value),
                    graph_node,
                ),
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(P_PROPOSED_BY),
                    _lit(existing.proposed_by),
                    graph_node,
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_PROPOSED_AT), _dt_lit(now), graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_APPROVED_BY), _lit(approver), graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_APPROVED_AT), _dt_lit(now), graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_EFFECTIVE_FROM), _dt_lit(eff_from), graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_SUPERSEDES), old_node, graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_RISK_LEVEL), _lit(new_risk.value), graph_node
                ),
            ]
        )
        if eff_until is not None:
            quads.append(
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(P_EFFECTIVE_UNTIL),
                    _dt_lit(eff_until),
                    graph_node,
                )
            )
            quads.append(
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(P_APPROVED_EFFECTIVE_UNTIL),
                    _dt_lit(eff_until),
                    graph_node,
                )
            )
        if existing.evidence:
            quads.append(
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_EVIDENCE), _lit(existing.evidence), graph_node
                )
            )
        final_reasoning = reasoning if reasoning is not None else existing.reasoning
        if final_reasoning:
            quads.append(
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_REASONING), _lit(final_reasoning), graph_node
                )
            )
        if new_sens:
            quads.append(
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_SENSITIVITY), _lit(new_sens), graph_node
                )
            )
        if new_scope is not None:
            quads.append(
                pyoxigraph.Quad(
                    new_node,
                    pyoxigraph.NamedNode(P_DATA_SCOPE),
                    _lit(new_scope.to_json()),
                    graph_node,
                )
            )
        eff_param_constraints = (
            existing.param_constraints if param_constraints is None else param_constraints
        )
        pc_canon: str | None = None
        if eff_param_constraints:
            pc_canon = _canonical_param_constraints_json(eff_param_constraints)
            if pc_canon:
                quads.append(
                    pyoxigraph.Quad(
                        new_node,
                        pyoxigraph.NamedNode(P_PARAM_CONSTRAINTS),
                        _lit(pc_canon),
                        graph_node,
                    )
                )
        eff_step_conditions = (
            existing.step_conditions if step_conditions is None else step_conditions
        )
        sc_canon: str | None = None
        if eff_step_conditions:
            from .activity import (
                canonical_step_conditions_json,
                coerce_step_conditions,
                step_condition_quads,
            )

            sc_list = coerce_step_conditions(eff_step_conditions)
            if sc_list:
                quads.extend(step_condition_quads(new_id, sc_list, graph_node))
                sc_canon = canonical_step_conditions_json(sc_list)
        quads.append(
            pyoxigraph.Quad(
                new_node,
                pyoxigraph.NamedNode(P_EXECUTION_MODE),
                _lit(new_exec_mode.value),
                graph_node,
            )
        )
        quads.append(
            pyoxigraph.Quad(
                new_node,
                pyoxigraph.NamedNode(P_APPROVAL_SIGNED),
                _lit("signed" if eff_signer is not None else "unsigned"),
                graph_node,
            )
        )
        if eff_signer is not None:
            from .signing import canonical_approval_payload

            payload = canonical_approval_payload(
                grant_id=new_id,
                subject=existing.subject,
                action=new_action,
                resource=new_resource,
                approved_by=approver,
                approved_at=now,
                effective_from=eff_from,
                approved_effective_until=eff_until,
                risk_level=new_risk.value,
                sensitivity=new_sens,
                status=GrantStatus.APPROVED.value,
                store_id=self._graph.store_id,
                execution_mode=new_exec_mode.value,
                data_scope=new_scope.to_json() if new_scope is not None else None,
                step_conditions=sc_canon,
                param_constraints=pc_canon,
            )
            sig_b64 = eff_signer.sign(payload)
            quads.extend(
                [
                    pyoxigraph.Quad(
                        new_node,
                        pyoxigraph.NamedNode(P_APPROVAL_SIGNATURE),
                        _lit(sig_b64),
                        graph_node,
                    ),
                    pyoxigraph.Quad(
                        new_node,
                        pyoxigraph.NamedNode(P_APPROVAL_KEY_ID),
                        _lit(eff_signer.key_id),
                        graph_node,
                    ),
                ]
            )
        from .shapes import validate_grant_quads

        validate_grant_quads(
            [q for q in quads if q.subject == new_node],
            operation="edit_and_supersede_grant",
            error_log=getattr(self._graph, "error_log", None),
        )
        self._add_quads_atomic(quads, check_invariants=True)
        self._materialize_approved_resource(new_resource, signed=eff_signer is not None)
        if existing.status == GrantStatus.APPROVED and eff_signer is not None:
            self._record_signed_revocation(existing.grant_id, eff_signer, now)
        created = self.get_grant(new_id)
        assert created is not None
        flagged = existing.status == GrantStatus.PROPOSED and existing.recommendation == "reject"
        if flagged or new_mark == "reject":
            log = getattr(self._graph, "decision_log", None)
            if log is not None:
                log.write(
                    {
                        "record_version": 1,
                        "record_type": "approval_override",
                        "timestamp": _utcnow().isoformat(),
                        "grant_id": new_id,
                        "supersedes": existing.grant_id,
                        "agent_id": existing.subject,
                        "action": new_action,
                        "resource": new_resource,
                        "approved_by": approver,
                        "recommendation": "reject",
                        "reasons": (existing.recommendation_reasons if flagged else []) + list(new_reasons),
                        "acknowledged": bool(acknowledge_recommendation),
                    }
                )
        return created

    # ── Read & History Queries ─────────────────────────────────────────────

    def _hydrate_grants(self, grant_iris: list[str] | None = None) -> list[GrantNode]:
        """Load GrantNodes from Oxigraph (see ``hydrate_grants_from_store``)."""
        return hydrate_grants_from_store(self._store, grant_iris)

    def get_grant(self, grant_id: str) -> GrantNode | None:
        grants = self._hydrate_grants([_grant_iri(grant_id)])
        return grants[0] if grants else None

    def list_grants(
        self,
        *,
        status: GrantStatus | str | None = None,
        subject: str | None = None,
        risk_level: RiskLevel | str | None = None,
        as_of: datetime | None = None,
    ) -> list[GrantNode]:
        """List grants with optional status, subject, risk_level, and as_of filters."""
        all_grants = self._hydrate_grants()
        norm_subj = _normalize_subject(subject) if subject else None
        target_status = (
            status
            if isinstance(status, GrantStatus)
            else (GrantStatus(status.lower()) if status else None)
        )
        target_risk = (
            risk_level
            if isinstance(risk_level, RiskLevel)
            else (RiskLevel(risk_level.lower()) if risk_level else None)
        )
        t = _ensure_utc(as_of) if as_of is not None else None

        filtered: list[GrantNode] = []
        for g in all_grants:
            if norm_subj and g.subject != norm_subj:
                continue
            if target_risk and g.risk_level != target_risk:
                continue
            if t is not None:
                hist_status = g.status_as_of(t)
                if hist_status is None:
                    continue
                if target_status and hist_status != target_status:
                    continue
                filtered.append(g.model_copy(update={"status": hist_status}))
            else:
                if target_status and g.status != target_status:
                    continue
                filtered.append(g)
        return filtered

    def get_supersedes_chain(self, grant_id: str) -> list[GrantNode]:
        """Return the ordered lineage chain (oldest -> newest) containing *grant_id*."""
        start = self.get_grant(grant_id)
        if start is None:
            return []

        # Walk backward via supersedes
        back: list[GrantNode] = [start]
        seen = {start.grant_id}
        curr = start
        while curr.supersedes and curr.supersedes not in seen:
            prev = self.get_grant(curr.supersedes)
            if prev is None:
                break
            back.append(prev)
            seen.add(prev.grant_id)
            curr = prev
        back.reverse()

        # Walk forward via superseded_by
        curr = start
        while curr.superseded_by and curr.superseded_by not in seen:
            nxt = self.get_grant(curr.superseded_by)
            if nxt is None:
                break
            back.append(nxt)
            seen.add(nxt.grant_id)
            curr = nxt

        return back

    # ── Signed Monotonic Revocation List ──────────────────────────────────

    def get_revocation_list(self) -> Any | None:
        """Load the persisted ``SignedRevocationList`` from Oxigraph, or None if absent."""
        from .signing import SignedRevocationList

        q = f"""
        SELECT ?payload WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{_REVOCATION_LIST_IRI}> <{P_REVOCATION_LIST_JSON}> ?payload .
          }}
        }}
        """
        raw_values = [_term_str(row["payload"]) for row in self._store.query(q)]
        if not raw_values:
            return None
        if len(raw_values) > 1:
            # Multiple revocation list payloads injected -> treat as tampered
            msg = "Tampered revocation list: multiple payloads present"
            raise ValueError(msg)
        return SignedRevocationList.model_validate_json(raw_values[0])

    def _record_signed_revocation(
        self,
        grant_id: str,
        signer: Any,
        now: datetime,
    ) -> Any:
        """Append *grant_id* -> *now* to the monotonic Ed25519-signed revocation list.

        H-2: Verifies any existing SRL against trusted keys (+ the active signer's
        public key), ``store_id``, and the revocation watermark BEFORE appending and
        re-signing, preventing revocation-laundering attacks where an unverified or
        wiped SRL in Oxigraph is silently signed by the next legitimate revocation.
        """
        from .signing import sign_revocation_list

        graph = self._graph
        _, trusted_keys, _ = graph._resolve_signature_policy()
        verify_keys = dict(trusted_keys)
        if hasattr(signer, "key_id") and hasattr(signer, "public_key"):
            verify_keys.setdefault(signer.key_id, signer.public_key)

        wm_ok, file_val, _ = graph._current_watermark_state()
        if not wm_ok:
            msg = "Refusing to update revocation list: revocation watermark is corrupt or regressed"
            raise ValueError(msg)
        proc_seq = type(graph)._process_revocation_seq.get(graph._process_seq_key(), 0)
        hwm = max(graph._revocation_high_water_mark, file_val, proc_seq)

        existing_srl = self.get_revocation_list()
        if existing_srl is None:
            if hwm > 0:
                msg = (
                    f"Refusing to initialize new revocation list: watermark expects sequence >= {hwm} "
                    "but stored revocation list is missing"
                )
                raise ValueError(msg)
        else:
            if not existing_srl.verify(verify_keys, expected_store_id=graph.store_id):
                msg = "Refusing to re-sign unverified or tampered revocation list"
                raise ValueError(msg)
            if existing_srl.sequence < hwm:
                msg = (
                    f"Refusing to re-sign rolled-back revocation list "
                    f"(sequence {existing_srl.sequence} < watermark {hwm})"
                )
                raise ValueError(msg)
            if graph._revocation_watermark_path is not None and file_val == 0 and existing_srl.sequence > 0:
                msg = (
                    "Refusing to re-sign revocation list while watermark file is missing/zero "
                    f"and stored sequence is {existing_srl.sequence}; run init_revocation_watermark first"
                )
                raise ValueError(msg)

        next_seq = (existing_srl.sequence + 1) if existing_srl is not None else 1
        revoked = dict(existing_srl.revoked_grants) if existing_srl is not None else {}
        revoked.setdefault(grant_id, _iso(now))

        new_srl = sign_revocation_list(
            signer,
            sequence=next_seq,
            revoked_grants=revoked,
            updated_at=now,
            store_id=graph.store_id,
        )

        rl_node = pyoxigraph.NamedNode(_REVOCATION_LIST_IRI)
        pred_node = pyoxigraph.NamedNode(P_REVOCATION_LIST_JSON)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        q = f"""
        SELECT ?o WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{_REVOCATION_LIST_IRI}> <{P_REVOCATION_LIST_JSON}> ?o .
          }}
        }}
        """
        old_quads = [
            pyoxigraph.Quad(rl_node, pred_node, row["o"], graph_node)
            for row in self._store.query(q)
        ]
        for oq in old_quads:
            self._store.remove(oq)
        self._store.add(
            pyoxigraph.Quad(rl_node, pred_node, _lit(new_srl.model_dump_json()), graph_node)
        )
        self._graph._update_revocation_watermark(new_srl.sequence)
        return new_srl

    def _verified_revoked_grant_map(
        self,
        trusted_keys: dict[str, Any],
    ) -> tuple[bool, dict[str, datetime | None]]:
        """Return ``(ok, {grant_id: revoked_at})``; ``ok=False`` means fail closed.

        B12: fails closed when the watermark location is missing (signing required on a
        store without a watermark path), when the watermark file is unusable (directory,
        empty, non-integer, deleted or lowered after being recorded), when the file holds
        ``0`` while the stored list has ``sequence > 0``, and when the stored list is
        absent or older than the highest sequence seen by this process or the file.
        """
        graph = self._graph
        if graph._revocation_watermark_path is None:
            return False, {}
        wm_ok, file_val, _file_present = graph._current_watermark_state()
        if not wm_ok:
            return False, {}
        proc_seq = type(graph)._process_revocation_seq.get(graph._process_seq_key(), 0)
        hwm = max(graph._revocation_high_water_mark, file_val, proc_seq)
        try:
            srl = self.get_revocation_list()
        except Exception:  # noqa: BLE001
            return False, {}

        if srl is None:
            if hwm > 0:
                return False, {}
            return True, {}

        if not srl.verify(trusted_keys, expected_store_id=graph.store_id):
            return False, {}
        if srl.sequence < hwm:
            return False, {}
        if file_val == 0 and srl.sequence > 0:
            # H-3 / B12: A missing or zeroed watermark next to a non-empty signed list
            # fails closed until an operator explicitly calls init_revocation_watermark().
            return False, {}

        graph._update_revocation_watermark(srl.sequence)
        if graph._revocation_watermark_corrupt:
            return False, {}
        parsed: dict[str, datetime | None] = {}
        for gid, ts_str in srl.revoked_grants.items():
            try:
                parsed[gid] = _parse_dt(ts_str)
            except (TypeError, ValueError):
                parsed[gid] = None  # unparsable timestamp: treat as revoked since forever
        return True, parsed

    # ── Runtime Evaluation ─────────────────────────────────────────────────

    def _subject_decision_at(
        self,
        subject: str,
        action: ActionTier,
        resource: str,
        t: datetime,
    ) -> str:
        """Return ``'allow'``, ``'approval_required'``, or ``'deny'`` for *subject* at *t*."""
        return self._subject_decision_detail(subject, action, resource, t).decision

    def _subject_decision_detail(
        self,
        subject: str,
        action: ActionTier,
        resource: str,
        t: datetime,
        *,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> SubjectDecision:
        """Evaluate *subject* at *t* and keep every reason (see ``decision_log`` codes)."""
        from . import decision_log as dl
        from .hierarchy import (
            ancestors_for_resource,
            can_inherit_from_parent,
            get_declared_tool_mode,
            get_tool_mode,
            is_permission_system_resource,
            is_protected_control_plane,
            validate_request_resource,
        )
        from .invariants import RUNTIME_INVARIANTS, _is_human_subject

        subj_label = subject if isinstance(subject, str) else repr(subject)

        def stop(code: str, detail: str) -> SubjectDecision:
            return SubjectDecision(
                subject=subj_label, decision="deny", rule=code, rule_detail=detail
            )

        # C9/E4/E12: strict validation. Traversal (also percent-encoded, double-encoded or
        # fullwidth), empty segments, control/surrogate/format characters, and categories
        # that are not an exact lowercase known prefix are denied, never normalised.
        clean_res = validate_request_resource(resource)
        if clean_res is None or ".." in clean_res.split("/"):
            return stop(dl.RULE_INVALID_RESOURCE, "Resource key failed strict validation")

        # E4: subjects carrying control/surrogate/format characters are denied outright
        # (never silently stripped into a different, valid subject).
        if not isinstance(subject, str) or any(
            unicodedata.category(ch) in ("Cc", "Cs", "Cf", "Co", "Cn", "Zl", "Zp") for ch in subject
        ):
            return stop(
                dl.RULE_INVALID_SUBJECT_CHARS,
                "Subject contains control, surrogate or format characters",
            )
        try:
            norm_subject = _normalize_subject(subject)
        except (ValueError, TypeError, UnicodeError) as exc:
            return stop(dl.RULE_INVALID_SUBJECT, f"Subject could not be normalised: {exc}")
        subj_label = norm_subject
        # Agents can take no action at all, not even read, on the permission system itself:
        # its rules, keys, revocation list, decision log, backup spool and store files.
        if not _is_human_subject(norm_subject) and is_permission_system_resource(
            clean_res, self._permission_system_paths()
        ):
            return stop(
                dl.RULE_PERMISSION_SYSTEM_PROTECTED,
                f"Agents cannot {action.value} the permission system resource {clean_res}",
            )
        # E8: agents can never write/delete/admin protected control-plane resources
        # (audit tables, rac_grants, approvals, revocations, signing_keys, permissions/*).
        if (
            action.rank >= ActionTier.WRITE.rank
            and not _is_human_subject(norm_subject)
            and is_protected_control_plane(clean_res)
        ):
            return stop(
                dl.RULE_CONTROL_PLANE_PROTECTED,
                f"Agents cannot {action.value} protected control-plane resource {clean_res}",
            )
        # Dynamic runtime invariants over the active run's ephemeral activity graph.
        if run_id is not None and not _is_human_subject(norm_subject):
            eff_rt_overrides = set(getattr(self._graph, "_enabled_runtime_invariants", None) or ())
            if norm_subject.startswith("agent:"):
                try:
                    prof = self._graph.get_agent_profile(norm_subject)
                    if str(prof.get("data_leak_protection") or "").lower() == "true":
                        eff_rt_overrides.add("dynamic-no-lethal-trifecta")
                except Exception:
                    logger.debug(
                        "Skipping agent profile lookup for %r", norm_subject, exc_info=True
                    )
            ok_rt, rt_violation = RUNTIME_INVARIANTS.evaluate(
                self._store,
                run_id=run_id,
                agent_id=norm_subject,
                action=action.value,
                resource=clean_res,
                enabled_overrides=eff_rt_overrides,
            )
            if not ok_rt:
                return stop(
                    dl.RULE_RUNTIME_INVARIANT_VIOLATION,
                    rt_violation or "Runtime invariant violation",
                )
        from .grant_filter import grant_refusal, resolve_grant_policy
        from .param_constraints import coerce_param_constraints, evaluate_param_constraints
        from .paths import code_request_reaches

        policy = resolve_grant_policy(self._graph)
        if policy.stop is not None:
            return stop(*policy.stop)

        ancestors = set(ancestors_for_resource(self._store, clean_res))
        declared_tool_mode = get_declared_tool_mode(self._store, clean_res)
        child_tool_mode = declared_tool_mode or get_tool_mode(self._store, clean_res)
        saw_allow = False
        saw_approval_required = False
        reaches_review = False
        limit_broken = limit_met = False
        tool_res, short = clean_res, None
        if clean_res.startswith("mcp/") and clean_res.count("/") > 1:
            # A call to ``mcp/srv/pay/create`` is still bound by the limits on ``mcp/srv/pay``,
            # and ``mcp/pay`` is the short name of ``mcp/<any server>/pay``.
            tool_res = "/".join(clean_res.split("/")[:3])
            short = f"mcp/{tool_res.split('/')[2]}"
        candidates: list[CandidateOutcome] = []
        matched: list[str] = []

        def refuse(g: GrantNode, code: str, detail: str) -> None:
            candidates.append(
                CandidateOutcome(
                    grant_id=g.grant_id, grant_resource=g.resource, code=code, detail=detail
                )
            )

        for g in self._hydrate_active_candidate_grants(norm_subject):
            if g.tampered and norm_subject in (g.all_subjects or [g.subject]):
                # C13: an integrity failure on any of the subject's grants fails closed.
                return SubjectDecision(
                    subject=norm_subject,
                    decision="deny",
                    rule=dl.RULE_GRANT_TAMPERED,
                    rule_detail=f"Grant {g.grant_id} failed integrity checks",
                )
            if g.subject != norm_subject:
                refuse(g, dl.CAND_SUBJECT_MISMATCH, f"Grant subject is {g.subject}")
                continue
            refusal = grant_refusal(g, policy, t)
            if refusal is not None:
                refuse(g, *refusal)
                continue

            g_res = g.resource.strip()
            if g_res == short:
                g_res = tool_res
            limit_ok, limit_reason = True, ""
            if g.param_constraints and arguments is not None:
                limit_ok, limit_reason = evaluate_param_constraints(
                    coerce_param_constraints(g.param_constraints), arguments
                )
                if g_res in (clean_res, tool_res) and action_satisfies(g.action, action):
                    limit_met = limit_met or limit_ok
                    limit_broken = limit_broken or not limit_ok
            direct_or_wild = _resource_matches(g_res, clean_res)
            inherited_parent = g_res in ancestors and g_res != clean_res

            if (
                g.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL
                and not direct_or_wild
                and code_request_reaches(clean_res, g_res)
                and action_satisfies(g.action, action)
            ):
                # ``src/*`` includes ``src/keys.py``, which a person put under Review.
                reaches_review = True

            if not direct_or_wild and not inherited_parent:
                refuse(g, dl.CAND_RESOURCE_NO_MATCH, f"{g_res} does not cover {clean_res}")
                continue

            # Apply sensitivity-guarded inheritance & fail-closed MCP toolMode check
            if g_res != clean_res:
                ok_inherit, why = can_inherit_from_parent(
                    g_res,
                    clean_res,
                    granted_action=g.action,
                    child_tool_mode=child_tool_mode,
                    tool_mode_declared=(declared_tool_mode is not None),
                )
                if not ok_inherit:
                    refuse(g, dl.CAND_INHERIT_REFUSED, why or "Inheritance refused")
                    continue

            # C2: For MCP server -> read-tool inheritance, ONLY an explicit `read` grant on the
            # server covers a tool whose perm:toolMode was explicitly declared as "read" in the graph.
            # `propose` NEVER grants tool execution.
            g_tier = normalize_action(g.action)
            if (
                inherited_parent
                and declared_tool_mode == "read"
                and action == ActionTier.EXECUTE
                and g_tier == ActionTier.READ
            ):
                pass
            elif not action_satisfies(g.action, action):
                refuse(
                    g,
                    dl.CAND_ACTION_TOO_LOW,
                    f"Grant allows {g_tier.value}, request needs {action.value}",
                )
                continue

            # Activity-graph superposition: evaluate grant step_conditions against
            # GRAPH <urn:agent-rac/run/{run_id}> via one generic SPARQL join.
            if g.step_conditions:
                from .activity import evaluate_step_conditions_sparql

                ok_sc, sc_code, sc_detail = evaluate_step_conditions_sparql(
                    self._store,
                    g.grant_id,
                    run_id,
                    arguments=arguments,
                )
                if not ok_sc:
                    refuse(
                        g,
                        sc_code or dl.CAND_STEP_PREREQUISITE_MISSING,
                        sc_detail or "Step condition not satisfied",
                    )
                    continue

            if not limit_ok:
                refuse(
                    g,
                    dl.CAND_STEP_PREREQUISITE_MISSING,
                    limit_reason or "Parameter constraint not satisfied",
                )
                continue

            # C4: Never short-circuit on standing allow — scan all grants so a narrower
            # `require_human_approval` (Stop List) grant ALWAYS overrides a broader standing grant.
            candidates.append(
                CandidateOutcome(
                    grant_id=g.grant_id,
                    grant_resource=g.resource,
                    code=dl.CAND_MATCHED,
                    execution_mode=g.execution_mode.value,
                )
            )
            matched.append(g.grant_id)
            if g.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL:
                saw_approval_required = True
            else:
                saw_allow = True

        if limit_broken and not limit_met:
            # Breaking the tool's own limit is final: a permission without one does not excuse it.
            saw_allow = saw_approval_required = False
        if (saw_allow or saw_approval_required) and arguments is not None and short:
            from .data_scope import merge_columns
            from .tool_contracts import linked_resources

            # The graph links this tool's parameters to the tables and files they name.
            for act, res in linked_resources(self._store, tool_res, arguments):
                named = self._subject_decision_detail(
                    norm_subject, normalize_action(act), res, t, run_id=run_id, arguments=arguments
                )
                scopes = [g.data_scope for g in map(self.get_grant, named.matched_grants) if g]
                scope = merge_columns(scopes) if scopes else None
                if named.decision == "deny" or (scope is not None and scope.columns):
                    # The call names no columns, so it opens the whole table.
                    return stop(dl.RULE_LINKED_RESOURCE, f"No permission to {act} all of {res}")
                saw_approval_required = saw_approval_required or named.decision != "allow"
        if not candidates:
            candidates.append(
                CandidateOutcome(code=dl.CAND_NO_GRANTS, detail="Subject holds no candidate grant")
            )
        saw_approval_required = saw_approval_required or (saw_allow and reaches_review)
        decision = "approval_required" if saw_approval_required else ("allow" if saw_allow else "deny")
        if decision == "approval_required" and run_id is not None:
            approved_step = self._graph.activity.consume_one_time_approval(
                run_id,
                agent_id=norm_subject,
                action=action.value,
                resource=clean_res,
                arguments=arguments,
                at=t,
            )
            if approved_step is not None:
                return SubjectDecision(
                    subject=norm_subject,
                    decision="allow",
                    rule="ONE_TIME_HUMAN_APPROVAL",
                    rule_detail=(
                        f"Approved once by {approved_step.approved_by} at "
                        f"{approved_step.approved_at.isoformat() if approved_step.approved_at else '-'} "
                        f"(step {approved_step.step_id})"
                    ),
                    candidates=candidates,
                    matched_grants=matched,
                )
        return SubjectDecision(
            subject=norm_subject,
            decision=decision,
            candidates=candidates,
            matched_grants=matched,
        )

    def _permission_system_paths(self) -> tuple[str, ...]:
        """``code/<path>`` keys for this graph's own files (store, log, spool, watermark)."""
        import os
        import posixpath

        graph = self._graph
        raw: list[Any] = [
            getattr(graph, "_store_path", None) or os.getenv("OXIGRAPH_STORE_PATH"),
            getattr(graph, "_revocation_watermark_path_arg", None),
        ]
        log = getattr(graph, "_decision_log", None)
        if log is None:
            from .decision_log import default_log_path, default_spool_path

            lp = getattr(graph, "_decision_log_path_arg", None)
            lp = lp if lp is not None else default_log_path()
            sp = getattr(graph, "_decision_spool_path_arg", None)
            raw += [lp, sp if sp is not None else default_spool_path(Path(lp))]
        else:
            raw += [getattr(log, "path", None), getattr(log, "spool_path", None)]
        out: list[str] = []
        for item in raw:
            if not item:
                continue
            try:
                full = os.path.realpath(os.path.expanduser(os.fspath(item))).replace("\\", "/")
            except (OSError, TypeError, ValueError):
                continue
            key = posixpath.normpath(full).lstrip("/")
            if key and key != ".":
                # Every name a guard or the proxy can give this path: the legacy absolute
                # form, the outside-workspace form, and the workspace-relative form.
                out.append(f"code/{key}")
                out.append(f"code/{OUTSIDE_PREFIX}{key}")
                try:
                    out.append(f"code/{canonical_code_path(full)}")
                except ValueError:
                    pass
        return tuple(dict.fromkeys(out))

    def _subject_has_grant_at(
        self,
        subject: str,
        action: ActionTier,
        resource: str,
        t: datetime,
    ) -> bool:
        return self._subject_decision_at(subject, action, resource, t) == "allow"

    def evaluate_access(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        at: datetime | None = None,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> str:
        """Evaluate access returning ``'allow'``, ``'approval_required'``, or ``'deny'``.

        Malformed input (control characters, lone surrogates, invalid resource keys or
        subjects) yields ``'deny'`` rather than an exception (E4). Every call writes one
        ``DecisionRecord`` to the decision log; use ``explain_access()`` to get it.
        """
        return self.explain_access(
            agent,
            action,
            resource,
            on_behalf_of=on_behalf_of,
            at=at,
            run_id=run_id,
            arguments=arguments,
        ).decision

    def explain_access(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        at: datetime | None = None,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> DecisionRecord:
        """Evaluate access and return the full ``DecisionRecord`` (also written to the log).

        The record is for operators and the audit log. Do not hand its reasons to agents;
        give them ``record.decision_id`` only.

        Raises ``DecisionLogUnavailableError`` when neither the log nor its backup spool
        can be written: no decision is made without a record.
        """
        from .activity import current_run_id

        eff_run_id = run_id if run_id is not None else current_run_id()
        try:
            record = self._explain_access_unchecked(
                agent,
                action,
                resource,
                on_behalf_of=on_behalf_of,
                at=at,
                run_id=eff_run_id,
                arguments=arguments,
            )
        except (ValueError, TypeError, UnicodeError) as exc:
            record = DecisionRecord(
                agent_id=agent if isinstance(agent, str) else repr(agent),
                on_behalf_of=on_behalf_of if isinstance(on_behalf_of, str) else None,
                run_id=eff_run_id if isinstance(eff_run_id, str) else None,
                action=action.value if isinstance(action, ActionTier) else str(action),
                resource=resource if isinstance(resource, str) else repr(resource),
                decision="deny",
                decided_by="input_rejected",
                rule="INPUT_REJECTED",
                rule_detail=f"{type(exc).__name__}: {exc}"[:500],
            )
        log = getattr(self._graph, "decision_log", None)
        if log is None:
            from .decision_log import shared_decision_log

            log = shared_decision_log()
        log.write(record)
        return record

    def _evaluate_access_unchecked(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None,
        at: datetime | None,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> str:
        return self._explain_access_unchecked(
            agent,
            action,
            resource,
            on_behalf_of=on_behalf_of,
            at=at,
            run_id=run_id,
            arguments=arguments,
        ).decision

    def _explain_access_unchecked(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None,
        at: datetime | None,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> DecisionRecord:
        t = _ensure_utc(at or _utcnow())
        req_action = normalize_action(action)
        require_signed, _keys, max_ttl = self._graph._resolve_signature_policy()
        base: dict[str, Any] = {
            "evaluated_at": t,
            "agent_id": agent,
            "on_behalf_of": on_behalf_of,
            "run_id": run_id,
            "action": req_action.value,
            "resource": resource,
            "policy": {"require_signed": bool(require_signed), "max_ttl_s": max_ttl},
        }

        def from_subject(
            sd: SubjectDecision, decided_by: str, subjects: list[SubjectDecision], decision: str
        ) -> DecisionRecord:
            return DecisionRecord(
                **base,
                decision=decision,
                decided_by=decided_by,
                rule=sd.rule,
                rule_detail=sd.rule_detail,
                candidates=sd.candidates,
                matched_grants=sd.matched_grants,
                subjects=subjects,
            )

        agent_sd = self._subject_decision_detail(
            agent, req_action, resource, t, run_id=run_id, arguments=arguments
        )
        if agent_sd.decision != "allow" or on_behalf_of is None:
            return from_subject(agent_sd, "agent", [agent_sd], agent_sd.decision)

        user_subj = on_behalf_of if on_behalf_of.startswith("user:") else f"user:{on_behalf_of}"
        user_sd = self._subject_decision_detail(
            user_subj, req_action, resource, t, run_id=run_id, arguments=arguments
        )
        both = [agent_sd, user_sd]
        if user_sd.decision in ("allow", "approval_required"):
            return from_subject(user_sd, "user", both, user_sd.decision)
        try:
            fallback = "allow" if bool(self._graph.can(user_subj, req_action.value, resource)) else "deny"
        except ValueError:
            fallback = "deny"
        return from_subject(user_sd, "user_fallback_can", both, fallback)

    def can_act(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        at: datetime | None = None,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> bool:
        """Evaluate whether *agent* can perform *action* on *resource* at timestamp *at*.

        - Only ``approved`` grants with ``effectiveFrom <= t < effectiveUntil`` and
          ``execution_mode == 'standing'`` return ``True``.
        - ``require_human_approval`` grants return ``False`` (use ``evaluate_access()`` to
          distinguish ``'approval_required'`` from ``'deny'``).
        - Evaluates both direct grants and ``perm:parent*`` ancestors with sensitivity-guarded
          inheritance, plus any grant ``step_conditions`` against ``GRAPH <urn:agent-rac/run/{run_id}>``.
        """
        return (
            self.evaluate_access(
                agent,
                action,
                resource,
                on_behalf_of=on_behalf_of,
                at=at,
                run_id=run_id,
                arguments=arguments,
            )
            == "allow"
        )


__all__ = [
    "P_ACTION",
    "P_APPROVAL_KEY_ID",
    "P_APPROVAL_SIGNATURE",
    "P_APPROVAL_SIGNED",
    "P_APPROVED_AT",
    "P_APPROVED_BY",
    "P_APPROVED_EFFECTIVE_UNTIL",
    "P_EFFECTIVE_FROM",
    "P_EFFECTIVE_UNTIL",
    "P_EVIDENCE",
    "P_EXECUTION_MODE",
    "P_PROPOSED_AT",
    "P_PROPOSED_BY",
    "P_REASONING",
    "P_RECOMMENDATION",
    "P_RECOMMENDATION_REASONS",
    "P_REJECTED_AT",
    "P_REJECTED_BY",
    "P_REJECTION_REASON",
    "P_REQUESTED_EXECUTION_MODE",
    "P_REQUESTED_RISK_LEVEL",
    "P_RESOURCE",
    "P_REVOCATION_LIST_JSON",
    "P_REVOKED_AT",
    "P_REVOKED_BY",
    "P_RISK_LEVEL",
    "P_SENSITIVITY",
    "P_STATUS",
    "P_SUBJECT",
    "P_SUPERSEDED_BY",
    "P_SUPERSEDES",
    "ExecutionMode",
    "GrantNode",
    "GrantStatus",
    "GrantStore",
    "ProposalLimitExceededError",
    "RiskLevel",
    "hydrate_grants_from_store",
]
