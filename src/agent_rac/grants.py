"""Reified temporal Grant Nodes and immutable permission lifecycle engine.

Every permission grant is stored as an RDF node ``<{_BASE}/grant/{uuid}>`` inside
``GRAPH <{GRAPH_IRI}>``. Lifecycle transitions (approve, reject, revoke, supersede)
are strictly append-only: triples are never deleted from committed grants, so
``can_act(..., at=past_timestamp)`` and ``list_grants(as_of=past_timestamp)``
reconstruct historical access decisions accurately.
"""

from __future__ import annotations

import logging
import unicodedata
import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Any

import pyoxigraph
from pydantic import BaseModel, Field

from .invariants import _BASE, GRAPH_IRI, run_all_invariants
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
P_ACTION = f"{_GP}/action"
P_RESOURCE = f"{_GP}/resource"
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
    tampered: bool = False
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
        from .signing import canonical_approval_payload, verify_approval_signature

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
        )
        if verify_approval_signature(
            payload,
            self.approval_signature,
            trusted_keys=trusted_keys,
            key_id=self.approval_key_id,
        ):
            return True
        # C14: Backwards compatibility for pre-execution_mode signed standing grants
        if self.execution_mode == ExecutionMode.STANDING:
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
        """Return True iff this grant is approved and effective at timestamp *at*."""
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


def _validate_human_approver(approver_id: str, *, grant_subject: str | None = None) -> str:
    from .invariants import _is_valid_human_approver

    cleaned = (approver_id or "").strip()
    if not cleaned:
        msg = "approver_id must be a non-empty human identifier"
        raise ValueError(msg)
    if not _is_valid_human_approver(cleaned, grant_subject=grant_subject):
        msg = (
            "Agents cannot approve grants; invalid or non-human approver "
            f"(only human:/user:/admin: or bare human IDs allowed): {approver_id!r}"
        )
        raise ValueError(msg)
    return cleaned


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
        prefix = g[:-1]  # keep trailing slash
        if r.startswith(prefix):
            return True
    return bool(g.endswith("/") and r.startswith(g))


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
    ) -> None:
        """Append quads and optionally validate invariants with atomic rollback."""
        self._store.extend(quads)
        if check_invariants:
            try:
                run_all_invariants(self._store)  # type: ignore[arg-type]
            except Exception:
                for q in quads:
                    self._store.remove(q)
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
               <{P_SUBJECT}> {_lit(norm_subject)} ;
               <{P_APPROVED_AT}> ?approved .
            FILTER NOT EXISTS {{ ?g <{P_REJECTED_AT}> ?r }}
          }}
        }}
        """
        return [_term_str(row["g"]) for row in self._store.query(q)]

    def _hydrate_active_candidate_grants(self, norm_subject: str) -> list[GrantNode]:
        return self._hydrate_grants(self._active_candidate_grant_iris(norm_subject))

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
    ) -> GrantNode:
        """Stage a new Grant Node with ``status='proposed'`` (never active until approved)."""
        norm_subject = _normalize_subject(subject)
        norm_action = normalize_action(action).value
        norm_resource = resource.strip()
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
        if not (proposed_by or "").strip():
            msg = "proposed_by must not be empty"
            raise ValueError(msg)
        self._enforce_proposal_limits(norm_subject, evidence=evidence, reasoning=reasoning)

        risk = risk_level if isinstance(risk_level, RiskLevel) else RiskLevel(risk_level.lower())
        exec_mode = (
            execution_mode
            if isinstance(execution_mode, ExecutionMode)
            else ExecutionMode(execution_mode.strip().lower())
        )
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
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_ACTION), _lit(norm_action), graph_node),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_RESOURCE), _lit(norm_resource), graph_node),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_STATUS), _lit(GrantStatus.PROPOSED.value), graph_node
            ),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_PROPOSED_BY), _lit(proposed_by.strip()), graph_node
            ),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_PROPOSED_AT), _dt_lit(now), graph_node),
            pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_RISK_LEVEL), _lit(risk.value), graph_node),
            pyoxigraph.Quad(
                g_node, pyoxigraph.NamedNode(P_EXECUTION_MODE), _lit(exec_mode.value), graph_node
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

    def approve_grant(
        self,
        grant_id: str,
        approver_id: str,
        *,
        effective_from: datetime | None = None,
        effective_until: datetime | None = None,
        ttl_seconds: int | None = None,
        approved_at: datetime | None = None,
        signer: Any = None,
        inherit_proposed_expiry: bool = False,
        execution_mode: ExecutionMode | str | None = None,
    ) -> GrantNode:
        """Approve a proposed grant (append-only, never deletes triples).

        By default, proposer-supplied ``effective_until`` values are NOT inherited
        (the approver must explicitly pass ``ttl_seconds`` or ``effective_until``,
        or set ``inherit_proposed_expiry=True``).
        """
        existing = self.get_grant(grant_id)
        if existing is None:
            msg = f"Grant not found: {grant_id!r}"
            raise LookupError(msg)
        approver = _validate_human_approver(approver_id, grant_subject=existing.subject)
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

        eff_sens = _derive_sensitivity(existing.resource, existing.sensitivity)
        if execution_mode is not None:
            eff_exec_mode = (
                execution_mode
                if isinstance(execution_mode, ExecutionMode)
                else ExecutionMode(execution_mode.strip().lower())
            )
        else:
            eff_exec_mode = existing.execution_mode

        g_node = pyoxigraph.NamedNode(existing.iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        quads: list[pyoxigraph.Quad] = [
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
        ]
        # Replace P_EXECUTION_MODE only if approver changed it from proposal default
        if eff_exec_mode != existing.execution_mode:
            for old_q in list(
                self._store.quads_for_pattern(
                    g_node, pyoxigraph.NamedNode(P_EXECUTION_MODE), None, graph_node
                )
            ):
                self._store.remove(old_q)
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_EXECUTION_MODE), _lit(eff_exec_mode.value), graph_node
                )
            )
        if existing.sensitivity is None:
            quads.append(
                pyoxigraph.Quad(
                    g_node, pyoxigraph.NamedNode(P_SENSITIVITY), _lit(eff_sens), graph_node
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
            from .signing import canonical_approval_payload

            payload = canonical_approval_payload(
                grant_id=existing.grant_id,
                subject=existing.subject,
                action=existing.action,
                resource=existing.resource,
                approved_by=approver,
                approved_at=now,
                effective_from=eff_from,
                approved_effective_until=eff_until,
                risk_level=existing.risk_level.value,
                sensitivity=eff_sens,
                status=GrantStatus.APPROVED.value,
                store_id=self._graph.store_id,
                execution_mode=eff_exec_mode.value,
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

        self._add_quads_atomic(quads, check_invariants=True)
        self._materialize_approved_resource(existing.resource, signed=eff_signer is not None)
        updated = self.get_grant(grant_id)
        assert updated is not None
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
        reviewer = _validate_human_approver(reviewer_id)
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
        revoker = _validate_human_approver(revoker_id)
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
        at: datetime | None = None,
        signer: Any = None,
    ) -> GrantNode:
        """Close *grant_id* and append a new approved Grant Node with ``supersedes`` link.

        Never deletes any triples from the original grant node. If invariants fail
        on the replacement grant, both the close quads and the new node are rolled back.
        """
        existing = self.get_grant(grant_id)
        if existing is None:
            msg = f"Grant not found: {grant_id!r}"
            raise LookupError(msg)
        approver = _validate_human_approver(approver_id, grant_subject=existing.subject)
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
        new_risk = (
            risk_level
            if isinstance(risk_level, RiskLevel)
            else (RiskLevel(risk_level.lower()) if risk_level else existing.risk_level)
        )
        new_sens = _derive_sensitivity(
            new_resource,
            sensitivity if sensitivity is not None else existing.sensitivity,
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
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_ACTION), _lit(new_action), graph_node
                ),
                pyoxigraph.Quad(
                    new_node, pyoxigraph.NamedNode(P_RESOURCE), _lit(new_resource), graph_node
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
        new_exec_mode = (
            execution_mode
            if isinstance(execution_mode, ExecutionMode)
            else (
                ExecutionMode(execution_mode.strip().lower())
                if execution_mode
                else existing.execution_mode
            )
        )
        quads.append(
            pyoxigraph.Quad(
                new_node,
                pyoxigraph.NamedNode(P_EXECUTION_MODE),
                _lit(new_exec_mode.value),
                graph_node,
            )
        )
        eff_signer = signer or self._graph._approval_signer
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
        self._add_quads_atomic(quads, check_invariants=True)
        self._materialize_approved_resource(new_resource, signed=eff_signer is not None)
        if existing.status == GrantStatus.APPROVED and eff_signer is not None:
            self._record_signed_revocation(existing.grant_id, eff_signer, now)
        created = self.get_grant(new_id)
        assert created is not None
        return created

    # ── Read & History Queries ─────────────────────────────────────────────

    def _hydrate_grants(self, grant_iris: list[str] | None = None) -> list[GrantNode]:
        """Load GrantNodes from Oxigraph."""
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
        for row in self._store.query(q):
            g_iri = _term_str(row["g"])
            p_iri = _term_str(row["p"])
            o_val = _term_str(row["o"])
            grouped.setdefault(g_iri, {}).setdefault(p_iri, []).append(o_val)

        if not grouped:
            return []

        out: list[GrantNode] = []
        for g_iri, props in grouped.items():
            subject = (props.get(P_SUBJECT) or [""])[0]
            action = (props.get(P_ACTION) or [""])[0]
            resource = (props.get(P_RESOURCE) or [""])[0]
            proposed_by = (props.get(P_PROPOSED_BY) or ["unknown"])[0]
            proposed_at = _parse_dt((props.get(P_PROPOSED_AT) or [None])[0]) or _utcnow()

            approved_by = (props.get(P_APPROVED_BY) or [None])[0]
            approved_at = _parse_dt((props.get(P_APPROVED_AT) or [None])[0])
            revoked_by = (props.get(P_REVOKED_BY) or [None])[0]
            revoked_at = _parse_dt((props.get(P_REVOKED_AT) or [None])[0])
            rejected_by = (props.get(P_REJECTED_BY) or [None])[0]
            rejected_at = _parse_dt((props.get(P_REJECTED_AT) or [None])[0])

            # Because triples are append-only, multiple effectiveFrom/effectiveUntil may exist:
            # take the latest effectiveFrom and the earliest effectiveUntil (revocation closes it).
            app_from_dts = [
                d for v in props.get(P_APPROVED_EFFECTIVE_FROM, []) if (d := _parse_dt(v))
            ]
            eff_from_dts = [d for v in props.get(P_EFFECTIVE_FROM, []) if (d := _parse_dt(v))]
            eff_until_dts = [d for v in props.get(P_EFFECTIVE_UNTIL, []) if (d := _parse_dt(v))]
            eff_from = (
                app_from_dts[0]
                if app_from_dts
                else (max(eff_from_dts) if eff_from_dts else None)
            )
            eff_until = min(eff_until_dts) if eff_until_dts else None

            # Derive canonical current status from immutable lifecycle timestamps
            if revoked_at is not None:
                status = GrantStatus.REVOKED
            elif rejected_at is not None:
                status = GrantStatus.REJECTED
            elif approved_at is not None:
                status = GrantStatus.APPROVED
            else:
                status = GrantStatus.PROPOSED

            supersedes_raw = (props.get(P_SUPERSEDES) or [None])[0]
            superseded_by_raw = (props.get(P_SUPERSEDED_BY) or [None])[0]
            risk_raw = (props.get(P_RISK_LEVEL) or [RiskLevel.MEDIUM.value])[0]

            # Detect multi-triple injection on single-valued signed fields
            single_valued_signed = (
                P_SUBJECT,
                P_ACTION,
                P_RESOURCE,
                P_APPROVED_BY,
                P_APPROVED_AT,
                P_APPROVED_EFFECTIVE_FROM,
                P_APPROVED_EFFECTIVE_UNTIL,
                P_APPROVAL_SIGNATURE,
                P_APPROVAL_KEY_ID,
                P_RISK_LEVEL,
                P_SENSITIVITY,
                P_EXECUTION_MODE,
            )
            tampered = any(len(set(props.get(p, []))) > 1 for p in single_valued_signed)
            exec_modes_raw = set(props.get(P_EXECUTION_MODE, []))
            if not exec_modes_raw:
                exec_mode_val = ExecutionMode.STANDING
            elif (
                len(exec_modes_raw) > 1
                or ExecutionMode.REQUIRE_HUMAN_APPROVAL.value in exec_modes_raw
            ):
                exec_mode_val = ExecutionMode.REQUIRE_HUMAN_APPROVAL
            else:
                try:
                    exec_mode_val = ExecutionMode(next(iter(exec_modes_raw)))
                except ValueError:
                    # C13: Unknown/corrupted executionMode fails closed
                    exec_mode_val = ExecutionMode.REQUIRE_HUMAN_APPROVAL

            out.append(
                GrantNode(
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
                    rejection_reason=(props.get(P_REJECTION_REASON) or [None])[0],
                    supersedes=_extract_grant_id(supersedes_raw) if supersedes_raw else None,
                    superseded_by=(
                        _extract_grant_id(superseded_by_raw) if superseded_by_raw else None
                    ),
                    risk_level=RiskLevel(risk_raw),
                    evidence=(props.get(P_EVIDENCE) or [None])[0],
                    reasoning=(props.get(P_REASONING) or [None])[0],
                    sensitivity=(props.get(P_SENSITIVITY) or [None])[0],
                    execution_mode=exec_mode_val,
                    approval_signature=(props.get(P_APPROVAL_SIGNATURE) or [None])[0],
                    approval_key_id=(props.get(P_APPROVAL_KEY_ID) or [None])[0],
                    approved_effective_until=_parse_dt(
                        (props.get(P_APPROVED_EFFECTIVE_UNTIL) or [None])[0]
                    ),
                    tampered=tampered,
                )
            )
        out.sort(key=lambda g: g.proposed_at, reverse=True)
        return out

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
        """Append *grant_id* -> *now* to the monotonic Ed25519-signed revocation list."""
        from .signing import sign_revocation_list

        existing_srl = self.get_revocation_list()
        next_seq = (existing_srl.sequence + 1) if existing_srl is not None else 1
        revoked = dict(existing_srl.revoked_grants) if existing_srl is not None else {}
        revoked.setdefault(grant_id, _iso(now))

        new_srl = sign_revocation_list(
            signer,
            sequence=next_seq,
            revoked_grants=revoked,
            updated_at=now,
            store_id=self._graph.store_id,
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
        """Return ``(ok, {grant_id: revoked_at})``; ``ok=False`` means fail closed."""
        if getattr(self._graph, "_revocation_watermark_corrupt", False):
            return False, {}
        hwm = self._graph._revocation_high_water_mark
        try:
            srl = self.get_revocation_list()
        except Exception:  # noqa: BLE001
            return False, {}

        if srl is None:
            if hwm > 0:
                return False, {}
            return True, {}

        if not srl.verify(trusted_keys, expected_store_id=self._graph.store_id):
            return False, {}
        if srl.sequence < hwm:
            return False, {}

        self._graph._update_revocation_watermark(srl.sequence)
        parsed: dict[str, datetime | None] = {
            gid: _parse_dt(ts_str) for gid, ts_str in srl.revoked_grants.items()
        }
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
        from .hierarchy import (
            ancestors_for_resource,
            can_inherit_from_parent,
            get_declared_tool_mode,
            get_tool_mode,
            is_protected_control_plane,
            validate_request_resource,
        )
        from .invariants import _is_human_subject

        # C9/E4/E12: strict validation. Traversal (also percent-encoded, double-encoded or
        # fullwidth), empty segments, control/surrogate/format characters, and categories
        # that are not an exact lowercase known prefix are denied, never normalised.
        clean_res = validate_request_resource(resource)
        if clean_res is None or ".." in clean_res.split("/"):
            return "deny"

        # E4: subjects carrying control/surrogate/format characters are denied outright
        # (never silently stripped into a different, valid subject).
        if not isinstance(subject, str) or any(
            unicodedata.category(ch) in ("Cc", "Cs", "Cf", "Co", "Cn", "Zl", "Zp") for ch in subject
        ):
            return "deny"
        try:
            norm_subject = _normalize_subject(subject)
        except (ValueError, TypeError, UnicodeError):
            return "deny"
        # E8: agents can never write/delete/admin protected control-plane resources
        # (audit tables, rac_grants, approvals, revocations, signing_keys, permissions/*).
        if (
            action.rank >= ActionTier.WRITE.rank
            and not _is_human_subject(norm_subject)
            and is_protected_control_plane(clean_res)
        ):
            return "deny"
        require_signed, trusted_keys, max_ttl = self._graph._resolve_signature_policy()
        revoked_map: dict[str, datetime | None] = {}
        store_id: str | None = None
        if require_signed:
            if not trusted_keys:
                return "deny"
            store_id = self._graph.store_id
            srl_ok, revoked_map = self._verified_revoked_grant_map(trusted_keys)
            if not srl_ok:
                return "deny"

        ancestors = set(ancestors_for_resource(self._store, clean_res))
        declared_tool_mode = get_declared_tool_mode(self._store, clean_res)
        child_tool_mode = declared_tool_mode or get_tool_mode(self._store, clean_res)
        saw_allow = False
        saw_approval_required = False

        for g in self._hydrate_active_candidate_grants(norm_subject):
            if g.subject != norm_subject:
                continue
            if g.grant_id in revoked_map:
                signed_revoked_at = revoked_map[g.grant_id]
                if signed_revoked_at is None or t >= _ensure_utc(signed_revoked_at):
                    continue
            if not g.is_active_at(t):
                continue
            if require_signed and not g.verify_signature(trusted_keys, store_id=store_id):
                continue
            if max_ttl is not None:
                if g.approved_effective_until is None or g.effective_from is None:
                    continue
                signed_duration = (
                    _ensure_utc(g.approved_effective_until) - _ensure_utc(g.effective_from)
                ).total_seconds()
                if signed_duration > max_ttl:
                    continue

            g_res = g.resource.strip()
            direct_or_wild = _resource_matches(g_res, clean_res)
            inherited_parent = g_res in ancestors and g_res != clean_res

            if not direct_or_wild and not inherited_parent:
                continue

            # Apply sensitivity-guarded inheritance & fail-closed MCP toolMode check
            if g_res != clean_res:
                ok_inherit, _ = can_inherit_from_parent(
                    g_res,
                    clean_res,
                    granted_action=g.action,
                    child_tool_mode=child_tool_mode,
                    tool_mode_declared=(declared_tool_mode is not None),
                )
                if not ok_inherit:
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
                continue

            # C4: Never short-circuit on standing allow — scan all grants so a narrower
            # `require_human_approval` (Stop List) grant ALWAYS overrides a broader standing grant.
            if g.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL:
                saw_approval_required = True
            else:
                saw_allow = True

        if saw_approval_required:
            return "approval_required"
        if saw_allow:
            return "allow"
        return "deny"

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
    ) -> str:
        """Evaluate access returning ``'allow'``, ``'approval_required'``, or ``'deny'``.

        Malformed input (control characters, lone surrogates, invalid resource keys or
        subjects) yields ``'deny'`` rather than an exception (E4).
        """
        try:
            return self._evaluate_access_unchecked(
                agent, action, resource, on_behalf_of=on_behalf_of, at=at
            )
        except (ValueError, TypeError, UnicodeError):
            return "deny"

    def _evaluate_access_unchecked(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None,
        at: datetime | None,
    ) -> str:
        t = _ensure_utc(at or _utcnow())
        req_action = normalize_action(action)
        agent_decision = self._subject_decision_at(agent, req_action, resource, t)
        if agent_decision != "allow":
            return agent_decision
        if on_behalf_of is None:
            return "allow"

        user_subj = on_behalf_of if on_behalf_of.startswith("user:") else f"user:{on_behalf_of}"
        user_decision = self._subject_decision_at(user_subj, req_action, resource, t)
        if user_decision == "allow":
            return "allow"
        if user_decision == "approval_required":
            return "approval_required"
        try:
            return "allow" if bool(self._graph.can(user_subj, req_action.value, resource)) else "deny"
        except ValueError:
            return "deny"

    def can_act(
        self,
        agent: str,
        action: str | ActionTier,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        at: datetime | None = None,
    ) -> bool:
        """Evaluate whether *agent* can perform *action* on *resource* at timestamp *at*.

        - Only ``approved`` grants with ``effectiveFrom <= t < effectiveUntil`` and
          ``execution_mode == 'standing'`` return ``True``.
        - ``require_human_approval`` grants return ``False`` (use ``evaluate_access()`` to
          distinguish ``'approval_required'`` from ``'deny'``).
        - Evaluates both direct grants and ``perm:parent*`` ancestors with sensitivity-guarded
          inheritance.
        """
        return (
            self.evaluate_access(
                agent,
                action,
                resource,
                on_behalf_of=on_behalf_of,
                at=at,
            )
            == "allow"
        )


__all__ = [
    "P_ACTION",
    "P_APPROVAL_KEY_ID",
    "P_APPROVAL_SIGNATURE",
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
    "P_REJECTED_AT",
    "P_REJECTED_BY",
    "P_REJECTION_REASON",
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
]
