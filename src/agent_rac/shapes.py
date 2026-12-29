"""SHACL-aligned structural graph validation and persistent error log.

Validates candidate quads *before* they are committed to Oxigraph (so structural
or topology errors never land on the graph) and provides a full-store health
audit (``audit_store``) plus an append-only JSONL error log
(``graph_errors.jsonl``).
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pyoxigraph
from pydantic import BaseModel, Field

from .exceptions import GraphShapeViolationError
from .vocabulary import DEFAULT_IRI_BASE

logger = logging.getLogger(__name__)

_BASE = os.getenv("IRI_BASE_URL", DEFAULT_IRI_BASE).rstrip("/")
_PERM_GRAPH = f"{_BASE}/permissions"
_CONFIG_GRAPH = f"{_BASE}/config"
_RUNS_INDEX_GRAPH = f"{_BASE}/runs-index"

_RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_GRANT_CLASS = f"{_BASE}/Grant"
_GP = f"{_BASE}/grant/prop"
_ONB = f"{_BASE}/config/onboarding"
_ACT = f"{_BASE}/activity/prop"
_RUN = f"{_BASE}/run/prop"
_SC = f"{_BASE}/stepCondition/prop"

Severity = Literal["block", "warn"]
ErrorCategory = Literal["validation", "permission", "runtime", "audit"]


class ShapeViolation(BaseModel):
    """A single structural validation violation or permission error."""

    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    shape_id: str
    severity: Severity = "block"
    category: ErrorCategory = "validation"
    operation: str = "graph_write"
    focus_node: str = ""
    message: str
    offending_value: str | None = None


class GraphErrorLog:
    """Append-only JSONL log for graph validation and permission errors.

    Persists to ``<store_path>/graph_errors.jsonl`` when backed by disk, or an
    in-memory ring buffer for ephemeral/in-memory stores.
    """

    def __init__(self, store_path: str | Path | None = None, *, max_memory: int = 500) -> None:
        self._lock = threading.Lock()
        self._path: Path | None = None
        self._mem: deque[dict[str, Any]] = deque(maxlen=max_memory)
        if store_path is not None:
            p = Path(store_path)
            if p.suffix == ".jsonl":
                self._path = p
            else:
                self._path = p / "graph_errors.jsonl"

    @property
    def path(self) -> Path | None:
        return self._path

    def record(self, violation: ShapeViolation) -> None:
        entry = violation.model_dump()
        with self._lock:
            self._mem.append(entry)
            if self._path is not None:
                try:
                    self._path.parent.mkdir(parents=True, exist_ok=True)
                    with self._path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                except OSError:
                    logger.warning("Failed to write to graph error log %s", self._path, exc_info=True)

    def record_error(
        self,
        *,
        shape_id: str,
        message: str,
        operation: str,
        focus_node: str = "",
        severity: Severity = "block",
        category: ErrorCategory = "permission",
        offending_value: str | None = None,
    ) -> ShapeViolation:
        v = ShapeViolation(
            shape_id=shape_id,
            severity=severity,
            category=category,
            operation=operation,
            focus_node=focus_node,
            message=message,
            offending_value=offending_value,
        )
        self.record(v)
        return v

    def read(
        self,
        *,
        limit: int = 200,
        severity: str | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        with self._lock:
            if self._path is not None and self._path.exists():
                try:
                    with self._path.open("r", encoding="utf-8") as fh:
                        for line in fh:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                rows.append(json.loads(line))
                            except json.JSONDecodeError:
                                continue
                except OSError:
                    rows = list(self._mem)
            else:
                rows = list(self._mem)

        if severity:
            rows = [r for r in rows if r.get("severity") == severity]
        if category:
            rows = [r for r in rows if r.get("category") == category]
        rows.reverse()  # newest first
        return rows[: max(1, min(limit, 1000))]

    def summary(self) -> dict[str, int]:
        rows = self.read(limit=1000)
        block_count = sum(1 for r in rows if r.get("severity") == "block")
        warn_count = sum(1 for r in rows if r.get("severity") == "warn")
        return {
            "total": len(rows),
            "block_count": block_count,
            "warn_count": warn_count,
        }


# ── Pre-commit quad validators (sub-millisecond, zero graph mutation on fail) ──


def _index_quads_by_pred(quads: list[pyoxigraph.Quad]) -> dict[str, list[Any]]:
    by_pred: dict[str, list[Any]] = {}
    for q in quads:
        by_pred.setdefault(q.predicate.value, []).append(q.object)
    return by_pred


def _raise_if_blocked(
    violations: list[ShapeViolation],
    error_log: GraphErrorLog | None,
) -> None:
    if not violations:
        return
    for v in violations:
        if error_log is not None:
            error_log.record(v)
    blocking = [v for v in violations if v.severity == "block"]
    if blocking:
        summary = "; ".join(f"[{v.shape_id}] {v.message}" for v in blocking)
        raise GraphShapeViolationError(f"Graph shape validation failed: {summary}", violations=blocking)


def validate_grant_quads(
    quads: list[pyoxigraph.Quad],
    *,
    operation: str = "propose_grant",
    error_log: GraphErrorLog | None = None,
) -> list[ShapeViolation]:
    """Validate candidate quads for a Grant node before committing to Oxigraph."""
    if not quads:
        return []
    focus = str(quads[0].subject.value)
    by_pred = _index_quads_by_pred(quads)
    violations: list[ShapeViolation] = []

    required = (
        (f"{_GP}/subject", "GrantShape.subjectRequired", "Grant is missing subject"),
        (f"{_GP}/action", "GrantShape.actionRequired", "Grant is missing action"),
        (f"{_GP}/resource", "GrantShape.resourceRequired", "Grant is missing resource"),
        (f"{_GP}/resourceNode", "GrantShape.resourceNodeRequired", "Grant is missing canonical resourceNode IRI"),
        (f"{_GP}/status", "GrantShape.statusRequired", "Grant is missing status"),
    )
    for pred, shape_id, msg in required:
        if pred not in by_pred:
            violations.append(
                ShapeViolation(shape_id=shape_id, operation=operation, focus_node=focus, message=msg)
            )

    # Check subjectNode when subject is an agent:*
    subj_objs = by_pred.get(f"{_GP}/subject", [])
    if subj_objs and isinstance(subj_objs[0], pyoxigraph.Literal):
        subj_val = subj_objs[0].value
        if subj_val.startswith("agent:"):
            sn_objs = by_pred.get(f"{_GP}/subjectNode", [])
            if not sn_objs or not isinstance(sn_objs[0], pyoxigraph.NamedNode):
                violations.append(
                    ShapeViolation(
                        shape_id="GrantShape.subjectNodeRequired",
                        operation=operation,
                        focus_node=focus,
                        message="Agent grant must include a canonical subjectNode IRI link",
                        offending_value=subj_val,
                    )
                )
            elif not sn_objs[0].value.startswith(f"{_BASE}/agent/"):
                violations.append(
                    ShapeViolation(
                        shape_id="GrantShape.subjectNodePrefix",
                        operation=operation,
                        focus_node=focus,
                        message="subjectNode IRI must use canonical urn:agent-rac/agent/<slug> namespace",
                        offending_value=sn_objs[0].value,
                    )
                )

    # Check resourceNode is a NamedNode and does not end in wildcard %2A
    rn_objs = by_pred.get(f"{_GP}/resourceNode", [])
    if rn_objs:
        rn = rn_objs[0]
        if not isinstance(rn, pyoxigraph.NamedNode):
            violations.append(
                ShapeViolation(
                    shape_id="GrantShape.resourceNodeKind",
                    operation=operation,
                    focus_node=focus,
                    message="resourceNode must be an IRI, not a literal",
                    offending_value=str(rn),
                )
            )
        elif rn.value.endswith("/%2A") or rn.value.endswith("/%2A%2A"):
            violations.append(
                ShapeViolation(
                    shape_id="GrantShape.resourceNodeNoWildcard",
                    operation=operation,
                    focus_node=focus,
                    message="resourceNode IRI must resolve to the owning resource without trailing wildcard (%2A)",
                    offending_value=rn.value,
                )
            )

    _raise_if_blocked(violations, error_log)
    return violations


def validate_onboarding_session_quads(
    quads: list[pyoxigraph.Quad],
    *,
    operation: str = "start_onboarding_session",
    error_log: GraphErrorLog | None = None,
) -> list[ShapeViolation]:
    """Validate candidate quads for an OnboardingSession before committing."""
    if not quads:
        return []
    focus = str(quads[0].subject.value)
    by_pred = _index_quads_by_pred(quads)
    violations: list[ShapeViolation] = []

    for pred, shape_id, msg in (
        (f"{_ONB}/id", "OnboardingSessionShape.idRequired", "Onboarding session missing id"),
        (f"{_ONB}/scope", "OnboardingSessionShape.scopeRequired", "Onboarding session missing scope"),
        (f"{_ONB}/createdAt", "OnboardingSessionShape.createdAtRequired", "Onboarding session missing createdAt"),
        (f"{_ONB}/expiresAt", "OnboardingSessionShape.expiresAtRequired", "Onboarding session missing expiresAt"),
    ):
        if pred not in by_pred:
            violations.append(
                ShapeViolation(shape_id=shape_id, operation=operation, focus_node=focus, message=msg)
            )

    scope_objs = by_pred.get(f"{_ONB}/scope", [])
    if scope_objs and isinstance(scope_objs[0], pyoxigraph.Literal) and scope_objs[0].value.startswith("agent:"):
        an_objs = by_pred.get(f"{_ONB}/agentNode", [])
        if not an_objs or not isinstance(an_objs[0], pyoxigraph.NamedNode):
            violations.append(
                ShapeViolation(
                    shape_id="OnboardingSessionShape.agentNodeRequired",
                    operation=operation,
                    focus_node=focus,
                    message="Onboarding session for an agent must link to canonical agentNode IRI",
                    offending_value=scope_objs[0].value,
                )
            )

    _raise_if_blocked(violations, error_log)
    return violations


def validate_activity_quads(
    quads: list[pyoxigraph.Quad],
    *,
    kind: Literal["run", "step"] = "step",
    operation: str = "record_step",
    error_log: GraphErrorLog | None = None,
) -> list[ShapeViolation]:
    """Validate candidate quads for a Run or ActivityStep before committing."""
    if not quads:
        return []
    focus = str(quads[0].subject.value)
    by_pred = _index_quads_by_pred(quads)
    violations: list[ShapeViolation] = []

    if kind == "run":
        agent_pred = f"{_RUN}/agent"
        node_pred = f"{_RUN}/agentNode"
        shape_prefix = "ActivityRunShape"
    else:
        agent_pred = f"{_ACT}/agent"
        node_pred = f"{_ACT}/agentNode"
        shape_prefix = "ActivityStepShape"

    agent_objs = by_pred.get(agent_pred, [])
    if not agent_objs:
        violations.append(
            ShapeViolation(
                shape_id=f"{shape_prefix}.agentRequired",
                operation=operation,
                focus_node=focus,
                message=f"Activity {kind} is missing agent identifier",
            )
        )
    else:
        an_objs = by_pred.get(node_pred, [])
        if not an_objs or not isinstance(an_objs[0], pyoxigraph.NamedNode):
            violations.append(
                ShapeViolation(
                    shape_id=f"{shape_prefix}.agentNodeRequired",
                    operation=operation,
                    focus_node=focus,
                    message=f"Activity {kind} must link to canonical agentNode IRI",
                    offending_value=str(agent_objs[0]),
                )
            )

    _raise_if_blocked(violations, error_log)
    return violations


# ── Full-store SHACL-aligned SPARQL auditor (`rac doctor` / UI Health Check) ──


def audit_store(store: pyoxigraph.Store) -> list[ShapeViolation]:
    """Run all SHACL-aligned structural and referential checks over a live Oxigraph store."""
    violations: list[ShapeViolation] = []

    # 1. Grants missing subjectNode (when subject starts with agent:)
    q_missing_subj_node = f"""
    SELECT ?g ?subj WHERE {{
      GRAPH <{_PERM_GRAPH}> {{
        ?g a <{_GRANT_CLASS}> ;
           <{_GP}/subject> ?subj .
        FILTER(STRSTARTS(STR(?subj), "agent:"))
        FILTER NOT EXISTS {{ ?g <{_GP}/subjectNode> ?sn }}
      }}
    }}
    """
    for row in store.query(q_missing_subj_node):
        violations.append(
            ShapeViolation(
                shape_id="GrantShape.subjectNodeRequired",
                severity="block",
                category="audit",
                operation="health_check",
                focus_node=row["g"].value,
                message="Agent grant is missing canonical subjectNode IRI link",
                offending_value=row["subj"].value,
            )
        )

    # 2. Grants missing resourceNode or having trailing wildcard %2A
    q_missing_res_node = f"""
    SELECT ?g ?res WHERE {{
      GRAPH <{_PERM_GRAPH}> {{
        ?g a <{_GRANT_CLASS}> ;
           <{_GP}/resource> ?res .
        FILTER NOT EXISTS {{ ?g <{_GP}/resourceNode> ?rn }}
      }}
    }}
    """
    for row in store.query(q_missing_res_node):
        violations.append(
            ShapeViolation(
                shape_id="GrantShape.resourceNodeRequired",
                severity="block",
                category="audit",
                operation="health_check",
                focus_node=row["g"].value,
                message="Grant is missing canonical resourceNode IRI link",
                offending_value=row["res"].value,
            )
        )

    q_wildcard_res_node = f"""
    SELECT ?g ?rn WHERE {{
      GRAPH <{_PERM_GRAPH}> {{
        ?g a <{_GRANT_CLASS}> ;
           <{_GP}/resourceNode> ?rn .
        FILTER(STRENDS(STR(?rn), "/%2A") || STRENDS(STR(?rn), "/%2A%2A"))
      }}
    }}
    """
    for row in store.query(q_wildcard_res_node):
        violations.append(
            ShapeViolation(
                shape_id="GrantShape.resourceNodeNoWildcard",
                severity="block",
                category="audit",
                operation="health_check",
                focus_node=row["g"].value,
                message="Grant resourceNode points to a trailing wildcard (%2A) instead of the owning directory node",
                offending_value=row["rn"].value,
            )
        )

    # 3. Onboarding sessions missing agentNode
    q_missing_onb_node = f"""
    SELECT ?s ?scope WHERE {{
      GRAPH <{_CONFIG_GRAPH}> {{
        ?s <{_ONB}/scope> ?scope .
        FILTER(STRSTARTS(STR(?scope), "agent:"))
        FILTER NOT EXISTS {{ ?s <{_ONB}/agentNode> ?an }}
      }}
    }}
    """
    for row in store.query(q_missing_onb_node):
        violations.append(
            ShapeViolation(
                shape_id="OnboardingSessionShape.agentNodeRequired",
                severity="block",
                category="audit",
                operation="health_check",
                focus_node=row["s"].value,
                message="Onboarding session is missing canonical agentNode IRI link",
                offending_value=row["scope"].value,
            )
        )

    # 4. Cross-agent step conditions missing sourceAgentNode
    q_missing_sc_node = f"""
    SELECT ?c ?sa WHERE {{
      GRAPH <{_PERM_GRAPH}> {{
        ?c <{_SC}/sourceAgent> ?sa .
        FILTER(STRSTARTS(STR(?sa), "agent:"))
        FILTER NOT EXISTS {{ ?c <{_SC}/sourceAgentNode> ?san }}
      }}
    }}
    """
    for row in store.query(q_missing_sc_node):
        violations.append(
            ShapeViolation(
                shape_id="StepConditionShape.sourceAgentNodeRequired",
                severity="block",
                category="audit",
                operation="health_check",
                focus_node=row["c"].value,
                message="Cross-agent condition is missing canonical sourceAgentNode IRI link",
                offending_value=row["sa"].value,
            )
        )

    # 5. Activity runs & steps missing agentNode
    q_missing_run_node = f"""
    SELECT ?r ?ag WHERE {{
      GRAPH <{_RUNS_INDEX_GRAPH}> {{
        ?r <{_RUN}/agent> ?ag .
        FILTER NOT EXISTS {{ ?r <{_RUN}/agentNode> ?an }}
      }}
    }}
    """
    for row in store.query(q_missing_run_node):
        violations.append(
            ShapeViolation(
                shape_id="ActivityRunShape.agentNodeRequired",
                severity="block",
                category="audit",
                operation="health_check",
                focus_node=row["r"].value,
                message="Run metadata is missing canonical agentNode IRI link",
                offending_value=row["ag"].value,
            )
        )

    q_active_runs = f"""
    SELECT ?rid WHERE {{
      GRAPH <{_RUNS_INDEX_GRAPH}> {{
        ?r <{_RUN}/runId> ?rid .
      }}
    }}
    """
    run_ids = [row["rid"].value for row in store.query(q_active_runs)]
    for rid in run_ids:
        run_graph_iri = f"{_BASE}/run/{rid}"
        q_missing_step_node = f"""
        SELECT ?st ?ag WHERE {{
          GRAPH <{run_graph_iri}> {{
            ?st <{_ACT}/agent> ?ag .
            FILTER NOT EXISTS {{ ?st <{_ACT}/agentNode> ?an }}
          }}
        }}
        """
        for row in store.query(q_missing_step_node):
            violations.append(
                ShapeViolation(
                    shape_id="ActivityStepShape.agentNodeRequired",
                    severity="block",
                    category="audit",
                    operation="health_check",
                    focus_node=row["st"].value,
                    message="Activity step is missing canonical agentNode IRI link",
                    offending_value=row["ag"].value,
                )
            )

    # 6. Referential integrity warnings (advisory, never blocks writes)
    q_unused_agents = f"""
    SELECT DISTINCT ?ag WHERE {{
      GRAPH <{_PERM_GRAPH}> {{
        ?ag ?p ?o .
        FILTER(STRSTARTS(STR(?ag), "{_BASE}/agent/"))
        FILTER NOT EXISTS {{ ?g <{_GP}/subjectNode> ?ag }}
      }}
    }}
    """
    for row in store.query(q_unused_agents):
        ag_iri = row["ag"].value
        slug = ag_iri.rsplit("/", 1)[-1]
        violations.append(
            ShapeViolation(
                shape_id="ReferentialIntegrity.agentHasNoGrants",
                severity="warn",
                category="audit",
                operation="health_check",
                focus_node=f"agent:{slug}",
                message=f"Agent '{slug}' has a saved profile but no permissions yet (can be onboarded or deleted from the Agents tab).",
            )
        )

    return violations
