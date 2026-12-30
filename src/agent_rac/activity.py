"""Ephemeral per-run activity graphs, step conditions, SPARQL superposition, and archiving.

Implements the activity-graph superposition architecture for Agent RAC:

- Each active agent run writes its trusted execution steps into an isolated,
  ephemeral Oxigraph named graph ``GRAPH <urn:agent-rac/run/{run_id}>``.
- Active run metadata is tracked in a tiny index graph ``GRAPH <urn:agent-rac/runs-index>``
  so operators can inspect active runs, pause TTL during ``awaiting_approval``,
  and explicitly sweep expired runs without scanning the store.
- Grant Nodes in ``GRAPH <urn:agent-rac/permissions>`` may attach structured
  ``StepCondition`` RDF child nodes (``requires_step``, ``forbids_prior_step``,
  ``result_binding``). At runtime, a **single generic SPARQL query** joins
  ``GRAPH <urn:agent-rac/permissions>`` with ``GRAPH <urn:agent-rac/run/{run_id}>``
  and evaluates result-value bindings via ``param_constraints`` (fail-closed).
- On ``end_run()`` (or explicit ``sweep_expired_runs()``), the run graph is
  exported to a hash-chained JSONL archive and removed with ``DROP GRAPH``,
  keeping Oxigraph free of historic run bloat.
- Archived runs can be re-hydrated on demand into an isolated in-memory
  ``pyoxigraph.Store`` for time-travel / what-if policy simulation.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import re
import unicodedata
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import pyoxigraph
from pydantic import BaseModel, Field, field_validator, model_validator

from .invariants import _BASE, GRAPH_IRI
from .param_constraints import ParamConstraint, ParamOperator, evaluate_param_constraints
from .vocabulary import SensitivityLevel, action_satisfies, normalize_action

if TYPE_CHECKING:
    from .graph import PermissionGraph
    from .sparql_store import SparqlStore

logger = logging.getLogger(__name__)

# ── Named graphs & RDF vocabulary ──────────────────────────────────────────

RUNS_INDEX_GRAPH_IRI = f"{_BASE}/runs-index"
_RUN_NS = f"{_BASE}/run"
_ACT = f"{_BASE}/activity/prop"
_RUN_PROP = f"{_BASE}/run/prop"
_SC = f"{_BASE}/stepCondition/prop"
_GP = f"{_BASE}/grant/prop"

_RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_ACTIVITY_STEP_CLASS = f"{_BASE}/ActivityStep"
_RESULT_FIELD_CLASS = f"{_BASE}/ActivityResultField"
_RUN_META_CLASS = f"{_BASE}/AgentRun"
_STEP_CONDITION_CLASS = f"{_BASE}/StepCondition"

# Grant -> StepCondition predicate
P_STEP_CONDITION = f"{_GP}/stepCondition"

# StepCondition predicates
P_SC_INDEX = f"{_SC}/index"
P_SC_KIND = f"{_SC}/kind"
P_SC_ACTION = f"{_SC}/action"
P_SC_RESOURCE = f"{_SC}/resource"
P_SC_OUTCOME = f"{_SC}/outcome"
P_SC_MIN_SENSITIVITY = f"{_SC}/minSensitivity"
P_SC_RESULT_FIELD = f"{_SC}/resultField"
P_SC_BIND_PARAM = f"{_SC}/bindParam"
P_SC_OP = f"{_SC}/op"
P_SC_EXPECTED_VALUE = f"{_SC}/expectedValue"
P_SC_SOURCE_AGENT = f"{_SC}/sourceAgent"
P_SC_SOURCE_AGENT_NODE = f"{_SC}/sourceAgentNode"
P_SC_EXPECTED_STATUS = f"{_SC}/expectedStatus"

# ActivityStep predicates
P_ACT_RUN_ID = f"{_ACT}/runId"
P_ACT_STEP_ID = f"{_ACT}/stepId"
P_ACT_SEQ = f"{_ACT}/seq"
P_ACT_PARENT_STEP_ID = f"{_ACT}/parentStepId"
P_ACT_AGENT = f"{_ACT}/agent"
P_ACT_AGENT_NODE = f"{_ACT}/agentNode"
P_ACT_ACTION = f"{_ACT}/action"
P_ACT_RESOURCE = f"{_ACT}/resource"
P_ACT_SENSITIVITY = f"{_ACT}/sensitivity"
P_ACT_OUTCOME = f"{_ACT}/outcome"
P_ACT_DECISION_ID = f"{_ACT}/decisionId"
P_ACT_TIMESTAMP = f"{_ACT}/timestamp"
P_ACT_RESULT_FIELD = f"{_ACT}/resultField"
P_ACT_RES_KEY = f"{_ACT}/resultKey"
P_ACT_RES_VALUE = f"{_ACT}/resultValue"
P_ACT_APPROVED_BY = f"{_ACT}/approvedBy"
P_ACT_APPROVED_AT = f"{_ACT}/approvedAt"
P_ACT_APPROVAL_DECISION = f"{_ACT}/approvalDecision"
P_ACT_ARGUMENTS = f"{_ACT}/arguments"
P_ACT_APPROVAL_SIGNATURE = f"{_ACT}/approvalSignature"
P_ACT_APPROVAL_KEY_ID = f"{_ACT}/approvalKeyId"
P_ACT_APPROVAL_CONSUMED_AT = f"{_ACT}/approvalConsumedAt"
P_ACT_MATCHED_GRANT_ID = f"{_ACT}/matchedGrantId"

# RunMeta predicates (stored in RUNS_INDEX_GRAPH_IRI)
P_RUN_ID = f"{_RUN_PROP}/runId"
P_RUN_AGENT = f"{_RUN_PROP}/agent"
P_RUN_AGENT_NODE = f"{_RUN_PROP}/agentNode"
P_RUN_STATUS = f"{_RUN_PROP}/status"
P_RUN_STARTED_AT = f"{_RUN_PROP}/startedAt"
P_RUN_LAST_ACTIVITY_AT = f"{_RUN_PROP}/lastActivityAt"
P_RUN_TTL_SECONDS = f"{_RUN_PROP}/ttlSeconds"
P_RUN_MAX_STEPS = f"{_RUN_PROP}/maxSteps"
P_RUN_STEP_COUNT = f"{_RUN_PROP}/stepCount"
P_RUN_TRACE_ID = f"{_RUN_PROP}/traceId"

_XSD_DATETIME = pyoxigraph.NamedNode("http://www.w3.org/2001/XMLSchema#dateTime")
_XSD_INTEGER = pyoxigraph.NamedNode("http://www.w3.org/2001/XMLSchema#integer")

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_FIELD_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$")
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cs", "Cf", "Co", "Cn", "Zl", "Zp"})

DEFAULT_RUN_TTL_SECONDS = 3600
DEFAULT_MAX_STEPS_PER_RUN = 500
DEFAULT_MAX_RESULT_FIELDS = 16
DEFAULT_MAX_RESULT_VALUE_LEN = 256
MAX_STEP_CONDITIONS_PER_GRANT = 32
ARCHIVE_GENESIS_HASH = "0" * 64
ENV_RUN_ARCHIVE_PATH = "AGENT_RAC_RUN_ARCHIVE_PATH"

StepConditionKind = Literal["requires_step", "forbids_prior_step", "result_binding", "agent_status"]
AgentExpectedStatus = Literal["active", "inactive", "has_active_run", "no_active_run"]
StepOutcome = Literal["success", "error", "denied", "approval_required", "approved"]
RunStatus = Literal["active", "awaiting_approval"]
ResultExtractor = Callable[[Any], Mapping[str, Any]]

# ContextVars for automatic run_id & parent_step_id propagation across @rac.guard and sub-agents
_CURRENT_RUN_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agent_rac_current_run_id", default=None
)
_CURRENT_STEP_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agent_rac_current_step_id", default=None
)


class RunStepLimitExceededError(RuntimeError):
    """Raised when an active agent run exceeds its configured max_steps cap (fail-closed)."""


class RunNotFoundError(LookupError):
    """Raised when an operation references an unknown or already-ended run_id."""


def current_run_id() -> str | None:
    """Return the active run_id from the current async/thread context, if any."""
    return _CURRENT_RUN_ID.get()


def current_step_id() -> str | None:
    """Return the enclosing step_id from the current context (for sub-agent parent links)."""
    return _CURRENT_STEP_ID.get()


@contextmanager
def bind_run_context(run_id: str, *, parent_step_id: str | None = None) -> Iterator[str]:
    """Bind *run_id* (and optional *parent_step_id*) into the current context."""
    validate_run_id(run_id)
    tok_run = _CURRENT_RUN_ID.set(run_id)
    tok_step = _CURRENT_STEP_ID.set(parent_step_id) if parent_step_id is not None else None
    try:
        yield run_id
    finally:
        _CURRENT_RUN_ID.reset(tok_run)
        if tok_step is not None:
            _CURRENT_STEP_ID.reset(tok_step)


def validate_run_id(run_id: str) -> str:
    """Validate *run_id* strictly to prevent IRI or SPARQL injection."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        msg = f"Invalid run_id: {run_id!r}"
        raise ValueError(msg)
    return run_id


def run_graph_iri(run_id: str) -> str:
    """Return the ephemeral Oxigraph named graph IRI for *run_id*."""
    return f"{_RUN_NS}/{validate_run_id(run_id)}"


def _run_meta_iri(run_id: str) -> str:
    return f"{_RUN_NS}/{validate_run_id(run_id)}/meta"


def _step_iri(run_id: str, step_id: str) -> str:
    return f"{_RUN_NS}/{validate_run_id(run_id)}/step/{validate_run_id(step_id)}"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _lit(val: str) -> pyoxigraph.Literal:
    return pyoxigraph.Literal(val)


def _int_lit(val: int) -> pyoxigraph.Literal:
    return pyoxigraph.Literal(str(int(val)), datatype=_XSD_INTEGER)


def _dt_lit(dt: datetime) -> pyoxigraph.Literal:
    return pyoxigraph.Literal(_ensure_utc(dt).isoformat(), datatype=_XSD_DATETIME)


def _term_val(term: Any) -> str | None:
    if term is None:
        return None
    val = getattr(term, "value", None)
    return str(val) if val is not None else str(term).strip("<>")


def _clean_text(value: Any, *, max_len: int = DEFAULT_MAX_RESULT_VALUE_LEN) -> str:
    text = str(value).strip()
    if any(unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES for ch in text):
        msg = "Value contains disallowed control or format characters"
        raise ValueError(msg)
    if len(text) > max_len:
        msg = f"Value exceeds maximum length of {max_len} characters"
        raise ValueError(msg)
    return text


def _resource_pattern_matches(pattern: str | None, actual: str) -> bool:
    """Match a condition resource pattern (exact, prefix/*, or category/*) against *actual*."""
    if not pattern or pattern == "*":
        return True
    p = pattern.strip()
    a = actual.strip()
    if p == a:
        return True
    if p.endswith("/*"):
        prefix = p[:-1]  # keeps trailing "/"
        return a.startswith(prefix)
    if p.endswith("*"):
        return a.startswith(p[:-1])
    if p.endswith("/"):
        return a.startswith(p)
    return False


# ── StepCondition model ────────────────────────────────────────────────────


class StepCondition(BaseModel):
    """A structured, UI-friendly step or result condition attached to a Grant Node.

    All conditions on a Grant Node are AND'd together and stored as reified RDF
    child nodes in ``GRAPH <urn:agent-rac/permissions>``.
    """

    kind: StepConditionKind
    source_agent: str | None = None
    expected_status: AgentExpectedStatus | None = None
    action: str | None = None
    resource: str | None = None
    outcome: StepOutcome | None = None
    min_sensitivity: SensitivityLevel | None = None
    result_field: str | None = None
    bind_param: str | None = None
    op: ParamOperator | None = None
    expected_value: str | None = None

    @field_validator("source_agent")
    @classmethod
    def _norm_source_agent(cls, v: str | None) -> str | None:
        if v is None or not str(v).strip():
            return None
        cleaned = _clean_text(v, max_len=128).lower()
        if cleaned == "self":
            return "self"
        if not cleaned.startswith("agent:"):
            cleaned = f"agent:{cleaned}"
        return cleaned

    @field_validator("action")
    @classmethod
    def _norm_action(cls, v: str | None) -> str | None:
        if v is None or not str(v).strip():
            return None
        return normalize_action(str(v).strip()).value

    @field_validator("resource")
    @classmethod
    def _clean_resource(cls, v: str | None) -> str | None:
        if v is None or not str(v).strip():
            return None
        return _clean_text(v, max_len=256)

    @field_validator("result_field", "bind_param")
    @classmethod
    def _check_field_key(cls, v: str | None) -> str | None:
        if v is None or not str(v).strip():
            return None
        cleaned = str(v).strip()
        if not _FIELD_KEY_RE.fullmatch(cleaned):
            msg = f"Invalid field/parameter name: {v!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("expected_value")
    @classmethod
    def _check_expected(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = _clean_text(v, max_len=500)
        return text if text else None

    @model_validator(mode="after")
    def _validate_by_kind(self) -> StepCondition:
        if self.kind == "requires_step":
            if not self.action and not self.resource:
                msg = "requires_step requires at least one of action or resource"
                raise ValueError(msg)
            if self.outcome is None:
                self.outcome = "success"
            if self.result_field and (self.op is None or self.expected_value is None):
                msg = "requires_step with result_field requires both op and expected_value"
                raise ValueError(msg)
        elif self.kind == "forbids_prior_step":
            if not self.action and not self.resource and self.min_sensitivity is None:
                msg = "forbids_prior_step requires action, resource, or min_sensitivity"
                raise ValueError(msg)
        elif self.kind == "result_binding":
            if not self.action and not self.resource:
                msg = "result_binding requires at least one of action or resource to identify prior step"
                raise ValueError(msg)
            if not self.result_field or not self.bind_param or self.op is None:
                msg = "result_binding requires result_field, bind_param, and op"
                raise ValueError(msg)
            if self.outcome is None:
                self.outcome = "success"
        elif self.kind == "agent_status":
            if not self.source_agent or self.source_agent == "self":
                msg = "agent_status requires a specific source_agent (e.g. agent:fraud-checker)"
                raise ValueError(msg)
            if self.expected_status is None:
                msg = "agent_status requires expected_status (active, inactive, has_active_run, no_active_run)"
                raise ValueError(msg)
        return self


def requires_step(
    *,
    action: str | None = None,
    resource: str | None = None,
    outcome: StepOutcome = "success",
    source_agent: str | None = None,
    result_field: str | None = None,
    op: ParamOperator | None = None,
    expected_value: str | None = None,
) -> StepCondition:
    """Helper to construct a ``requires_step`` condition."""
    return StepCondition(
        kind="requires_step",
        source_agent=source_agent,
        action=action,
        resource=resource,
        outcome=outcome,
        result_field=result_field,
        op=op,
        expected_value=expected_value,
    )


def forbids_prior_step(
    *,
    action: str | None = None,
    resource: str | None = None,
    min_sensitivity: SensitivityLevel | str | None = None,
    outcome: StepOutcome | None = None,
    source_agent: str | None = None,
) -> StepCondition:
    """Helper to construct a ``forbids_prior_step`` (taint/exclusion) condition."""
    sens = (
        SensitivityLevel(min_sensitivity)
        if isinstance(min_sensitivity, str)
        else min_sensitivity
    )
    return StepCondition(
        kind="forbids_prior_step",
        source_agent=source_agent,
        action=action,
        resource=resource,
        min_sensitivity=sens,
        outcome=outcome,
    )


def agent_status_condition(
    *,
    source_agent: str,
    expected_status: AgentExpectedStatus = "active",
) -> StepCondition:
    """Helper to construct an ``agent_status`` condition on another agent."""
    return StepCondition(
        kind="agent_status",
        source_agent=source_agent,
        expected_status=expected_status,
    )


def result_binding(
    *,
    from_action: str | None = None,
    from_resource: str | None = None,
    result_field: str,
    param: str,
    op: ParamOperator = "lte",
    outcome: StepOutcome = "success",
    source_agent: str | None = None,
) -> StepCondition:
    """Helper to construct a ``result_binding`` condition (``arguments[param] <op> prior_step.result[result_field]``)."""
    return StepCondition(
        kind="result_binding",
        source_agent=source_agent,
        action=from_action,
        resource=from_resource,
        outcome=outcome,
        result_field=result_field,
        bind_param=param,
        op=op,
    )


def coerce_step_conditions(raw: Any) -> list[StepCondition]:
    """Parse a list of dicts / ``StepCondition`` / JSON string into validated ``StepCondition`` objects."""
    if raw is None or raw == "" or raw == []:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid step_conditions JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise TypeError("step_conditions must be a list")
    if len(raw) > MAX_STEP_CONDITIONS_PER_GRANT:
        raise ValueError(
            f"At most {MAX_STEP_CONDITIONS_PER_GRANT} step conditions are allowed per grant"
        )
    out: list[StepCondition] = []
    for item in raw:
        if isinstance(item, StepCondition):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(StepCondition.model_validate(dict(item)))
        else:
            raise TypeError(f"Invalid step condition item: {item!r}")
    return out


def canonical_step_conditions_json(conditions: Sequence[StepCondition]) -> str | None:
    """Deterministic canonical JSON representation for Ed25519 approval signing."""
    if not conditions:
        return None
    payload = [c.model_dump(mode="json", exclude_none=True) for c in conditions]
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def step_condition_quads(
    grant_id: str,
    conditions: Sequence[StepCondition],
    graph_node: pyoxigraph.NamedNode,
) -> list[pyoxigraph.Quad]:
    """Serialize *conditions* into reified RDF quads attached to *grant_id*."""
    g_node = pyoxigraph.NamedNode(f"{_BASE}/grant/{grant_id}")
    rdf_type = pyoxigraph.NamedNode(_RDF_TYPE)
    sc_class = pyoxigraph.NamedNode(_STEP_CONDITION_CLASS)
    p_sc = pyoxigraph.NamedNode(P_STEP_CONDITION)
    quads: list[pyoxigraph.Quad] = []

    for idx, cond in enumerate(conditions):
        c_node = pyoxigraph.NamedNode(f"{_BASE}/grant/{grant_id}/cond/{idx}")
        quads.append(pyoxigraph.Quad(g_node, p_sc, c_node, graph_node))
        quads.append(pyoxigraph.Quad(c_node, rdf_type, sc_class, graph_node))
        quads.append(pyoxigraph.Quad(c_node, pyoxigraph.NamedNode(P_SC_INDEX), _int_lit(idx), graph_node))
        quads.append(pyoxigraph.Quad(c_node, pyoxigraph.NamedNode(P_SC_KIND), _lit(cond.kind), graph_node))
        if cond.action is not None:
            quads.append(
                pyoxigraph.Quad(c_node, pyoxigraph.NamedNode(P_SC_ACTION), _lit(cond.action), graph_node)
            )
        if cond.resource is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node, pyoxigraph.NamedNode(P_SC_RESOURCE), _lit(cond.resource), graph_node
                )
            )
        if cond.outcome is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node, pyoxigraph.NamedNode(P_SC_OUTCOME), _lit(cond.outcome), graph_node
                )
            )
        if cond.min_sensitivity is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node,
                    pyoxigraph.NamedNode(P_SC_MIN_SENSITIVITY),
                    _lit(cond.min_sensitivity.value),
                    graph_node,
                )
            )
        if cond.result_field is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node,
                    pyoxigraph.NamedNode(P_SC_RESULT_FIELD),
                    _lit(cond.result_field),
                    graph_node,
                )
            )
        if cond.bind_param is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node,
                    pyoxigraph.NamedNode(P_SC_BIND_PARAM),
                    _lit(cond.bind_param),
                    graph_node,
                )
            )
        if cond.op is not None:
            quads.append(
                pyoxigraph.Quad(c_node, pyoxigraph.NamedNode(P_SC_OP), _lit(cond.op), graph_node)
            )
        if cond.expected_value is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node,
                    pyoxigraph.NamedNode(P_SC_EXPECTED_VALUE),
                    _lit(cond.expected_value),
                    graph_node,
                )
            )
        if cond.source_agent is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node,
                    pyoxigraph.NamedNode(P_SC_SOURCE_AGENT),
                    _lit(cond.source_agent),
                    graph_node,
                )
            )
            if cond.source_agent.startswith("agent:"):
                quads.append(
                    pyoxigraph.Quad(
                        c_node,
                        pyoxigraph.NamedNode(P_SC_SOURCE_AGENT_NODE),
                        pyoxigraph.NamedNode(f"{_BASE}/agent/{cond.source_agent.removeprefix('agent:')}"),
                        graph_node,
                    )
                )
        if cond.expected_status is not None:
            quads.append(
                pyoxigraph.Quad(
                    c_node,
                    pyoxigraph.NamedNode(P_SC_EXPECTED_STATUS),
                    _lit(cond.expected_status),
                    graph_node,
                )
            )
    return quads


def hydrate_step_conditions(
    store: SparqlStore,
    grant_ids: Sequence[str] | None = None,
) -> dict[str, list[StepCondition]]:
    """Hydrate ``StepCondition`` child nodes from ``GRAPH <urn:agent-rac/permissions>``."""
    values_clause = ""
    if grant_ids is not None:
        if not grant_ids:
            return {}
        from .iri import sparql_iri

        iris = " ".join(sparql_iri(f"{_BASE}/grant/{gid}") for gid in grant_ids)
        values_clause = f"VALUES ?g {{ {iris} }}"

    query = f"""
    SELECT ?g ?idx ?kind ?action ?resource ?outcome ?minSens ?resField ?bindParam ?op ?expVal ?srcAgent ?expStatus
    WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        {values_clause}
        ?g <{P_STEP_CONDITION}> ?c .
        ?c <{P_SC_KIND}> ?kind .
        OPTIONAL {{ ?c <{P_SC_INDEX}> ?idx }}
        OPTIONAL {{ ?c <{P_SC_ACTION}> ?action }}
        OPTIONAL {{ ?c <{P_SC_RESOURCE}> ?resource }}
        OPTIONAL {{ ?c <{P_SC_OUTCOME}> ?outcome }}
        OPTIONAL {{ ?c <{P_SC_MIN_SENSITIVITY}> ?minSens }}
        OPTIONAL {{ ?c <{P_SC_RESULT_FIELD}> ?resField }}
        OPTIONAL {{ ?c <{P_SC_BIND_PARAM}> ?bindParam }}
        OPTIONAL {{ ?c <{P_SC_OP}> ?op }}
        OPTIONAL {{ ?c <{P_SC_EXPECTED_VALUE}> ?expVal }}
        OPTIONAL {{ ?c <{P_SC_SOURCE_AGENT}> ?srcAgent }}
        OPTIONAL {{ ?c <{P_SC_EXPECTED_STATUS}> ?expStatus }}
      }}
    }}
    """
    raw_by_grant: dict[str, list[tuple[int, StepCondition]]] = {}
    prefix = f"{_BASE}/grant/"
    for row in store.query(query):
        g_iri = _term_val(row["g"]) or ""
        gid = g_iri.removeprefix(prefix)
        idx_s = _term_val(row["idx"])
        idx = int(idx_s) if idx_s is not None and idx_s.isdigit() else 0
        min_sens_s = _term_val(row["minSens"])
        cond = StepCondition(
            kind=_term_val(row["kind"]),  # type: ignore[arg-type]
            source_agent=_term_val(row["srcAgent"]),
            expected_status=_term_val(row["expStatus"]),  # type: ignore[arg-type]
            action=_term_val(row["action"]),
            resource=_term_val(row["resource"]),
            outcome=_term_val(row["outcome"]),  # type: ignore[arg-type]
            min_sensitivity=SensitivityLevel(min_sens_s) if min_sens_s else None,
            result_field=_term_val(row["resField"]),
            bind_param=_term_val(row["bindParam"]),
            op=_term_val(row["op"]),  # type: ignore[arg-type]
            expected_value=_term_val(row["expVal"]),
        )
        raw_by_grant.setdefault(gid, []).append((idx, cond))

    return {
        gid: [c for _, c in sorted(items, key=lambda pair: pair[0])]
        for gid, items in raw_by_grant.items()
    }


# ── Allowlisted deterministic result extraction ────────────────────────────


def _lookup_dot_path(obj: Any, path: str) -> tuple[bool, Any]:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        elif hasattr(cur, part):
            cur = getattr(cur, part)
        else:
            return False, None
    return True, cur


def extract_result_fields(
    result: Any,
    *,
    allowlist: Sequence[str] | None = None,
    extractor: ResultExtractor | None = None,
    max_fields: int = DEFAULT_MAX_RESULT_FIELDS,
    max_value_len: int = DEFAULT_MAX_RESULT_VALUE_LEN,
) -> dict[str, str]:
    """Deterministically project allowlisted scalar fields from a tool's return value.

    By default (when neither *allowlist* nor *extractor* is given), returns ``{}``
    so raw tool payloads / PII / secrets are never written into Oxigraph.
    """
    raw: dict[str, Any] = {}
    if extractor is not None:
        extracted = extractor(result)
        if not isinstance(extracted, Mapping):
            msg = "result_extractor must return a mapping of field names to scalar values"
            raise ValueError(msg)
        raw.update(extracted)
    elif allowlist:
        for path in allowlist:
            found, val = _lookup_dot_path(result, path)
            if found and val is not None:
                raw[path] = val
    else:
        return {}

    if len(raw) > max_fields:
        msg = f"Extracted result fields ({len(raw)}) exceed max_fields ({max_fields})"
        raise ValueError(msg)

    clean: dict[str, str] = {}
    for k, v in raw.items():
        if not _FIELD_KEY_RE.fullmatch(str(k)):
            msg = f"Invalid extracted result field key: {k!r}"
            raise ValueError(msg)
        if isinstance(v, bool):
            s = "true" if v else "false"
        elif isinstance(v, (int, float, str)):
            s = str(v)
        else:
            msg = f"Extracted result field {k!r} must be a scalar (got {type(v).__name__})"
            raise TypeError(msg)
        clean[str(k)] = _clean_text(s, max_len=max_value_len)
    return clean


# ── ActivityStep, RunMeta, ArchivedRun models ──────────────────────────────


_MAX_ARGUMENTS_JSON = 65536
# Not the JSON of any argument object, so it never matches a call.
_ARGUMENTS_NOT_RECORDED = '"<arguments not recorded>"'

# How long a signed one-time approval stays usable. Bounds replay after a restart, when the
# in-memory record of used approvals is gone.
ONE_TIME_APPROVAL_TTL_SECONDS = 900


def canonical_arguments(arguments: Mapping[str, Any]) -> str:
    """Stable JSON text of tool arguments, used to tie an approval to one exact call."""

    def tag(value: Any) -> dict[str, str]:
        return {"__type__": type(value).__qualname__, "value": repr(value)}

    try:
        text = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=tag)
    except (TypeError, ValueError, RecursionError):
        return _ARGUMENTS_NOT_RECORDED
    return text if len(text) <= _MAX_ARGUMENTS_JSON else _ARGUMENTS_NOT_RECORDED


class ActivityStep(BaseModel):
    """A single trusted execution step recorded in ``GRAPH <urn:agent-rac/run/{run_id}>``."""

    run_id: str
    step_id: str
    seq: int
    agent_id: str
    action: str
    resource: str
    sensitivity: str = SensitivityLevel.INTERNAL.value
    outcome: StepOutcome = "success"
    decision_id: str | None = None
    parent_step_id: str | None = None
    timestamp: datetime = Field(default_factory=_utcnow)
    result_fields: dict[str, str] = Field(default_factory=dict)
    # Canonical JSON of the call's arguments, set on steps that wait for approval.
    arguments_json: str | None = None
    approval_signature: str | None = None
    approval_key_id: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    approval_decision: Literal["approved", "denied"] | None = None
    approval_consumed_at: datetime | None = None
    matched_grant_id: str | None = None


class RunMeta(BaseModel):
    """Metadata for an active run stored in ``GRAPH <urn:agent-rac/runs-index>``."""

    run_id: str
    agent_id: str
    status: RunStatus = "active"
    started_at: datetime = Field(default_factory=_utcnow)
    last_activity_at: datetime = Field(default_factory=_utcnow)
    ttl_seconds: int = DEFAULT_RUN_TTL_SECONDS
    max_steps: int = DEFAULT_MAX_STEPS_PER_RUN
    step_count: int = 0
    trace_id: str | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        """True if the run is active (not awaiting human approval) and past its idle TTL."""
        if self.status == "awaiting_approval":
            return False
        t = _ensure_utc(now or _utcnow())
        return t > _ensure_utc(self.last_activity_at) + timedelta(seconds=self.ttl_seconds)


class ArchivedRun(BaseModel):
    """Immutable snapshot of a completed or swept run written to hash-chained JSONL."""

    run_id: str
    agent_id: str
    trace_id: str | None = None
    started_at: datetime
    ended_at: datetime = Field(default_factory=_utcnow)
    end_reason: Literal["completed", "swept", "manual"] = "completed"
    steps: list[ActivityStep] = Field(default_factory=list)
    prev_hash: str = ARCHIVE_GENESIS_HASH
    entry_hash: str = ""


def _compute_archive_hash(entry_dict: dict[str, Any]) -> str:
    body = {k: v for k, v in entry_dict.items() if k != "entry_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def append_archived_run(archive_path: str | Path, archived: ArchivedRun) -> ArchivedRun:
    """Append *archived* to a hash-chained JSONL file and return the hashed record."""
    p = Path(archive_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = ARCHIVE_GENESIS_HASH
    if p.exists() and p.stat().st_size > 0:
        with p.open("r", encoding="utf-8") as fh:
            last_line = ""
            for line in fh:
                if line.strip():
                    last_line = line
            if last_line:
                try:
                    prev_hash = json.loads(last_line).get("entry_hash", ARCHIVE_GENESIS_HASH)
                except ValueError:
                    prev_hash = ARCHIVE_GENESIS_HASH
    data = archived.model_dump(mode="json")
    data["prev_hash"] = prev_hash
    data["entry_hash"] = _compute_archive_hash(data)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")
    return ArchivedRun.model_validate(data)


def read_archived_runs(archive_path: str | Path) -> list[ArchivedRun]:
    """Read all ``ArchivedRun`` records from a JSONL archive file."""
    p = Path(archive_path)
    if not p.exists():
        return []
    out: list[ArchivedRun] = []
    with p.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                out.append(ArchivedRun.model_validate(json.loads(s)))
    return out


def verify_run_archive(archive_path: str | Path) -> tuple[bool, int, str | None]:
    """Verify the SHA-256 hash chain of a run archive JSONL file."""
    p = Path(archive_path)
    if not p.exists():
        return True, 0, None
    expected_prev = ARCHIVE_GENESIS_HASH
    count = 0
    with p.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh, start=1):
            s = line.strip()
            if not s:
                continue
            try:
                data = json.loads(s)
            except ValueError as exc:
                return False, count, f"Line {idx}: invalid JSON ({exc})"
            if data.get("prev_hash") != expected_prev:
                return False, count, f"Line {idx}: broken prev_hash chain"
            actual_hash = _compute_archive_hash(data)
            if data.get("entry_hash") != actual_hash:
                return False, count, f"Line {idx}: entry_hash mismatch"
            expected_prev = actual_hash
            count += 1
    return True, count, None


# ── Single Generic SPARQL Superposition Evaluator ──────────────────────────


def _evaluate_single_result_comparison(
    actual_value: Any,
    op: ParamOperator,
    expected_value: str,
    *,
    param_name: str = "value",
) -> bool:
    ok, _ = evaluate_param_constraints(
        [ParamConstraint(param=param_name, op=op, value=expected_value)],
        {param_name: actual_value},
    )
    return ok


def evaluate_step_conditions_sparql(
    store: SparqlStore,
    grant_id: str,
    run_id: str | None,
    *,
    arguments: Mapping[str, Any] | None = None,
) -> tuple[bool, str | None, str | None]:
    """Evaluate all ``StepCondition`` nodes on *grant_id* against ``GRAPH <urn:agent-rac/run/{run_id}>``.

    Uses a **single generic SPARQL query** joining ``GRAPH <urn:agent-rac/permissions>``
    with ``GRAPH <urn:agent-rac/run/{run_id}>``.

    Returns ``(passed, refusal_code, detail)``.
    """
    from . import decision_log as dl

    # First fetch the grant's conditions (or return immediately if none).
    conds_map = hydrate_step_conditions(store, [grant_id])
    conditions = conds_map.get(grant_id, [])
    if not conditions:
        return True, None, None

    # 1. Evaluate agent_status conditions directly against the permission graph & runs index
    #    (these do NOT require an active run_id).
    status_conditions = [c for c in conditions if c.kind == "agent_status"]
    step_conditions = [c for c in conditions if c.kind != "agent_status"]

    for cond in status_conditions:
        target_agent = cond.source_agent or ""
        slug = target_agent.removeprefix("agent:")
        agent_node = pyoxigraph.NamedNode(f"{_BASE}/agent/{slug}")
        status_pred = pyoxigraph.NamedNode(f"{_BASE}/profile/status")
        perm_graph = pyoxigraph.NamedNode(GRAPH_IRI)
        profile_status: str | None = None
        for q in store.quads_for_pattern(agent_node, status_pred, None, perm_graph):
            profile_status = _term_val(q.object)
        # Check if the target agent has any active run in RUNS_INDEX_GRAPH_IRI
        has_active_run = False
        run_q = f"""
        ASK WHERE {{
          GRAPH <{RUNS_INDEX_GRAPH_IRI}> {{
            ?m a <{_RUN_META_CLASS}> ;
               <{P_RUN_AGENT}> "{target_agent}" .
          }}
        }}
        """
        if bool(store.query(run_q)):
            has_active_run = True
        is_inactive = (profile_status or "").lower() == "inactive"
        if cond.expected_status == "active" and is_inactive:
            return (
                False,
                dl.CAND_STEP_PREREQUISITE_MISSING,
                f"Required agent {target_agent} is inactive",
            )
        if cond.expected_status == "inactive" and not is_inactive:
            return (
                False,
                dl.CAND_STEP_PREREQUISITE_MISSING,
                f"Required agent {target_agent} to be inactive, but it is active",
            )
        if cond.expected_status == "has_active_run" and not has_active_run:
            return (
                False,
                dl.CAND_STEP_PREREQUISITE_MISSING,
                f"Required agent {target_agent} to have an active run",
            )
        if cond.expected_status == "no_active_run" and has_active_run:
            return (
                False,
                dl.CAND_STEP_PREREQUISITE_MISSING,
                f"Required agent {target_agent} to have no active run, but one is running",
            )

    if not step_conditions:
        return True, None, None

    if not run_id:
        return (
            False,
            dl.CAND_RUN_CONTEXT_REQUIRED,
            f"Grant {grant_id} has {len(step_conditions)} step condition(s) but no active run_id was supplied",
        )

    rg_iri = run_graph_iri(run_id)

    # Single generic SPARQL superposition query across BOTH named graphs:
    # joins the grant's StepCondition nodes in <permissions> with all ActivityStep
    # nodes (and any extracted result fields) in <run/{run_id}>.
    from .iri import sparql_iri

    grant_term = sparql_iri(f"{_BASE}/grant/{grant_id}")
    p_grant_subject = f"{_GP}/subject"
    query = f"""
    SELECT ?grantSubj ?cIdx ?kind ?step ?seq ?stepAgent ?stepAct ?stepRes ?stepSens ?stepOut ?resKey ?resVal
    WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        {grant_term} <{P_STEP_CONDITION}> ?c .
        OPTIONAL {{ {grant_term} <{p_grant_subject}> ?grantSubj }}
        ?c <{P_SC_KIND}> ?kind .
        OPTIONAL {{ ?c <{P_SC_INDEX}> ?cIdx }}
      }}
      OPTIONAL {{
        GRAPH <{rg_iri}> {{
          ?step a <{_ACTIVITY_STEP_CLASS}> ;
                <{P_ACT_SEQ}> ?seq ;
                <{P_ACT_ACTION}> ?stepAct ;
                <{P_ACT_RESOURCE}> ?stepRes ;
                <{P_ACT_SENSITIVITY}> ?stepSens ;
                <{P_ACT_OUTCOME}> ?stepOut .
          OPTIONAL {{ ?step <{P_ACT_AGENT}> ?stepAgent }}
          OPTIONAL {{
            ?step <{P_ACT_RESULT_FIELD}> ?rf .
            ?rf <{P_ACT_RES_KEY}> ?resKey ;
                <{P_ACT_RES_VALUE}> ?resVal .
          }}
        }}
      }}
    }}
    """

    # Collect steps observed in the joined result set (deduplicated by step IRI, ordered by seq).
    grant_subject: str | None = None
    steps_by_iri: dict[str, dict[str, Any]] = {}
    for row in store.query(query):
        if grant_subject is None:
            grant_subject = _term_val(row["grantSubj"])
        step_iri = _term_val(row["step"])
        if not step_iri:
            continue
        entry = steps_by_iri.get(step_iri)
        if entry is None:
            seq_s = _term_val(row["seq"])
            entry = {
                "step_iri": step_iri,
                "seq": int(seq_s) if seq_s and seq_s.isdigit() else 0,
                "agent": (_term_val(row["stepAgent"]) or "").lower(),
                "action": _term_val(row["stepAct"]) or "",
                "resource": _term_val(row["stepRes"]) or "",
                "sensitivity": _term_val(row["stepSens"]) or SensitivityLevel.INTERNAL.value,
                "outcome": _term_val(row["stepOut"]) or "",
                "result_fields": {},
            }
            steps_by_iri[step_iri] = entry
        rk = _term_val(row["resKey"])
        rv = _term_val(row["resVal"])
        if rk is not None and rv is not None:
            entry["result_fields"][rk] = rv

    ordered_steps = sorted(steps_by_iri.values(), key=lambda s: s["seq"])

    def _step_matches_base(step: dict[str, Any], cond: StepCondition) -> bool:
        if cond.source_agent is not None:
            if cond.source_agent == "self":
                expected_agent = (grant_subject or "").lower()
                if not expected_agent:
                    # H-9: Fail closed if grant_subject is unbound for source_agent="self".
                    return False
            else:
                expected_agent = cond.source_agent.lower()
            if step.get("agent") != expected_agent:
                return False
        if cond.outcome is not None and step["outcome"] != cond.outcome:
            return False
        if cond.action is not None:
            try:
                if not action_satisfies(step["action"], cond.action):
                    return False
            except ValueError:
                if step["action"] != cond.action:
                    return False
        if cond.resource is not None and not _resource_pattern_matches(
            cond.resource, step["resource"]
        ):
            return False
        if cond.min_sensitivity is not None:
            try:
                step_sens = SensitivityLevel(step["sensitivity"])
            except ValueError:
                return False
            if step_sens.rank < cond.min_sensitivity.rank:
                return False
        return True

    for cond in step_conditions:
        if cond.kind == "requires_step":
            matched = False
            for step in ordered_steps:
                if not _step_matches_base(step, cond):
                    continue
                if cond.result_field is not None:
                    if cond.result_field not in step["result_fields"]:
                        continue
                    assert cond.op is not None and cond.expected_value is not None
                    if not _evaluate_single_result_comparison(
                        step["result_fields"][cond.result_field],
                        cond.op,
                        cond.expected_value,
                        param_name=cond.result_field,
                    ):
                        continue
                matched = True
                break
            if not matched:
                return (
                    False,
                    dl.CAND_STEP_PREREQUISITE_MISSING,
                    f"Missing required prior step (action={cond.action}, resource={cond.resource}, outcome={cond.outcome})",
                )

        elif cond.kind == "forbids_prior_step":
            for step in ordered_steps:
                if _step_matches_base(step, cond):
                    return (
                        False,
                        dl.CAND_TAINT_VIOLATION,
                        f"Forbidden prior step detected: {step['action']} on {step['resource']} (sensitivity={step['sensitivity']})",
                    )

        elif cond.kind == "result_binding":
            assert cond.result_field is not None and cond.bind_param is not None and cond.op is not None
            # Find the most recent matching prior step carrying the required result field.
            matching_steps = [
                s
                for s in ordered_steps
                if _step_matches_base(s, cond) and cond.result_field in s["result_fields"]
            ]
            if not matching_steps:
                return (
                    False,
                    dl.CAND_STEP_PREREQUISITE_MISSING,
                    f"No prior step matching (action={cond.action}, resource={cond.resource}) produced result field {cond.result_field!r}",
                )
            latest_val = matching_steps[-1]["result_fields"][cond.result_field]
            if not arguments or cond.bind_param not in arguments:
                return (
                    False,
                    dl.CAND_RESULT_BINDING_FAILED,
                    f"Required bound parameter {cond.bind_param!r} missing from call arguments",
                )
            ok, reason = evaluate_param_constraints(
                [ParamConstraint(param=cond.bind_param, op=cond.op, value=latest_val)],
                dict(arguments),
            )
            if not ok:
                return (
                    False,
                    dl.CAND_RESULT_BINDING_FAILED,
                    f"Result binding failed ({cond.bind_param} {cond.op} prior.{cond.result_field}={latest_val!r}): {reason}",
                )

    return True, None, None


# ── RunActivityStore ───────────────────────────────────────────────────────


class ApprovalTransaction:
    """One-time approvals claimed while one call is being decided.

    A call can need several approvals, and one resource can be checked several times. Claims
    are held until the whole call is allowed, and released if any part of it is not.
    """

    def __init__(self) -> None:
        self.claims: dict[tuple[str, ...], tuple[RunActivityStore, ActivityStep, datetime]] = {}
        self._committed = False

    def commit(self) -> None:
        for store, step, at in self.claims.values():
            store._mark_consumed(step, at)
        self._committed = True

    def close(self) -> None:
        if not self._committed:
            for store, step, _at in self.claims.values():
                store._release_claim(step)


_APPROVALS: contextvars.ContextVar[ApprovalTransaction | None] = contextvars.ContextVar("rac_approvals", default=None)


@contextmanager
def approval_transaction() -> Iterator[ApprovalTransaction]:
    tx = ApprovalTransaction()
    token = _APPROVALS.set(tx)
    try:
        yield tx
    finally:
        _APPROVALS.reset(token)
        tx.close()


def _request_digest(step: ActivityStep) -> str:
    """Fingerprint of everything an approver sees about a request."""
    parts = [step.run_id, step.step_id, step.agent_id, step.action, step.resource]
    text = json.dumps([*parts, step.arguments_json, step.result_fields], sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _arguments_for_display(step: ActivityStep) -> dict[str, Any]:
    if step.arguments_json is None:
        return dict(step.result_fields)
    parsed = json.loads(step.arguments_json)
    return parsed if isinstance(parsed, dict) else {"(not shown)": str(parsed)}


class RunActivityStore:
    """Manages ephemeral per-run Oxigraph named graphs, run index, archiving, and replay."""

    def __init__(
        self,
        store: SparqlStore,
        *,
        archive_path: str | Path | None = None,
        default_ttl_seconds: int = DEFAULT_RUN_TTL_SECONDS,
        default_max_steps: int = DEFAULT_MAX_STEPS_PER_RUN,
        graph: Any = None,
    ) -> None:
        self._store = store
        self._permission_graph = graph
        self._used_approvals: set[tuple[str, str]] = set()
        self._archive_path = (
            Path(archive_path)
            if archive_path is not None
            else (Path(os.environ[ENV_RUN_ARCHIVE_PATH]) if os.getenv(ENV_RUN_ARCHIVE_PATH) else None)
        )
        self._default_ttl_seconds = default_ttl_seconds
        self._default_max_steps = default_max_steps
        import threading

        self._approval_lock = threading.RLock()

    def _write_run_meta(self, meta: RunMeta) -> None:
        m_iri = _run_meta_iri(meta.run_id)
        # Replace existing meta triples for this run in RUNS_INDEX_GRAPH_IRI
        self._store.update(
            f"DELETE WHERE {{ GRAPH <{RUNS_INDEX_GRAPH_IRI}> {{ <{m_iri}> ?p ?o }} }}"
        )
        idx_graph = pyoxigraph.NamedNode(RUNS_INDEX_GRAPH_IRI)
        m_node = pyoxigraph.NamedNode(m_iri)
        quads = [
            pyoxigraph.Quad(
                m_node,
                pyoxigraph.NamedNode(_RDF_TYPE),
                pyoxigraph.NamedNode(_RUN_META_CLASS),
                idx_graph,
            ),
            pyoxigraph.Quad(m_node, pyoxigraph.NamedNode(P_RUN_ID), _lit(meta.run_id), idx_graph),
            pyoxigraph.Quad(m_node, pyoxigraph.NamedNode(P_RUN_AGENT), _lit(meta.agent_id), idx_graph),
            *(
                [
                    pyoxigraph.Quad(
                        m_node,
                        pyoxigraph.NamedNode(P_RUN_AGENT_NODE),
                        pyoxigraph.NamedNode(f"{_BASE}/agent/{meta.agent_id.removeprefix('agent:')}"),
                        idx_graph,
                    )
                ]
                if meta.agent_id.startswith("agent:")
                else []
            ),
            pyoxigraph.Quad(m_node, pyoxigraph.NamedNode(P_RUN_STATUS), _lit(meta.status), idx_graph),
            pyoxigraph.Quad(
                m_node, pyoxigraph.NamedNode(P_RUN_STARTED_AT), _dt_lit(meta.started_at), idx_graph
            ),
            pyoxigraph.Quad(
                m_node,
                pyoxigraph.NamedNode(P_RUN_LAST_ACTIVITY_AT),
                _dt_lit(meta.last_activity_at),
                idx_graph,
            ),
            pyoxigraph.Quad(
                m_node,
                pyoxigraph.NamedNode(P_RUN_TTL_SECONDS),
                _int_lit(meta.ttl_seconds),
                idx_graph,
            ),
            pyoxigraph.Quad(
                m_node, pyoxigraph.NamedNode(P_RUN_MAX_STEPS), _int_lit(meta.max_steps), idx_graph
            ),
            pyoxigraph.Quad(
                m_node, pyoxigraph.NamedNode(P_RUN_STEP_COUNT), _int_lit(meta.step_count), idx_graph
            ),
        ]
        if meta.trace_id:
            quads.append(
                pyoxigraph.Quad(
                    m_node, pyoxigraph.NamedNode(P_RUN_TRACE_ID), _lit(meta.trace_id), idx_graph
                )
            )
        from .shapes import validate_activity_quads

        validate_activity_quads(
            quads,
            kind="run",
            operation="start_run",
            error_log=getattr(self._graph, "error_log", None) if hasattr(self, "_graph") else None,
        )
        for q in quads:
            self._store.add(q)

    def start_run(
        self,
        agent_id: str,
        *,
        run_id: str | None = None,
        trace_id: str | None = None,
        ttl_seconds: int | None = None,
        max_steps: int | None = None,
    ) -> RunMeta:
        """Register a new ephemeral run in ``GRAPH <urn:agent-rac/runs-index>``."""
        rid = validate_run_id(run_id or f"run-{uuid.uuid4().hex[:16]}")
        now = _utcnow()
        meta = RunMeta(
            run_id=rid,
            agent_id=agent_id,
            status="active",
            started_at=now,
            last_activity_at=now,
            ttl_seconds=ttl_seconds if ttl_seconds is not None else self._default_ttl_seconds,
            max_steps=max_steps if max_steps is not None else self._default_max_steps,
            step_count=0,
            trace_id=trace_id,
        )
        self._write_run_meta(meta)
        return meta

    def get_run(self, run_id: str) -> RunMeta | None:
        """Return ``RunMeta`` for *run_id*, or ``None`` if not active."""
        rid = validate_run_id(run_id)
        m_iri = _run_meta_iri(rid)
        q = f"""
        SELECT ?agent ?status ?started ?lastAct ?ttl ?maxSteps ?stepCount ?traceId WHERE {{
          GRAPH <{RUNS_INDEX_GRAPH_IRI}> {{
            <{m_iri}> <{P_RUN_AGENT}> ?agent ;
                      <{P_RUN_STATUS}> ?status ;
                      <{P_RUN_STARTED_AT}> ?started ;
                      <{P_RUN_LAST_ACTIVITY_AT}> ?lastAct ;
                      <{P_RUN_TTL_SECONDS}> ?ttl ;
                      <{P_RUN_MAX_STEPS}> ?maxSteps ;
                      <{P_RUN_STEP_COUNT}> ?stepCount .
            OPTIONAL {{ <{m_iri}> <{P_RUN_TRACE_ID}> ?traceId }}
          }}
        }}
        """
        for row in self._store.query(q):
            return RunMeta(
                run_id=rid,
                agent_id=_term_val(row["agent"]) or "",
                status=_term_val(row["status"]) or "active",  # type: ignore[arg-type]
                started_at=datetime.fromisoformat(_term_val(row["started"]) or ""),
                last_activity_at=datetime.fromisoformat(_term_val(row["lastAct"]) or ""),
                ttl_seconds=int(_term_val(row["ttl"]) or self._default_ttl_seconds),
                max_steps=int(_term_val(row["maxSteps"]) or self._default_max_steps),
                step_count=int(_term_val(row["stepCount"]) or 0),
                trace_id=_term_val(row["traceId"]),
            )
        return None

    def list_active_runs(self, *, agent_id: str | None = None) -> list[RunMeta]:
        """List all currently active (un-dropped) runs from ``GRAPH <urn:agent-rac/runs-index>``."""
        q = f"""
        SELECT ?rid ?agent ?status ?started ?lastAct ?ttl ?maxSteps ?stepCount ?traceId WHERE {{
          GRAPH <{RUNS_INDEX_GRAPH_IRI}> {{
            ?m a <{_RUN_META_CLASS}> ;
               <{P_RUN_ID}> ?rid ;
               <{P_RUN_AGENT}> ?agent ;
               <{P_RUN_STATUS}> ?status ;
               <{P_RUN_STARTED_AT}> ?started ;
               <{P_RUN_LAST_ACTIVITY_AT}> ?lastAct ;
               <{P_RUN_TTL_SECONDS}> ?ttl ;
               <{P_RUN_MAX_STEPS}> ?maxSteps ;
               <{P_RUN_STEP_COUNT}> ?stepCount .
            OPTIONAL {{ ?m <{P_RUN_TRACE_ID}> ?traceId }}
          }}
        }}
        """
        runs: list[RunMeta] = []
        for row in self._store.query(q):
            ag = _term_val(row["agent"]) or ""
            if agent_id is not None and ag != agent_id:
                continue
            runs.append(
                RunMeta(
                    run_id=_term_val(row["rid"]) or "",
                    agent_id=ag,
                    status=_term_val(row["status"]) or "active",  # type: ignore[arg-type]
                    started_at=datetime.fromisoformat(_term_val(row["started"]) or ""),
                    last_activity_at=datetime.fromisoformat(_term_val(row["lastAct"]) or ""),
                    ttl_seconds=int(_term_val(row["ttl"]) or self._default_ttl_seconds),
                    max_steps=int(_term_val(row["maxSteps"]) or self._default_max_steps),
                    step_count=int(_term_val(row["stepCount"]) or 0),
                    trace_id=_term_val(row["traceId"]),
                )
            )
        return sorted(runs, key=lambda r: r.started_at)

    def set_run_status(self, run_id: str, status: RunStatus) -> RunMeta:
        """Update run status (e.g. ``'awaiting_approval'`` pauses idle TTL expiry)."""
        meta = self.get_run(run_id)
        if meta is None:
            raise RunNotFoundError(f"Run {run_id!r} not found")
        meta.status = status
        meta.last_activity_at = _utcnow()
        self._write_run_meta(meta)
        return meta

    def record_step(
        self,
        run_id: str,
        *,
        agent_id: str,
        action: str,
        resource: str,
        outcome: StepOutcome = "success",
        sensitivity: str | SensitivityLevel | None = None,
        decision_id: str | None = None,
        parent_step_id: str | None = None,
        result_fields: Mapping[str, str] | None = None,
        step_id: str | None = None,
        timestamp: datetime | None = None,
        arguments: Mapping[str, Any] | None = None,
    ) -> ActivityStep:
        """Append a trusted ``ActivityStep`` into ``GRAPH <urn:agent-rac/run/{run_id}>``."""
        rid = validate_run_id(run_id)
        meta = self.get_run(rid)
        if meta is None:
            raise RunNotFoundError(f"Run {rid!r} is not active")
        if meta.step_count >= meta.max_steps:
            raise RunStepLimitExceededError(
                f"Run {rid!r} reached max_steps cap ({meta.max_steps}); refusing further steps"
            )

        norm_act = normalize_action(action).value
        if sensitivity is None:
            from .hierarchy import resource_sensitivity

            sens_str = resource_sensitivity(resource).value
        elif isinstance(sensitivity, SensitivityLevel):
            sens_str = sensitivity.value
        else:
            sens_str = SensitivityLevel(sensitivity).value

        seq = meta.step_count + 1
        sid = validate_run_id(step_id or f"step-{seq}-{uuid.uuid4().hex[:8]}")
        ts = _ensure_utc(timestamp or _utcnow())
        clean_fields = {
            str(k): _clean_text(v, max_len=DEFAULT_MAX_RESULT_VALUE_LEN)
            for k, v in (result_fields or {}).items()
        }

        step = ActivityStep(
            run_id=rid,
            step_id=sid,
            seq=seq,
            agent_id=agent_id,
            action=norm_act,
            resource=resource.strip(),
            sensitivity=sens_str,
            outcome=outcome,
            decision_id=decision_id,
            parent_step_id=parent_step_id,
            timestamp=ts,
            result_fields=clean_fields,
            arguments_json=canonical_arguments(arguments) if arguments is not None else None,
        )

        rg_node = pyoxigraph.NamedNode(run_graph_iri(rid))
        s_node = pyoxigraph.NamedNode(_step_iri(rid, sid))
        quads = [
            pyoxigraph.Quad(
                s_node,
                pyoxigraph.NamedNode(_RDF_TYPE),
                pyoxigraph.NamedNode(_ACTIVITY_STEP_CLASS),
                rg_node,
            ),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_RUN_ID), _lit(rid), rg_node),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_STEP_ID), _lit(sid), rg_node),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_SEQ), _int_lit(seq), rg_node),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_AGENT), _lit(agent_id), rg_node),
            *(
                [
                    pyoxigraph.Quad(
                        s_node,
                        pyoxigraph.NamedNode(P_ACT_AGENT_NODE),
                        pyoxigraph.NamedNode(f"{_BASE}/agent/{agent_id.removeprefix('agent:')}"),
                        rg_node,
                    )
                ]
                if agent_id.startswith("agent:")
                else []
            ),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_ACTION), _lit(norm_act), rg_node),
            pyoxigraph.Quad(
                s_node, pyoxigraph.NamedNode(P_ACT_RESOURCE), _lit(step.resource), rg_node
            ),
            pyoxigraph.Quad(
                s_node, pyoxigraph.NamedNode(P_ACT_SENSITIVITY), _lit(sens_str), rg_node
            ),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_OUTCOME), _lit(outcome), rg_node),
            pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_TIMESTAMP), _dt_lit(ts), rg_node),
        ]
        if decision_id:
            quads.append(
                pyoxigraph.Quad(
                    s_node, pyoxigraph.NamedNode(P_ACT_DECISION_ID), _lit(decision_id), rg_node
                )
            )
        if step.arguments_json is not None:
            quads.append(
                pyoxigraph.Quad(
                    s_node,
                    pyoxigraph.NamedNode(P_ACT_ARGUMENTS),
                    _lit(step.arguments_json),
                    rg_node,
                )
            )
        if parent_step_id:
            quads.append(
                pyoxigraph.Quad(
                    s_node,
                    pyoxigraph.NamedNode(P_ACT_PARENT_STEP_ID),
                    _lit(parent_step_id),
                    rg_node,
                )
            )
        for idx, (rk, rv) in enumerate(clean_fields.items()):
            rf_node = pyoxigraph.NamedNode(f"{_step_iri(rid, sid)}/res/{idx}")
            quads.append(
                pyoxigraph.Quad(s_node, pyoxigraph.NamedNode(P_ACT_RESULT_FIELD), rf_node, rg_node)
            )
            quads.append(
                pyoxigraph.Quad(
                    rf_node,
                    pyoxigraph.NamedNode(_RDF_TYPE),
                    pyoxigraph.NamedNode(_RESULT_FIELD_CLASS),
                    rg_node,
                )
            )
            quads.append(
                pyoxigraph.Quad(rf_node, pyoxigraph.NamedNode(P_ACT_RES_KEY), _lit(rk), rg_node)
            )
            quads.append(
                pyoxigraph.Quad(rf_node, pyoxigraph.NamedNode(P_ACT_RES_VALUE), _lit(rv), rg_node)
            )

        from .shapes import validate_activity_quads

        validate_activity_quads(
            [q for q in quads if q.subject == s_node],
            kind="step",
            operation="record_step",
            error_log=getattr(self._graph, "error_log", None) if hasattr(self, "_graph") else None,
        )
        for q in quads:
            self._store.add(q)

        meta.step_count = seq
        meta.last_activity_at = ts
        if meta.status == "awaiting_approval" and outcome in ("success", "error"):
            meta.status = "active"
        self._write_run_meta(meta)
        return step

    def get_run_steps(self, run_id: str) -> list[ActivityStep]:
        """Return all ``ActivityStep``s in ``GRAPH <urn:agent-rac/run/{run_id}>``, ordered by ``seq``."""
        rg_iri = run_graph_iri(run_id)
        q = f"""
        SELECT ?step ?stepId ?seq ?agent ?action ?resource ?sens ?outcome ?decId ?parentId ?ts ?rk ?rv ?appBy ?appAt ?appDec ?appCons ?mGid ?args ?appSig ?appKey
        WHERE {{
          GRAPH <{rg_iri}> {{
            ?step a <{_ACTIVITY_STEP_CLASS}> ;
                  <{P_ACT_STEP_ID}> ?stepId ;
                  <{P_ACT_SEQ}> ?seq ;
                  <{P_ACT_AGENT}> ?agent ;
                  <{P_ACT_ACTION}> ?action ;
                  <{P_ACT_RESOURCE}> ?resource ;
                  <{P_ACT_SENSITIVITY}> ?sens ;
                  <{P_ACT_OUTCOME}> ?outcome ;
                  <{P_ACT_TIMESTAMP}> ?ts .
            OPTIONAL {{ ?step <{P_ACT_DECISION_ID}> ?decId }}
            OPTIONAL {{ ?step <{P_ACT_PARENT_STEP_ID}> ?parentId }}
            OPTIONAL {{ ?step <{P_ACT_APPROVED_BY}> ?appBy }}
            OPTIONAL {{ ?step <{P_ACT_APPROVED_AT}> ?appAt }}
            OPTIONAL {{ ?step <{P_ACT_APPROVAL_DECISION}> ?appDec }}
            OPTIONAL {{ ?step <{P_ACT_APPROVAL_CONSUMED_AT}> ?appCons }}
            OPTIONAL {{ ?step <{P_ACT_MATCHED_GRANT_ID}> ?mGid }}
            OPTIONAL {{ ?step <{P_ACT_ARGUMENTS}> ?args }}
            OPTIONAL {{ ?step <{P_ACT_APPROVAL_SIGNATURE}> ?appSig }}
            OPTIONAL {{ ?step <{P_ACT_APPROVAL_KEY_ID}> ?appKey }}
            OPTIONAL {{
              ?step <{P_ACT_RESULT_FIELD}> ?rf .
              ?rf <{P_ACT_RES_KEY}> ?rk ;
                  <{P_ACT_RES_VALUE}> ?rv .
            }}
          }}
        }}
        """
        by_step: dict[str, dict[str, Any]] = {}
        for row in self._store.query(q):
            sid = _term_val(row["stepId"]) or ""
            entry = by_step.get(sid)
            if entry is None:
                app_at_s = _term_val(row["appAt"])
                app_cons_s = _term_val(row["appCons"])
                entry = {
                    "run_id": run_id,
                    "step_id": sid,
                    "seq": int(_term_val(row["seq"]) or 0),
                    "agent_id": _term_val(row["agent"]) or "",
                    "action": _term_val(row["action"]) or "",
                    "resource": _term_val(row["resource"]) or "",
                    "sensitivity": _term_val(row["sens"]) or SensitivityLevel.INTERNAL.value,
                    "outcome": _term_val(row["outcome"]) or "success",
                    "decision_id": _term_val(row["decId"]),
                    "parent_step_id": _term_val(row["parentId"]),
                    "timestamp": datetime.fromisoformat(_term_val(row["ts"]) or ""),
                    "result_fields": {},
                    "approved_by": _term_val(row["appBy"]),
                    "approved_at": datetime.fromisoformat(app_at_s) if app_at_s else None,
                    "approval_decision": _term_val(row["appDec"]),
                    "approval_consumed_at": datetime.fromisoformat(app_cons_s) if app_cons_s else None,
                    "matched_grant_id": _term_val(row["mGid"]),
                    "arguments_json": _term_val(row["args"]),
                    "approval_signature": _term_val(row["appSig"]),
                    "approval_key_id": _term_val(row["appKey"]),
                }
                by_step[sid] = entry
            rk = _term_val(row["rk"])
            rv = _term_val(row["rv"])
            if rk is not None and rv is not None:
                entry["result_fields"][rk] = rv
        return [
            ActivityStep.model_validate(item)
            for item in sorted(by_step.values(), key=lambda x: x["seq"])
        ]

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        """Return all unresolved ``approval_required`` runtime steps across active runs."""
        pending: list[dict[str, Any]] = []
        for meta in self.list_active_runs():
            for step in self.get_run_steps(meta.run_id):
                if step.outcome == "approval_required" and step.approval_decision is None:
                    pending.append(
                        {
                            "run_id": meta.run_id,
                            "run_status": meta.status,
                            "step_id": step.step_id,
                            "seq": step.seq,
                            "agent_id": step.agent_id,
                            "action": step.action,
                            "resource": step.resource,
                            "sensitivity": step.sensitivity,
                            "decision_id": step.decision_id,
                            "matched_grant_id": step.matched_grant_id,
                            "timestamp": step.timestamp.isoformat(),
                            "arguments": _arguments_for_display(step),
                            "request_digest": _request_digest(step),
                        }
                    )
        pending.sort(key=lambda x: x["timestamp"], reverse=True)
        return pending

    def resolve_step_approval(
        self,
        run_id: str,
        step_id: str,
        *,
        decision: Literal["approved", "denied"],
        approver_id: str,
        at: datetime | None = None,
        signer: Any = None,
        request_digest: str | None = None,
    ) -> ActivityStep:
        """Record human approval or denial for a paused runtime step in the run activity graph.

        When the graph requires signed approvals, an approval needs *signer*. The signature
        covers the run, step, agent, action, resource and exact arguments. It also needs
        *request_digest*, from the request the person was shown (``list_pending_approvals``):
        if the stored request has changed since, nothing is signed.
        """
        from .invariants import _is_valid_human_approver

        if not approver_id or not _is_valid_human_approver(str(approver_id)):
            raise ValueError(f"Runtime approvals require a valid human: approver_id (got {approver_id!r})")
        rid = validate_run_id(run_id)
        sid = validate_run_id(step_id)
        with self._approval_lock:
            steps = self.get_run_steps(rid)
            target = next((s for s in steps if s.step_id == sid), None)
            if target is None:
                raise LookupError(f"Step {sid!r} not found in run {rid!r}")
            if target.outcome != "approval_required":
                raise ValueError(f"Step {sid!r} is not awaiting approval (outcome={target.outcome!r})")
            if target.approval_decision is not None:
                raise ValueError(f"Step {sid!r} was already resolved as {target.approval_decision!r}")

            ts = _ensure_utc(at or _utcnow())
            signature: str | None = None
            if decision == "approved":
                if request_digest is not None and request_digest != _request_digest(target):
                    msg = "The request changed after it was shown. Review it again."
                    raise ValueError(msg)
                if self._signature_policy()[0] and signer is not None and request_digest is None:
                    msg = "A signed approval needs the request_digest of the request that was shown"
                    raise ValueError(msg)
                if signer is not None:
                    signature = signer.sign(self._approval_payload(target, approver_id, ts))
                elif self._signature_policy()[0]:
                    msg = "Signed approvals are required: approving a runtime request needs a signer"
                    raise ValueError(msg)
            rg_node = pyoxigraph.NamedNode(run_graph_iri(rid))
            t_node = pyoxigraph.NamedNode(_step_iri(rid, sid))
            for q in (
                pyoxigraph.Quad(t_node, pyoxigraph.NamedNode(P_ACT_APPROVAL_DECISION), _lit(decision), rg_node),
                pyoxigraph.Quad(t_node, pyoxigraph.NamedNode(P_ACT_APPROVED_BY), _lit(approver_id), rg_node),
                pyoxigraph.Quad(t_node, pyoxigraph.NamedNode(P_ACT_APPROVED_AT), _dt_lit(ts), rg_node),
            ):
                self._store.add(q)
            if signature is not None:
                for pred, value in (
                    (P_ACT_APPROVAL_SIGNATURE, signature),
                    (P_ACT_APPROVAL_KEY_ID, signer.key_id),
                ):
                    self._store.add(
                        pyoxigraph.Quad(t_node, pyoxigraph.NamedNode(pred), _lit(value), rg_node)
                    )

            # Append an explicit chronological resolution step in the run activity graph
            res_step = self.record_step(
                rid,
                agent_id=target.agent_id,
                action=target.action,
                resource=target.resource,
                outcome="approved" if decision == "approved" else "denied",
                sensitivity=target.sensitivity,
                decision_id=target.decision_id,
                parent_step_id=sid,
                timestamp=ts,
            )
            r_node = pyoxigraph.NamedNode(_step_iri(rid, res_step.step_id))
            for q in (
                pyoxigraph.Quad(r_node, pyoxigraph.NamedNode(P_ACT_APPROVED_BY), _lit(approver_id), rg_node),
                pyoxigraph.Quad(r_node, pyoxigraph.NamedNode(P_ACT_APPROVED_AT), _dt_lit(ts), rg_node),
                pyoxigraph.Quad(r_node, pyoxigraph.NamedNode(P_ACT_APPROVAL_DECISION), _lit(decision), rg_node),
            ):
                self._store.add(q)

            # Resume run if no other pending approval steps remain in this run
            still_waiting = any(
                s.step_id != sid and s.outcome == "approval_required" and s.approval_decision is None
                for s in steps
            )
            if not still_waiting:
                self.set_run_status(rid, "active")

            res_step.approved_by = approver_id
            res_step.approved_at = ts
            res_step.approval_decision = decision
            return res_step

    def has_pending_approval(
        self,
        run_id: str,
        *,
        agent_id: str,
        action: str,
        resource: str,
        arguments: Mapping[str, Any] | None,
    ) -> bool:
        """True if this exact call already waits for a person."""
        wanted = canonical_arguments(arguments) if arguments is not None else None
        if wanted == _ARGUMENTS_NOT_RECORDED:
            return False
        return any(
            s.outcome == "approval_required"
            and s.approval_decision is None
            and s.agent_id == agent_id
            and s.action == normalize_action(action).value
            and s.resource == resource
            and s.arguments_json == wanted
            for s in self.get_run_steps(run_id)
        )

    def _mark_consumed(self, step: ActivityStep, at: datetime) -> None:
        self._store.add(
            pyoxigraph.Quad(
                pyoxigraph.NamedNode(_step_iri(step.run_id, step.step_id)),
                pyoxigraph.NamedNode(P_ACT_APPROVAL_CONSUMED_AT),
                _dt_lit(at),
                pyoxigraph.NamedNode(run_graph_iri(step.run_id)),
            )
        )
        step.approval_consumed_at = at

    def _release_claim(self, step: ActivityStep) -> None:
        with self._approval_lock:
            self._used_approvals.discard((step.run_id, step.step_id))

    def _signature_policy(self) -> tuple[bool, dict[str, Any]]:
        if self._permission_graph is None:
            return False, {}
        require, keys, _ttl = self._permission_graph._resolve_signature_policy()
        return require, keys

    def _approval_payload(self, step: ActivityStep, approver_id: str, at: datetime) -> bytes:
        from .signing import canonical_runtime_approval_payload

        graph = self._permission_graph
        return canonical_runtime_approval_payload(
            store_id=graph.store_id if graph is not None else "",
            run_id=step.run_id,
            step_id=step.step_id,
            agent_id=step.agent_id,
            action=step.action,
            resource=step.resource,
            arguments_json=step.arguments_json or "",
            approved_by=approver_id,
            approved_at=at,
        )

    def _approval_is_authentic(self, step: ActivityStep) -> bool:
        """Check the signature and age of an approval when signatures are required."""
        require, keys = self._signature_policy()
        if not require:
            return True
        if step.approved_by is None or step.approved_at is None or step.arguments_json is None:
            return False
        # The real clock, never a caller-supplied time.
        age = (_utcnow() - _ensure_utc(step.approved_at)).total_seconds()
        if not -60 <= age <= ONE_TIME_APPROVAL_TTL_SECONDS:
            return False
        from .signing import verify_approval_signature

        return verify_approval_signature(
            self._approval_payload(step, step.approved_by, step.approved_at),
            step.approval_signature,
            trusted_keys=keys,
            key_id=step.approval_key_id,
        )

    def consume_one_time_approval(
        self,
        run_id: str,
        *,
        agent_id: str,
        action: str,
        resource: str,
        arguments: dict[str, Any] | None = None,
        at: datetime | None = None,
    ) -> ActivityStep | None:
        """Atomically consume a matching unconsumed one-time human approval in *run_id*.

        H-9: Serialized with ``_approval_lock`` to prevent concurrent TOCTOU replay,
        and binds runtime ``arguments`` against the arguments approved by the human.
        """
        rid = validate_run_id(run_id)
        norm_act = normalize_action(action).value
        norm_agent = agent_id.lower()
        req_args = {str(k): str(v) for k, v in (arguments or {}).items()}
        tx = _APPROVALS.get()
        args_text = "" if arguments is None else canonical_arguments(arguments)
        claim = (str(id(self)), rid, norm_agent, norm_act, resource, args_text)
        if tx is not None and claim in tx.claims:
            return tx.claims[claim][1]
        with self._approval_lock:
            steps = self.get_run_steps(rid)
            for step in steps:
                if (
                    step.outcome == "approval_required"
                    and step.approval_decision == "approved"
                    and step.approval_consumed_at is None
                    and step.agent_id.lower() == norm_agent
                    and step.action == norm_act
                    and step.resource == resource
                ):
                    if step.arguments_json is not None:
                        if arguments is None or step.arguments_json != canonical_arguments(arguments):
                            continue
                        if step.arguments_json == _ARGUMENTS_NOT_RECORDED:
                            continue
                    else:
                        approved_args = {
                            str(k): str(v) for k, v in (step.result_fields or {}).items()
                        }
                        if approved_args != req_args:
                            continue
                    # The store's own "consumed" mark can be deleted by whoever can write to it.
                    if (rid, step.step_id) in self._used_approvals:
                        continue
                    if not self._approval_is_authentic(step):
                        continue
                    self._used_approvals.add((rid, step.step_id))
                    ts = _ensure_utc(at or _utcnow())
                    if tx is None:
                        self._mark_consumed(step, ts)
                    else:
                        tx.claims[claim] = (self, step, ts)
                    return step
            return None

    def end_run(
        self,
        run_id: str,
        *,
        archive_path: str | Path | None = None,
        end_reason: Literal["completed", "swept", "manual"] = "completed",
    ) -> ArchivedRun:
        """Archive the run to hash-chained JSONL (if configured) and ``DROP GRAPH`` it from Oxigraph."""
        rid = validate_run_id(run_id)
        meta = self.get_run(rid)
        if meta is None:
            raise RunNotFoundError(f"Run {rid!r} is not active")
        steps = self.get_run_steps(rid)
        archived = ArchivedRun(
            run_id=rid,
            agent_id=meta.agent_id,
            trace_id=meta.trace_id,
            started_at=meta.started_at,
            ended_at=_utcnow(),
            end_reason=end_reason,
            steps=steps,
        )
        target_archive = archive_path if archive_path is not None else self._archive_path
        if target_archive is not None:
            archived = append_archived_run(target_archive, archived)

        rg_iri = run_graph_iri(rid)
        m_iri = _run_meta_iri(rid)
        self._store.update(f"DROP SILENT GRAPH <{rg_iri}>")
        self._store.update(
            f"DELETE WHERE {{ GRAPH <{RUNS_INDEX_GRAPH_IRI}> {{ <{m_iri}> ?p ?o }} }}"
        )
        return archived

    def sweep_expired_runs(
        self,
        *,
        now: datetime | None = None,
        archive_path: str | Path | None = None,
    ) -> list[ArchivedRun]:
        """Explicitly archive and drop all expired active runs (never touches ``awaiting_approval``)."""
        t = _ensure_utc(now or _utcnow())
        swept: list[ArchivedRun] = []
        for meta in self.list_active_runs():
            if meta.is_expired(t):
                swept.append(
                    self.end_run(
                        meta.run_id,
                        archive_path=archive_path,
                        end_reason="swept",
                    )
                )
        return swept


# ── On-Demand In-Memory Re-hydration for Time-Travel / What-If Simulation ──


def rehydrate_archived_run(
    archived: ArchivedRun,
    source_graph: PermissionGraph,
) -> PermissionGraph:
    """Create an isolated in-memory ``PermissionGraph`` containing a copy of
    *source_graph*'s permissions plus *archived* re-hydrated as an active run graph.

    Never mutates *source_graph*. Ideal for time-travel / what-if policy simulation.
    """
    from .graph import PermissionGraph

    sim_store = pyoxigraph.Store()
    for q in source_graph.store.quads_for_pattern(
        None, None, None, pyoxigraph.NamedNode(GRAPH_IRI)
    ):
        sim_store.add(q)

    sim_graph = PermissionGraph(store=sim_store, decision_log=source_graph.decision_log)
    sim_graph.activity.start_run(
        archived.agent_id,
        run_id=archived.run_id,
        trace_id=archived.trace_id,
        max_steps=max(len(archived.steps) + 10, DEFAULT_MAX_STEPS_PER_RUN),
    )
    for step in sorted(archived.steps, key=lambda s: s.seq):
        sim_graph.activity.record_step(
            archived.run_id,
            agent_id=step.agent_id,
            action=step.action,
            resource=step.resource,
            outcome=step.outcome,
            sensitivity=step.sensitivity,
            decision_id=step.decision_id,
            parent_step_id=step.parent_step_id,
            result_fields=step.result_fields,
            step_id=step.step_id,
            timestamp=step.timestamp,
        )
    return sim_graph


__all__ = [
    "ARCHIVE_GENESIS_HASH",
    "DEFAULT_MAX_RESULT_FIELDS",
    "DEFAULT_MAX_RESULT_VALUE_LEN",
    "DEFAULT_MAX_STEPS_PER_RUN",
    "DEFAULT_RUN_TTL_SECONDS",
    "ENV_RUN_ARCHIVE_PATH",
    "MAX_STEP_CONDITIONS_PER_GRANT",
    "P_STEP_CONDITION",
    "RUNS_INDEX_GRAPH_IRI",
    "ActivityStep",
    "ArchivedRun",
    "ResultExtractor",
    "RunActivityStore",
    "RunMeta",
    "RunNotFoundError",
    "RunStatus",
    "RunStepLimitExceededError",
    "StepCondition",
    "StepConditionKind",
    "StepOutcome",
    "append_archived_run",
    "bind_run_context",
    "canonical_step_conditions_json",
    "coerce_step_conditions",
    "current_run_id",
    "current_step_id",
    "evaluate_step_conditions_sparql",
    "extract_result_fields",
    "forbids_prior_step",
    "hydrate_step_conditions",
    "read_archived_runs",
    "rehydrate_archived_run",
    "requires_step",
    "result_binding",
    "run_graph_iri",
    "step_condition_quads",
    "validate_run_id",
    "verify_run_archive",
]
