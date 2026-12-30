"""Always-on decision records and the audit log they are written to.

Every access evaluation produces one ``DecisionRecord``. The record says what was
decided, which subject decided it, and why: a whole-request stop code in ``rule``, or
one entry per candidate grant in ``candidates``. Records go only to the audit log.
Agents receive the ``decision_id`` and nothing else.

The log is hash-chained JSONL, the same format as ``JsonlAuditSink`` so
``verify_jsonl_audit_log`` checks both. It is never written into the permission graph.

Failure handling (approved design):

1. The log is written first. If that fails, access keeps working: the record goes to a
   backup spool file, also hash-chained, and an alert is raised on first spool use.
2. Every later write first tries to replay the spool into the log. Once the log works
   again the spool is verified, copied over in order, and removed.
3. If the spool cannot be written either, ``DecisionLogUnavailableError`` is raised and
   the log halts: every later write raises the same error until ``resume()`` is called.
   No decision is ever made without a record somewhere.
4. The spool has no size cap.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
import warnings
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

ENV_DECISION_LOG_PATH = "AGENT_RAC_DECISION_LOG_PATH"
ENV_DECISION_SPOOL_PATH = "AGENT_RAC_DECISION_SPOOL_PATH"
ENV_DECISION_LOG_HMAC_KEY = "AGENT_RAC_DECISION_LOG_HMAC_KEY"

GENESIS_HASH = "0" * 64
RECORD_VERSION = 1

Decision = Literal["allow", "approval_required", "deny"]
DecidedBy = Literal["agent", "user", "user_fallback_can", "input_rejected"]

# ── Reason codes ───────────────────────────────────────────────────────────
# Whole-request stops (``rule``). When one is set, ``candidates`` is empty.
RULE_INVALID_RESOURCE = "INVALID_RESOURCE"  # R1
RULE_INVALID_SUBJECT_CHARS = "INVALID_SUBJECT_CHARS"  # R2
RULE_INVALID_SUBJECT = "INVALID_SUBJECT"  # R3
RULE_CONTROL_PLANE_PROTECTED = "CONTROL_PLANE_PROTECTED"  # R4
RULE_PERMISSION_SYSTEM_PROTECTED = "PERMISSION_SYSTEM_PROTECTED"  # agents: no action at all
RULE_NO_TRUSTED_KEYS = "NO_TRUSTED_KEYS"  # R5
RULE_REVOCATION_LIST_UNVERIFIED = "REVOCATION_LIST_UNVERIFIED"  # R6
RULE_GRANT_TAMPERED = "GRANT_TAMPERED"  # R7
RULE_INPUT_REJECTED = "INPUT_REJECTED"  # malformed input raised inside evaluation
RULE_RUNTIME_INVARIANT_VIOLATION = "RUNTIME_INVARIANT_VIOLATION"  # R8
RULE_LINKED_RESOURCE = "LINKED_RESOURCE"  # a tool argument names a resource that is not granted

RULE_CODES = (
    RULE_INVALID_RESOURCE,
    RULE_INVALID_SUBJECT_CHARS,
    RULE_INVALID_SUBJECT,
    RULE_CONTROL_PLANE_PROTECTED,
    RULE_PERMISSION_SYSTEM_PROTECTED,
    RULE_NO_TRUSTED_KEYS,
    RULE_REVOCATION_LIST_UNVERIFIED,
    RULE_GRANT_TAMPERED,
    RULE_INPUT_REJECTED,
    RULE_RUNTIME_INVARIANT_VIOLATION,
    RULE_LINKED_RESOURCE,
)

# Per-grant refusals (``candidates[].code``).
CAND_SUBJECT_MISMATCH = "SUBJECT_MISMATCH"  # G1
CAND_REVOKED = "REVOKED"  # G2
CAND_OUTSIDE_WINDOW = "OUTSIDE_WINDOW"  # G3
CAND_SIGNATURE_INVALID = "SIGNATURE_INVALID"  # G4
CAND_TTL_EXCEEDED = "TTL_EXCEEDED"  # G5
CAND_RESOURCE_NO_MATCH = "RESOURCE_NO_MATCH"  # G6
CAND_INHERIT_REFUSED = "INHERIT_REFUSED"  # G7
CAND_ACTION_TOO_LOW = "ACTION_TOO_LOW"  # G8
CAND_RUN_CONTEXT_REQUIRED = "RUN_CONTEXT_REQUIRED"  # G9
CAND_STEP_PREREQUISITE_MISSING = "STEP_PREREQUISITE_MISSING"  # G10
CAND_TAINT_VIOLATION = "TAINT_VIOLATION"  # G11
CAND_RESULT_BINDING_FAILED = "RESULT_BINDING_FAILED"  # G12
CAND_NO_GRANTS = "NO_GRANTS"  # the subject holds no candidate grant at all
CAND_MATCHED = "MATCHED"  # the grant matched (allow or approval_required)

CANDIDATE_CODES = (
    CAND_SUBJECT_MISMATCH,
    CAND_REVOKED,
    CAND_OUTSIDE_WINDOW,
    CAND_SIGNATURE_INVALID,
    CAND_TTL_EXCEEDED,
    CAND_RESOURCE_NO_MATCH,
    CAND_INHERIT_REFUSED,
    CAND_ACTION_TOO_LOW,
    CAND_RUN_CONTEXT_REQUIRED,
    CAND_STEP_PREREQUISITE_MISSING,
    CAND_TAINT_VIOLATION,
    CAND_RESULT_BINDING_FAILED,
    CAND_NO_GRANTS,
)

# Proposal outcomes (``ProposalRecord.code``).
PROPOSAL_CREATED = "CREATED"
PROPOSAL_EXISTING = "EXISTING"
PROPOSAL_AUTO_PROPOSE_OFF = "AUTO_PROPOSE_OFF"
PROPOSAL_UNSUPPORTED = "GRAPH_CANNOT_PROPOSE"
PROPOSAL_INVALID_RESOURCE = "INVALID_RESOURCE"
PROPOSAL_WILDCARD = "WILDCARD_RESOURCE"
PROPOSAL_INSTANCE_CAP = "INSTANCE_CAP"
PROPOSAL_LIST_FAILED = "LIST_GRANTS_FAILED"
PROPOSAL_STORE_REFUSED = "STORE_REFUSED"
PROPOSAL_PARSE_ERROR = "ARGUMENT_PARSE_ERROR"


def new_decision_id() -> str:
    return f"dec_{secrets.token_hex(12)}"


class CandidateOutcome(BaseModel):
    """What happened to one candidate grant during evaluation."""

    grant_id: str | None = None
    grant_resource: str | None = None
    code: str
    detail: str | None = None
    execution_mode: str | None = None


class SubjectDecision(BaseModel):
    """The evaluation of one subject (the agent, or the user it acts for)."""

    subject: str
    decision: Decision
    rule: str | None = None
    rule_detail: str | None = None
    candidates: list[CandidateOutcome] = Field(default_factory=list)
    matched_grants: list[str] = Field(default_factory=list)


class DecisionRecord(BaseModel):
    """One access decision, with every reason that produced it."""

    record_version: int = RECORD_VERSION
    record_type: Literal["decision"] = "decision"
    decision_id: str = Field(default_factory=new_decision_id)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    evaluated_at: datetime | None = None
    agent_id: str | None = None
    on_behalf_of: str | None = None
    run_id: str | None = None
    action: str | None = None
    resource: str | None = None
    decision: Decision
    decided_by: DecidedBy
    rule: str | None = None
    rule_detail: str | None = None
    candidates: list[CandidateOutcome] = Field(default_factory=list)
    matched_grants: list[str] = Field(default_factory=list)
    subjects: list[SubjectDecision] = Field(default_factory=list)
    policy: dict[str, Any] = Field(default_factory=dict)

    @property
    def codes(self) -> list[str]:
        """Every refusal code in this record (rule first, then per-grant codes)."""
        out: list[str] = []
        if self.rule:
            out.append(self.rule)
        out.extend(c.code for c in self.candidates if c.code != CAND_MATCHED)
        return out


class ProposalRecord(BaseModel):
    """What the proxy did about proposing a grant after a refusal."""

    record_version: int = RECORD_VERSION
    record_type: Literal["proposal"] = "proposal"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    decision_id: str | None = None
    agent_id: str | None = None
    action: str | None = None
    resource: str | None = None
    status: Literal["created", "existing", "skipped"]
    code: str
    grant_id: str | None = None
    detail: str | None = None


class LogAlertRecord(BaseModel):
    """Written to the main log about the log itself (spool used, spool replayed, tampering)."""

    record_version: int = RECORD_VERSION
    record_type: Literal["log_alert"] = "log_alert"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    code: str
    detail: str | None = None
    count: int | None = None


# ── Errors and warnings ────────────────────────────────────────────────────


class DecisionLogUnavailableError(RuntimeError):
    """Neither the decision log nor its backup spool can be written. The system must stop.

    Deliberately not a ``ValueError``/``PermissionError`` so evaluators and proxies that
    turn ordinary errors into ``deny`` do not swallow it.
    """


class DecisionLogSpoolWarning(RuntimeWarning):
    """Raised (as a warning) the first time records go to the backup spool."""


# ── Hash chain ─────────────────────────────────────────────────────────────


def _chain_hash(prev_hash: str, payload: dict[str, Any], key: bytes | None) -> str:
    canonical = json.dumps(
        {"prev_hash": prev_hash, "event": payload}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    if key is not None:
        return _hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


def _tail_hash(path: Path) -> str:
    if not path.is_file():
        return GENESIS_HASH
    last = ""
    with path.open("r", encoding="utf-8") as fh:
        for raw in fh:
            if raw.strip():
                last = raw.strip()
    if not last:
        return GENESIS_HASH
    try:
        obj = json.loads(last)
    except json.JSONDecodeError:
        return GENESIS_HASH
    h = obj.get("entry_hash") if isinstance(obj, dict) else None
    return h if isinstance(h, str) else GENESIS_HASH


def read_chain(path: str | Path, *, hmac_key: bytes | None = None) -> tuple[bool, list[dict[str, Any]], str | None]:
    """Read and verify a hash-chained JSONL file. Returns ``(ok, payloads, error)``."""
    p = Path(path)
    payloads: list[dict[str, Any]] = []
    if not p.is_file():
        return True, payloads, None
    expected_prev = GENESIS_HASH
    with p.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError as exc:
                return False, payloads, f"line {lineno}: invalid JSON ({exc})"
            if not isinstance(rec, dict):
                return False, payloads, f"line {lineno}: not an object"
            prev, entry = rec.get("prev_hash"), rec.get("entry_hash")
            if not isinstance(prev, str) or not isinstance(entry, str):
                return False, payloads, f"line {lineno}: missing hash-chain fields"
            if not _hmac.compare_digest(prev, expected_prev):
                return False, payloads, f"line {lineno}: chain break"
            payload = {k: v for k, v in rec.items() if k not in ("prev_hash", "entry_hash")}
            if not _hmac.compare_digest(entry, _chain_hash(prev, payload, hmac_key)):
                return False, payloads, f"line {lineno}: entry_hash mismatch"
            expected_prev = entry
            payloads.append(payload)
    return True, payloads, None


def _safe(value: Any) -> Any:
    """Make any value JSON- and UTF-8-safe (lone surrogates become escapes)."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {_safe(k): _safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe(v) for v in value]
    return value


def _to_payload(record: BaseModel | dict[str, Any]) -> dict[str, Any]:
    raw = record.model_dump(mode="json") if isinstance(record, BaseModel) else dict(record)
    return _safe(raw)


class _ChainedFile:
    """Append-only hash-chained JSONL file. Not thread-safe; the owner holds the lock."""

    def __init__(self, path: Path, key: bytes | None) -> None:
        self.path = path
        self._key = key
        self._last_hash: str | None = None

    def append(self, payloads: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self._last_hash is None or not self.path.exists():
            self._last_hash = _tail_hash(self.path)
        prev = self._last_hash
        lines = []
        for payload in payloads:
            entry = _chain_hash(prev, payload, self._key)
            lines.append(
                json.dumps({**payload, "prev_hash": prev, "entry_hash": entry}, separators=(",", ":"))
                + "\n"
            )
            prev = entry
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write("".join(lines))
            fh.flush()
            os.fsync(fh.fileno())
        self._last_hash = prev

    def reset(self) -> None:
        self._last_hash = None


# ── The log ────────────────────────────────────────────────────────────────


def default_log_path() -> Path:
    env = (os.getenv(ENV_DECISION_LOG_PATH) or "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".agent_rac" / "decisions.jsonl"


def default_spool_path(log_path: Path) -> Path:
    env = (os.getenv(ENV_DECISION_SPOOL_PATH) or "").strip()
    if env:
        return Path(env).expanduser()
    tag = hashlib.sha256(str(log_path.resolve()).encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / "agent_rac" / f"decisions-{tag}.spool.jsonl"


class DecisionLog:
    """Always-on hash-chained decision log with a backup spool and automatic replay."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        spool_path: str | Path | None = None,
        hmac_key: str | bytes | None = None,
        on_alert: Callable[[str, str], Any] | None = None,
        replay_interval_s: float = 5.0,
    ) -> None:
        self.path = Path(path).expanduser() if path is not None else default_log_path()
        self.spool_path = (
            Path(spool_path).expanduser() if spool_path is not None else default_spool_path(self.path)
        )
        if hmac_key is None:
            env_key = os.getenv(ENV_DECISION_LOG_HMAC_KEY)
            hmac_key = env_key if env_key else None
        self._key = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
        self._main = _ChainedFile(self.path, self._key)
        self._spool = _ChainedFile(self.spool_path, self._key)
        self._lock = threading.RLock()
        self._on_alert = on_alert
        self._spool_alerted = False
        self.halted = False
        self.halt_reason: str | None = None
        # While the log is down, retry it at most this often (each retry re-reads the spool).
        self.replay_interval_s = replay_interval_s
        self._next_replay_at = 0.0

    # Public API -------------------------------------------------------------

    def write(self, record: BaseModel | dict[str, Any]) -> None:
        """Write one record. Raises ``DecisionLogUnavailableError`` if nothing can be written."""
        payload = _to_payload(record)
        with self._lock:
            if self.halted:
                raise DecisionLogUnavailableError(
                    f"Decision log halted: {self.halt_reason}. Call resume() after fixing it."
                )
            if self.spool_pending() and time.monotonic() >= self._next_replay_at:
                self._try_replay()
            if not self.spool_pending():
                try:
                    self._main.append([payload])
                    return
                except OSError as exc:
                    self._main.reset()
                    main_error = exc
                    self._next_replay_at = time.monotonic() + self.replay_interval_s
            else:
                main_error = None
            try:
                self._spool.append([payload])
            except OSError as exc:
                self._spool.reset()
                self.halted = True
                self.halt_reason = (
                    f"log write failed ({main_error}) and spool write failed ({exc})"
                    if main_error is not None
                    else f"spool write failed ({exc})"
                )
                self._alert("DECISION_LOG_HALTED", self.halt_reason, level=logging.CRITICAL)
                raise DecisionLogUnavailableError(self.halt_reason) from exc
            if not self._spool_alerted:
                self._spool_alerted = True
                self._alert(
                    "SPOOL_IN_USE",
                    f"Decision log {self.path} unavailable ({main_error}); "
                    f"writing records to backup spool {self.spool_path}",
                    level=logging.ERROR,
                )

    def spool_pending(self) -> bool:
        try:
            return self.spool_path.is_file() and self.spool_path.stat().st_size > 0
        except OSError:
            return False

    def replay(self) -> int:
        """Try to move spooled records into the log now. Returns the number moved."""
        with self._lock:
            return self._try_replay()

    def resume(self) -> None:
        """Clear a halt after the operator has fixed the log or spool location."""
        with self._lock:
            self.halted = False
            self.halt_reason = None
            self._main.reset()
            self._spool.reset()

    def verify(self) -> tuple[bool, int, str | None]:
        ok, payloads, err = read_chain(self.path, hmac_key=self._key)
        return ok, len(payloads), err

    def records(self) -> list[dict[str, Any]]:
        """All records in the main log (unverified convenience reader)."""
        _, payloads, _ = read_chain(self.path, hmac_key=self._key)
        return payloads

    # Internals --------------------------------------------------------------

    def _alert(self, code: str, detail: str, *, level: int) -> None:
        logger.log(level, "RAC decision log %s: %s", code, detail)
        if code == "SPOOL_IN_USE":
            warnings.warn(detail, DecisionLogSpoolWarning, stacklevel=4)
        if self._on_alert is not None:
            try:
                self._on_alert(code, detail)
            except Exception:
                logger.exception("RAC decision log alert callback failed")

    def _try_replay(self) -> int:
        ok, payloads, err = read_chain(self.spool_path, hmac_key=self._key)
        try:
            if not ok:
                # Tampered or damaged spool: keep it aside for inspection, never drop it silently.
                aside = self.spool_path.with_name(
                    f"{self.spool_path.name}.unverified-{datetime.now(UTC):%Y%m%dT%H%M%S%f}"
                )
                alert = LogAlertRecord(
                    code="SPOOL_VERIFY_FAILED",
                    detail=f"{err}; spool moved to {aside}",
                    count=len(payloads),
                )
                self._main.append([_to_payload(alert)])
                os.replace(self.spool_path, aside)
                self._spool.reset()
                self._alert("SPOOL_VERIFY_FAILED", alert.detail or "", level=logging.CRITICAL)
                return 0
            notice = LogAlertRecord(
                code="SPOOL_REPLAYED",
                detail=f"Replayed {len(payloads)} records from {self.spool_path}",
                count=len(payloads),
            )
            self._main.append([*payloads, _to_payload(notice)])
        except OSError:
            self._main.reset()
            self._next_replay_at = time.monotonic() + self.replay_interval_s
            return 0
        try:
            self.spool_path.unlink()
        except OSError:
            # Records are in the main log now; truncate so they are not replayed twice.
            try:
                self.spool_path.write_text("", encoding="utf-8")
            except OSError:
                logger.critical("RAC decision log: replayed spool %s could not be cleared", self.spool_path)
        self._spool.reset()
        self._spool_alerted = False
        logger.warning("RAC decision log: replayed %d spooled records", len(payloads))
        return len(payloads)


# Plain-language meaning of every code, for people reading a decision.
CODE_DESCRIPTIONS: dict[str, str] = {
    RULE_INVALID_RESOURCE: "The resource name was malformed or tried to escape its folder.",
    RULE_INVALID_SUBJECT_CHARS: "The agent name contained hidden or control characters.",
    RULE_INVALID_SUBJECT: "The agent name was empty or could not be read.",
    RULE_CONTROL_PLANE_PROTECTED: "Agents may never change protected system tables.",
    RULE_PERMISSION_SYSTEM_PROTECTED: "Agents may never touch the permission system itself.",
    RULE_NO_TRUSTED_KEYS: "Signed approvals are required, but no trusted keys are set up.",
    RULE_REVOCATION_LIST_UNVERIFIED: "The list of revoked grants could not be verified.",
    RULE_GRANT_TAMPERED: "One of this agent's grants failed its integrity check.",
    RULE_LINKED_RESOURCE: "The tool call names a table or file this agent may not use.",
    RULE_INPUT_REJECTED: "The request itself was malformed.",
    CAND_SUBJECT_MISMATCH: "This grant belongs to someone else.",
    CAND_REVOKED: "This grant was revoked.",
    CAND_OUTSIDE_WINDOW: "This grant is not active now (expired, not started, or not approved).",
    CAND_SIGNATURE_INVALID: "This grant's approval is unsigned or its signature is wrong.",
    CAND_TTL_EXCEEDED: "This grant runs longer than the allowed maximum.",
    CAND_RESOURCE_NO_MATCH: "This grant is for a different resource.",
    CAND_INHERIT_REFUSED: "This grant is on a parent, and it does not pass down to this item.",
    CAND_ACTION_TOO_LOW: "This grant allows less than the request needs.",
    CAND_NO_GRANTS: "The agent holds no grants that could apply.",
    CAND_MATCHED: "This grant matched.",
}


def search_records(
    log: DecisionLog,
    *,
    decision_id: str | None = None,
    agent_id: str | None = None,
    decision: str | None = None,
    record_type: str | None = None,
) -> list[dict[str, Any]]:
    """Records from the log and any spool not yet replayed, oldest first, filtered."""
    _, main, _ = read_chain(log.path, hmac_key=log._key)
    _, spooled, _ = read_chain(log.spool_path, hmac_key=log._key)
    out: list[dict[str, Any]] = []
    for rec in [*main, *({**r, "_in_spool": True} for r in spooled)]:
        if decision_id is not None and rec.get("decision_id") != decision_id:
            continue
        if agent_id is not None and rec.get("agent_id") != agent_id:
            continue
        if decision is not None and rec.get("decision") != decision:
            continue
        if record_type is not None and rec.get("record_type") != record_type:
            continue
        out.append(rec)
    return out


def explain_text(records: list[dict[str, Any]]) -> str:
    """Render one decision (and its linked proposal records) as plain text for a person."""
    decisions = [r for r in records if r.get("record_type") == "decision"]
    if not decisions:
        return "No decision with that ID was found."
    d = decisions[0]
    lines = [
        f"Decision {d.get('decision_id')}: {str(d.get('decision', '')).upper()}",
        f"  When:     {d.get('timestamp')}",
        f"  Agent:    {d.get('agent_id')}"
        + (f" (acting for {d['on_behalf_of']})" if d.get("on_behalf_of") else ""),
        f"  Request:  {d.get('action')} on {d.get('resource')}",
        f"  Decided by: {d.get('decided_by')}",
    ]
    if d.get("_in_spool"):
        lines.append("  Note: this record is still in the backup file, not yet in the main log.")
    if d.get("rule"):
        code = d["rule"]
        lines.append(f"  Stopped by rule {code}: {CODE_DESCRIPTIONS.get(code, '')}")
        if d.get("rule_detail"):
            lines.append(f"    {d['rule_detail']}")
    cands = d.get("candidates") or []
    if cands:
        lines.append("  Grants checked:")
        for c in cands:
            gid = c.get("grant_id") or "-"
            code = c.get("code", "")
            mode = f" [{c['execution_mode']}]" if c.get("execution_mode") else ""
            lines.append(f"    {code:<20} grant {gid} on {c.get('grant_resource') or '-'}{mode}")
            lines.append(f"      {CODE_DESCRIPTIONS.get(code, '')}")
            if c.get("detail"):
                lines.append(f"      {c['detail']}")
    for p in records:
        if p.get("record_type") == "proposal":
            gid = f" grant {p['grant_id']}" if p.get("grant_id") else ""
            lines.append(f"  Proposal: {p.get('status')} ({p.get('code')}){gid}")
    return "\n".join(lines)


_LOGS: dict[tuple[str, str], DecisionLog] = {}
_LOGS_LOCK = threading.Lock()


def shared_decision_log(
    path: str | Path | None = None, *, spool_path: str | Path | None = None
) -> DecisionLog:
    """One ``DecisionLog`` per (log, spool) path in this process, so the hash chain stays whole."""
    log_path = Path(path).expanduser() if path is not None else default_log_path()
    sp = Path(spool_path).expanduser() if spool_path is not None else default_spool_path(log_path)
    key = (str(log_path.resolve()), str(sp.resolve()))
    with _LOGS_LOCK:
        log = _LOGS.get(key)
        if log is None:
            log = DecisionLog(log_path, spool_path=sp)
            _LOGS[key] = log
        return log


__all__ = [
    "CANDIDATE_CODES",
    "CODE_DESCRIPTIONS",
    "RULE_CODES",
    "CandidateOutcome",
    "DecisionLog",
    "DecisionLogSpoolWarning",
    "DecisionLogUnavailableError",
    "DecisionRecord",
    "LogAlertRecord",
    "ProposalRecord",
    "SubjectDecision",
    "default_log_path",
    "default_spool_path",
    "explain_text",
    "read_chain",
    "search_records",
    "shared_decision_log",
]
