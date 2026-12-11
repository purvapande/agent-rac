"""Local JSONL audit telemetry for Agent RAC.

Normalizes authorization and lifecycle events from ``@rac.guard``
(``GuardEvent``), ``McpPolicyProxy`` (``McpProxyEvent``), and ``GrantStore``
(``GrantNode``) into a unified ``TelemetryEvent`` schema and exports them to:

- Append-only thread-safe JSONL audit logs (``JsonlAuditSink``)
- Fan-out multiplexer with per-sink failure isolation (``MultiAuditSink``)
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, Field

from ..grants import GrantNode, GrantStatus
from ..guard import GuardEvent
from ..mcp_proxy import McpProxyEvent

logger = logging.getLogger(__name__)


class TelemetryEvent(BaseModel):
    """Unified audit telemetry event across guard, MCP proxy, and grant lifecycle."""

    event_type: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    agent_id: str | None = None
    action: str | None = None
    resource: str | None = None
    outcome: str | None = None
    mode: str | None = None
    on_behalf_of: str | None = None
    actor_id: str | None = None
    grant_id: str | None = None
    risk_level: str | None = None
    reason: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_guard_event(cls, event: GuardEvent) -> TelemetryEvent:
        """Normalize a ``GuardEvent`` emitted by ``RacGuard``."""
        attrs: dict[str, Any] = {"allowed": event.allowed}
        if event.function_name is not None:
            attrs["function_name"] = event.function_name
        if event.declared_action is not None:
            attrs["declared_action"] = event.declared_action
        if event.declared_resource is not None:
            attrs["declared_resource"] = event.declared_resource
        if event.decision_id is not None:
            attrs["decision_id"] = event.decision_id

        return cls(
            event_type="guard",
            timestamp=event.timestamp,
            agent_id=event.agent_id,
            action=event.action,
            resource=event.resource,
            outcome=event.outcome,
            mode=event.mode,
            on_behalf_of=event.on_behalf_of,
            reason=event.reason,
            attributes=attrs,
        )

    @classmethod
    def from_mcp_proxy_event(cls, event: McpProxyEvent) -> TelemetryEvent:
        """Normalize an ``McpProxyEvent`` emitted by ``McpPolicyProxy``."""
        attrs: dict[str, Any] = {
            "method": event.method,
            "server_name": event.server_name,
            "allowed": event.allowed,
        }
        if event.tool_name is not None:
            attrs["tool_name"] = event.tool_name
        if event.uri is not None:
            attrs["uri"] = event.uri
        if event.hidden_tools:
            attrs["hidden_tools"] = list(event.hidden_tools)
        if event.decision_id is not None:
            attrs["decision_id"] = event.decision_id

        return cls(
            event_type="mcp_proxy",
            timestamp=event.timestamp,
            agent_id=event.agent_id,
            action=event.action,
            resource=event.resource,
            outcome=event.outcome,
            mode=event.mode,
            on_behalf_of=event.on_behalf_of,
            grant_id=event.proposed_grant_id,
            reason=event.reason,
            attributes=attrs,
        )

    @classmethod
    def from_grant_node(
        cls,
        event_type: str,
        grant: GrantNode,
        *,
        actor_id: str | None = None,
    ) -> TelemetryEvent:
        """Normalize a ``GrantNode`` lifecycle transition."""
        resolved_actor = actor_id
        if resolved_actor is None:
            if grant.status == GrantStatus.REVOKED:
                resolved_actor = grant.revoked_by
            elif grant.status == GrantStatus.REJECTED:
                resolved_actor = grant.rejected_by
            elif grant.status == GrantStatus.APPROVED:
                resolved_actor = grant.approved_by
            else:
                resolved_actor = grant.proposed_by

        attrs: dict[str, Any] = {
            "iri": grant.iri,
            "status": grant.status.value,
            "proposed_by": grant.proposed_by,
        }
        if grant.supersedes is not None:
            attrs["supersedes"] = grant.supersedes
        if grant.superseded_by is not None:
            attrs["superseded_by"] = grant.superseded_by
        if grant.sensitivity is not None:
            attrs["sensitivity"] = grant.sensitivity
        if grant.effective_from is not None:
            attrs["effective_from"] = grant.effective_from.isoformat()
        if grant.effective_until is not None:
            attrs["effective_until"] = grant.effective_until.isoformat()

        return cls(
            event_type=event_type,
            agent_id=grant.subject,
            action=grant.action,
            resource=grant.resource,
            outcome=grant.status.value,
            actor_id=resolved_actor,
            grant_id=grant.grant_id,
            risk_level=grant.risk_level.value,
            reason=grant.rejection_reason or grant.reasoning,
            attributes=attrs,
        )


@runtime_checkable
class AuditSink(Protocol):
    """Protocol implemented by all Agent RAC telemetry audit sinks."""

    def emit(self, event: TelemetryEvent) -> None:
        """Record or export a single telemetry event."""
        ...

    def flush(self) -> None:
        """Flush any buffered telemetry events to the underlying backend."""
        ...


_GENESIS_HASH = "0" * 64


def _compute_chain_hash(
    prev_hash: str,
    event_dict: dict[str, Any],
    *,
    hmac_key: bytes | None = None,
) -> str:
    import hashlib
    import hmac as _hmac
    import json

    canonical = json.dumps(
        {"prev_hash": prev_hash, "event": event_dict},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if hmac_key is not None:
        return _hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


class JsonlAuditSink:
    """Thread-safe append-only, hash-chained newline-delimited JSON (JSONL) audit sink (A15)."""

    def __init__(
        self,
        path: str | Path,
        *,
        ensure_parent: bool = True,
        hmac_key: str | bytes | None = None,
    ) -> None:
        self.path = Path(path)
        if ensure_parent:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._hmac_key = (
            hmac_key.encode("utf-8")
            if isinstance(hmac_key, str)
            else (bytes(hmac_key) if hmac_key is not None else None)
        )
        self._lock = threading.Lock()
        self._last_hash = self._recover_tail_hash()

    def _recover_tail_hash(self) -> str:
        import json

        if not self.path.is_file():
            return _GENESIS_HASH
        last_line = ""
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    if raw.strip():
                        last_line = raw.strip()
        except OSError:
            return _GENESIS_HASH
        if not last_line:
            return _GENESIS_HASH
        try:
            obj = json.loads(last_line)
            if isinstance(obj, dict) and isinstance(obj.get("entry_hash"), str):
                return obj["entry_hash"]
        except json.JSONDecodeError:
            pass
        return _GENESIS_HASH

    def emit(self, event: TelemetryEvent) -> None:
        import json

        with self._lock:
            payload = json.loads(event.model_dump_json())
            prev_hash = self._last_hash
            entry_hash = _compute_chain_hash(prev_hash, payload, hmac_key=self._hmac_key)
            record = dict(payload)
            record["prev_hash"] = prev_hash
            record["entry_hash"] = entry_hash
            line = json.dumps(record, separators=(",", ":")) + "\n"
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            self._last_hash = entry_hash

    def flush(self) -> None:
        with self._lock:
            return


def verify_jsonl_audit_log(
    path: str | Path,
    *,
    hmac_key: str | bytes | None = None,
) -> tuple[bool, int, str | None]:
    """Verify integrity of a hash-chained JSONL audit log produced by ``JsonlAuditSink``.

    Returns ``(ok, verified_count, error_message)``.
    """
    import hmac as _hmac
    import json

    key_bytes = (
        hmac_key.encode("utf-8")
        if isinstance(hmac_key, str)
        else (bytes(hmac_key) if hmac_key is not None else None)
    )
    p = Path(path)
    if not p.is_file():
        return False, 0, f"Audit log file not found: {p}"

    expected_prev = _GENESIS_HASH
    count = 0
    with p.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {lineno}: invalid JSON ({exc})"
            if not isinstance(record, dict):
                return False, count, f"Line {lineno}: expected JSON object"
            prev_hash = record.get("prev_hash")
            entry_hash = record.get("entry_hash")
            if not isinstance(prev_hash, str) or not isinstance(entry_hash, str):
                return False, count, f"Line {lineno}: missing hash-chain fields"
            if not _hmac.compare_digest(prev_hash, expected_prev):
                return (
                    False,
                    count,
                    f"Line {lineno}: chain break (prev_hash mismatch; possible deletion/reordering)",
                )
            event_payload = {
                k: v for k, v in record.items() if k not in ("prev_hash", "entry_hash")
            }
            computed = _compute_chain_hash(prev_hash, event_payload, hmac_key=key_bytes)
            if not _hmac.compare_digest(entry_hash, computed):
                return False, count, f"Line {lineno}: entry_hash mismatch (possible tampering)"
            expected_prev = entry_hash
            count += 1
    return True, count, None


class MultiAuditSink:
    """Fans out ``emit()`` and ``flush()`` to multiple sinks with per-sink error isolation."""

    def __init__(
        self,
        sinks: Sequence[AuditSink],
        *,
        on_error: Callable[[AuditSink, Exception], Any] | None = None,
    ) -> None:
        self._sinks: list[AuditSink] = list(sinks)
        self._on_error = on_error

    @property
    def sinks(self) -> tuple[AuditSink, ...]:
        return tuple(self._sinks)

    def emit(self, event: TelemetryEvent) -> None:
        for sink in self._sinks:
            try:
                sink.emit(event)
            except Exception as exc:
                logger.exception("Audit sink %s failed during emit()", type(sink).__name__)
                if self._on_error is not None:
                    self._on_error(sink, exc)

    def flush(self) -> None:
        for sink in self._sinks:
            try:
                sink.flush()
            except Exception as exc:
                logger.exception("Audit sink %s failed during flush()", type(sink).__name__)
                if self._on_error is not None:
                    self._on_error(sink, exc)


def make_guard_audit_hook(sink: AuditSink) -> Callable[[GuardEvent], None]:
    """Return an ``audit_hook`` callback compatible with ``RacGuard(..., audit_hook=...)``."""

    def _hook(event: GuardEvent) -> None:
        sink.emit(TelemetryEvent.from_guard_event(event))

    return _hook


def make_mcp_proxy_audit_hook(sink: AuditSink) -> Callable[[McpProxyEvent], None]:
    """Return an ``audit_hook`` callback compatible with ``McpPolicyProxy(..., audit_hook=...)``."""

    def _hook(event: McpProxyEvent) -> None:
        sink.emit(TelemetryEvent.from_mcp_proxy_event(event))

    return _hook


def emit_grant_event(
    sink: AuditSink,
    event_type: str,
    grant: GrantNode,
    *,
    actor_id: str | None = None,
) -> TelemetryEvent:
    """Emit a normalized grant lifecycle ``TelemetryEvent`` to *sink*."""
    telemetry_event = TelemetryEvent.from_grant_node(event_type, grant, actor_id=actor_id)
    sink.emit(telemetry_event)
    return telemetry_event


def build_audit_sink_from_env(
    *,
    jsonl_path: str | Path | None = None,
) -> MultiAuditSink | None:
    """Build a ``MultiAuditSink`` from environment variables and/or explicit overrides.

    Environment variables:
    - ``AGENT_RAC_AUDIT_JSONL_PATH``: path for ``JsonlAuditSink``

    Returns ``None`` when no sinks are configured.
    """
    sinks: list[AuditSink] = []

    resolved_jsonl = (
        str(jsonl_path).strip()
        if jsonl_path is not None
        else (os.getenv("AGENT_RAC_AUDIT_JSONL_PATH") or "").strip()
    )
    if resolved_jsonl:
        sinks.append(JsonlAuditSink(resolved_jsonl))

    if not sinks:
        return None
    return MultiAuditSink(sinks)


__all__ = [
    "AuditSink",
    "JsonlAuditSink",
    "MultiAuditSink",
    "TelemetryEvent",
    "build_audit_sink_from_env",
    "emit_grant_event",
    "make_guard_audit_hook",
    "make_mcp_proxy_audit_hook",
]
