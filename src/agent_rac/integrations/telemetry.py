"""OpenTelemetry and SIEM audit exporters for Agent RAC.

Normalizes authorization and lifecycle events from ``@rac.guard``
(``GuardEvent``), ``McpPolicyProxy`` (``McpProxyEvent``), and ``GrantStore``
(``GrantNode``) into a unified ``TelemetryEvent`` schema and exports them to:

- OpenTelemetry tracing spans/events (``OpenTelemetryAuditSink``)
- Append-only thread-safe JSONL audit logs (``JsonlAuditSink``)
- HTTP webhook / SIEM endpoints with Bearer auth, HMAC-SHA256 signing, and
  optional batching (``WebhookSiemSink``)
- Fan-out multiplexer with per-sink failure isolation (``MultiAuditSink``)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, Self, runtime_checkable

import httpx
from pydantic import BaseModel, Field

from ..grants import GrantNode, GrantStatus
from ..guard import GuardEvent
from ..mcp_proxy import McpProxyEvent

try:
    from opentelemetry import trace as _otel_trace
    from opentelemetry.trace import Status as _OtelStatus
    from opentelemetry.trace import StatusCode as _OtelStatusCode
except ImportError:  # pragma: no cover - optional dependency fallback
    _otel_trace = None  # type: ignore[assignment]
    _OtelStatus = None  # type: ignore[assignment]
    _OtelStatusCode = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_ERROR_OUTCOMES = frozenset({"deny", "intent_mismatch", "token_invalid"})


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


def _otel_attr_value(value: Any) -> str | bool | int | float | list[str]:
    if isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return list(value)
    return json.dumps(value, default=str, sort_keys=True)


def _event_to_otel_attributes(event: TelemetryEvent) -> dict[str, Any]:
    attrs: dict[str, Any] = {}
    mapping = {
        "rac.agent_id": event.agent_id,
        "rac.action": event.action,
        "rac.resource": event.resource,
        "rac.outcome": event.outcome,
        "rac.mode": event.mode,
        "rac.on_behalf_of": event.on_behalf_of,
        "rac.actor_id": event.actor_id,
        "rac.grant_id": event.grant_id,
        "rac.risk_level": event.risk_level,
        "rac.reason": event.reason,
    }
    for key, val in mapping.items():
        if val is not None:
            attrs[key] = val
    for key, val in event.attributes.items():
        if val is not None:
            attrs[f"rac.attr.{key}"] = _otel_attr_value(val)
    return attrs


class OpenTelemetryAuditSink:
    """Audit sink exporting ``TelemetryEvent`` records as OpenTelemetry spans and events.

    Degrades cleanly to a no-op if ``opentelemetry`` is not installed and no
    custom ``tracer`` is provided.
    """

    def __init__(
        self,
        *,
        tracer: Any | None = None,
        tracer_name: str = "agent_rac",
    ) -> None:
        if tracer is not None:
            self._tracer = tracer
        elif _otel_trace is not None:
            self._tracer = _otel_trace.get_tracer(tracer_name)
        else:
            self._tracer = None

    def emit(self, event: TelemetryEvent) -> None:
        if self._tracer is None:
            logger.debug("OpenTelemetry not available; dropping event %s", event.event_type)
            return

        span_name = f"agent_rac.{event.event_type}"
        attrs = _event_to_otel_attributes(event)

        with self._tracer.start_as_current_span(span_name) as span:
            if hasattr(span, "set_attribute"):
                for key, val in attrs.items():
                    span.set_attribute(key, val)
            if hasattr(span, "add_event"):
                span.add_event(span_name, attributes=attrs)
            if event.outcome in _ERROR_OUTCOMES and hasattr(span, "set_status"):
                description = event.reason or event.outcome or "access denied"
                if _OtelStatus is not None and _OtelStatusCode is not None:
                    span.set_status(_OtelStatus(_OtelStatusCode.ERROR, description=description))
                else:
                    span.set_status("ERROR", description)

    def flush(self) -> None:
        if _otel_trace is None:
            return
        try:
            provider = _otel_trace.get_tracer_provider()
            force_flush = getattr(provider, "force_flush", None)
            if callable(force_flush):
                force_flush()
        except Exception:
            logger.debug("OpenTelemetry tracer provider flush skipped", exc_info=True)


class JsonlAuditSink:
    """Thread-safe append-only newline-delimited JSON (JSONL) audit sink."""

    def __init__(self, path: str | Path, *, ensure_parent: bool = True) -> None:
        self.path = Path(path)
        if ensure_parent:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def emit(self, event: TelemetryEvent) -> None:
        line = event.model_dump_json() + "\n"
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()

    def flush(self) -> None:
        with self._lock:
            return


class WebhookSiemSink:
    """HTTP webhook / SIEM audit sink supporting Bearer auth, HMAC-SHA256, and batching.

    Compatible with Datadog, Splunk HEC, Langfuse, Arize Phoenix, and generic
    JSON webhook collectors.
    """

    def __init__(
        self,
        url: str,
        *,
        bearer_token: str | None = None,
        hmac_secret: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        batch_size: int = 1,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not url or not url.strip():
            msg = "url must not be empty"
            raise ValueError(msg)
        if batch_size < 1:
            msg = "batch_size must be at least 1"
            raise ValueError(msg)

        self.url = url.strip()
        self.batch_size = batch_size
        self._bearer_token = bearer_token
        self._hmac_secret: bytes | None = (
            hmac_secret.encode("utf-8")
            if isinstance(hmac_secret, str)
            else (bytes(hmac_secret) if hmac_secret is not None else None)
        )
        self._extra_headers = dict(headers) if headers else {}
        self._timeout = timeout
        self._client = client
        self._owns_client = client is None
        self._buffer: list[TelemetryEvent] = []
        self._lock = threading.Lock()

    def _get_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=self._timeout)
        return self._client

    def _build_headers(self, body: bytes) -> dict[str, str]:
        req_headers: dict[str, str] = {
            "Content-Type": "application/json",
            **self._extra_headers,
        }
        if self._bearer_token:
            req_headers["Authorization"] = f"Bearer {self._bearer_token}"
        if self._hmac_secret is not None:
            digest = hmac.new(self._hmac_secret, body, hashlib.sha256).hexdigest()
            req_headers["X-RAC-Signature"] = f"sha256={digest}"
        return req_headers

    def _send_batch(self, events: list[TelemetryEvent]) -> None:
        if not events:
            return
        if self.batch_size == 1 and len(events) == 1:
            payload: Any = events[0].model_dump(mode="json")
        else:
            payload = {"events": [e.model_dump(mode="json") for e in events]}

        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = self._build_headers(body)
        resp = self._get_client().post(self.url, content=body, headers=headers)
        resp.raise_for_status()

    def emit(self, event: TelemetryEvent) -> None:
        to_send: list[TelemetryEvent] | None = None
        with self._lock:
            self._buffer.append(event)
            if len(self._buffer) >= self.batch_size:
                to_send = self._buffer
                self._buffer = []
        if to_send is not None:
            self._send_batch(to_send)

    def flush(self) -> None:
        with self._lock:
            if not self._buffer:
                return
            to_send = self._buffer
            self._buffer = []
        self._send_batch(to_send)

    def close(self) -> None:
        self.flush()
        if self._client is not None and self._owns_client:
            self._client.close()
            self._client = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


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


__all__ = [
    "AuditSink",
    "JsonlAuditSink",
    "MultiAuditSink",
    "OpenTelemetryAuditSink",
    "TelemetryEvent",
    "WebhookSiemSink",
    "emit_grant_event",
    "make_guard_audit_hook",
    "make_mcp_proxy_audit_hook",
]
