"""Unit and integration tests for OpenTelemetry & SIEM audit exporters (INT-04)."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.guard import (
    AccessDeniedError,
    IntentMismatchError,
    RacGuard,
    extract_file_resource,
)
from agent_rac.integrations import telemetry as telemetry_mod
from agent_rac.integrations.telemetry import (
    AuditSink,
    JsonlAuditSink,
    MultiAuditSink,
    OpenTelemetryAuditSink,
    TelemetryEvent,
    WebhookSiemSink,
    emit_grant_event,
    make_guard_audit_hook,
    make_mcp_proxy_audit_hook,
)
from agent_rac.mcp_proxy import McpPolicyProxy


class _RecordingSpan:
    """In-memory mock OpenTelemetry span recording attributes, events, and status."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.attributes: dict[str, Any] = {}
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.status: Any = None

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def add_event(self, name: str, attributes: dict[str, Any] | None = None) -> None:
        self.events.append((name, dict(attributes or {})))

    def set_status(self, status: Any, description: str | None = None) -> None:
        self.status = status if description is None else (status, description)


class _RecordingTracer:
    """In-memory mock OpenTelemetry tracer."""

    def __init__(self) -> None:
        self.spans: list[_RecordingSpan] = []

    @contextmanager
    def start_as_current_span(self, name: str):
        span = _RecordingSpan(name)
        self.spans.append(span)
        yield span


class _MemorySink:
    """Simple in-memory AuditSink for assertions."""

    def __init__(self) -> None:
        self.events: list[TelemetryEvent] = []
        self.flush_count = 0

    def emit(self, event: TelemetryEvent) -> None:
        self.events.append(event)

    def flush(self) -> None:
        self.flush_count += 1


class _FailingSink:
    """AuditSink that always raises on emit() and flush()."""

    def emit(self, event: TelemetryEvent) -> None:
        msg = f"boom on emit: {event.event_type}"
        raise RuntimeError(msg)

    def flush(self) -> None:
        msg = "boom on flush"
        raise RuntimeError(msg)


@pytest.fixture
def graph(oxigraph_tmp_path: Path) -> PermissionGraph:
    return PermissionGraph(store_path=oxigraph_tmp_path)


# ── Protocol & Model Tests ─────────────────────────────────────────────────


def test_sinks_satisfy_audit_sink_protocol(tmp_path: Path) -> None:
    otel_sink = OpenTelemetryAuditSink(tracer=_RecordingTracer())
    jsonl_sink = JsonlAuditSink(tmp_path / "audit.jsonl")
    webhook_sink = WebhookSiemSink("https://siem.example.com/ingest")
    multi_sink = MultiAuditSink([otel_sink, jsonl_sink])

    for sink in (otel_sink, jsonl_sink, webhook_sink, multi_sink):
        assert isinstance(sink, AuditSink)


# ── OpenTelemetryAuditSink Tests ───────────────────────────────────────────


def test_otel_sink_records_spans_and_all_standard_attributes() -> None:
    tracer = _RecordingTracer()
    sink = OpenTelemetryAuditSink(tracer=tracer)

    event = TelemetryEvent(
        event_type="guard",
        agent_id="agent:analyst",
        action="read",
        resource="table/customers",
        outcome="allow",
        mode="enforce",
        on_behalf_of="user:alice",
        actor_id="user:secadmin",
        grant_id="grant-123",
        risk_level="medium",
        reason="authorized",
        attributes={"function_name": "query_customers", "allowed": True},
    )
    sink.emit(event)

    assert len(tracer.spans) == 1
    span = tracer.spans[0]
    assert span.name == "agent_rac.guard"
    assert span.attributes["rac.agent_id"] == "agent:analyst"
    assert span.attributes["rac.action"] == "read"
    assert span.attributes["rac.resource"] == "table/customers"
    assert span.attributes["rac.outcome"] == "allow"
    assert span.attributes["rac.mode"] == "enforce"
    assert span.attributes["rac.on_behalf_of"] == "user:alice"
    assert span.attributes["rac.actor_id"] == "user:secadmin"
    assert span.attributes["rac.grant_id"] == "grant-123"
    assert span.attributes["rac.risk_level"] == "medium"
    assert span.attributes["rac.reason"] == "authorized"
    assert span.attributes["rac.attr.function_name"] == "query_customers"
    assert span.attributes["rac.attr.allowed"] is True
    assert span.status is None
    assert len(span.events) == 1
    assert span.events[0][0] == "agent_rac.guard"


def test_otel_sink_sets_error_status_on_deny_and_intent_mismatch() -> None:
    tracer = _RecordingTracer()
    sink = OpenTelemetryAuditSink(tracer=tracer)

    sink.emit(
        TelemetryEvent(
            event_type="guard",
            agent_id="agent:bot",
            action="delete",
            resource="table/orders",
            outcome="deny",
            mode="enforce",
            reason="no grant",
        )
    )
    sink.emit(
        TelemetryEvent(
            event_type="guard",
            agent_id="agent:bot",
            action="write",
            resource="code/secrets.env",
            outcome="intent_mismatch",
            mode="enforce",
            reason="declared read vs derived write",
        )
    )
    sink.emit(
        TelemetryEvent(
            event_type="guard",
            agent_id="agent:bot",
            action="read",
            resource="code/readme.md",
            outcome="shadow_deny",
            mode="shadow",
        )
    )

    assert len(tracer.spans) == 3
    deny_span, mismatch_span, shadow_span = tracer.spans

    assert deny_span.status is not None
    assert mismatch_span.status is not None
    if telemetry_mod._OtelStatusCode is not None:
        assert deny_span.status.status_code == telemetry_mod._OtelStatusCode.ERROR
        assert deny_span.status.description == "no grant"
        assert mismatch_span.status.status_code == telemetry_mod._OtelStatusCode.ERROR
        assert mismatch_span.status.description == "declared read vs derived write"
    assert shadow_span.status is None


def test_otel_sink_degrades_cleanly_when_opentelemetry_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(telemetry_mod, "_otel_trace", None)
    sink = OpenTelemetryAuditSink()
    sink.emit(TelemetryEvent(event_type="guard", agent_id="agent:bot", outcome="deny"))
    sink.flush()


# ── JsonlAuditSink Tests ───────────────────────────────────────────────────


def test_jsonl_sink_writes_valid_jsonl_lines_across_multiple_events(tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "audit.jsonl"
    sink = JsonlAuditSink(log_path)

    events = [
        TelemetryEvent(
            event_type="guard",
            agent_id="agent:a1",
            action="read",
            resource="code/app.py",
            outcome="allow",
            mode="enforce",
        ),
        TelemetryEvent(
            event_type="grant.approved",
            agent_id="agent:a1",
            action="write",
            resource="code/app.py",
            outcome="approved",
            actor_id="user:secadmin",
            grant_id="g-42",
            risk_level="high",
        ),
    ]
    for ev in events:
        sink.emit(ev)
    sink.flush()

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

    parsed_0 = json.loads(lines[0])
    parsed_1 = json.loads(lines[1])
    assert parsed_0["event_type"] == "guard"
    assert parsed_0["agent_id"] == "agent:a1"
    assert parsed_0["outcome"] == "allow"
    assert parsed_1["event_type"] == "grant.approved"
    assert parsed_1["actor_id"] == "user:secadmin"
    assert parsed_1["grant_id"] == "g-42"
    assert parsed_1["risk_level"] == "high"


def test_jsonl_sink_thread_safety(tmp_path: Path) -> None:
    log_path = tmp_path / "concurrent.jsonl"
    sink = JsonlAuditSink(log_path)

    def _worker(idx: int) -> None:
        for j in range(10):
            sink.emit(
                TelemetryEvent(
                    event_type="guard",
                    agent_id=f"agent:t{idx}",
                    action="read",
                    resource=f"code/f{j}.py",
                    outcome="allow",
                )
            )

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 40
    for line in lines:
        obj = json.loads(line)
        assert obj["event_type"] == "guard"


# ── WebhookSiemSink Tests ──────────────────────────────────────────────────


def test_webhook_sink_immediate_delivery_with_bearer_and_hmac() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    secret = "super-secret-hmac-key"
    client = httpx.Client(transport=httpx.MockTransport(handler))
    sink = WebhookSiemSink(
        "https://siem.example.com/v1/events",
        bearer_token="tok_abc123",
        hmac_secret=secret,
        headers={"DD-API-KEY": "dd-key"},
        batch_size=1,
        client=client,
    )

    event = TelemetryEvent(
        event_type="guard",
        agent_id="agent:runner",
        action="execute",
        resource="api/payments.internal",
        outcome="deny",
        mode="enforce",
        reason="denied",
    )
    sink.emit(event)

    assert len(captured) == 1
    req = captured[0]
    assert str(req.url) == "https://siem.example.com/v1/events"
    assert req.headers["Authorization"] == "Bearer tok_abc123"
    assert req.headers["DD-API-KEY"] == "dd-key"
    assert req.headers["Content-Type"] == "application/json"

    expected_sig = hmac.new(secret.encode("utf-8"), req.content, hashlib.sha256).hexdigest()
    assert req.headers["X-RAC-Signature"] == f"sha256={expected_sig}"

    body = json.loads(req.content.decode("utf-8"))
    assert body["event_type"] == "guard"
    assert body["agent_id"] == "agent:runner"
    assert body["outcome"] == "deny"


def test_webhook_sink_batched_delivery_and_flush() -> None:
    payloads: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(202)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    sink = WebhookSiemSink(
        "https://siem.example.com/v1/batch",
        batch_size=3,
        client=client,
    )

    for i in range(5):
        sink.emit(
            TelemetryEvent(
                event_type="guard",
                agent_id=f"agent:a{i}",
                action="read",
                resource=f"code/file_{i}.py",
                outcome="allow",
            )
        )

    # First 3 events triggered an automatic batch send; 2 remain buffered
    assert len(payloads) == 1
    assert len(payloads[0]["events"]) == 3
    assert [e["agent_id"] for e in payloads[0]["events"]] == ["agent:a0", "agent:a1", "agent:a2"]

    sink.flush()
    assert len(payloads) == 2
    assert len(payloads[1]["events"]) == 2
    assert [e["agent_id"] for e in payloads[1]["events"]] == ["agent:a3", "agent:a4"]

    # Subsequent flush on empty buffer sends nothing
    sink.flush()
    assert len(payloads) == 2


def test_webhook_sink_validation() -> None:
    with pytest.raises(ValueError, match="url must not be empty"):
        WebhookSiemSink("   ")
    with pytest.raises(ValueError, match="batch_size must be at least 1"):
        WebhookSiemSink("https://siem.example.com", batch_size=0)


# ── MultiAuditSink Tests ───────────────────────────────────────────────────


def test_multi_audit_sink_fanout_and_error_isolation() -> None:
    sink_a = _MemorySink()
    failing = _FailingSink()
    sink_b = _MemorySink()
    recorded_errors: list[tuple[AuditSink, Exception]] = []

    multi = MultiAuditSink(
        [sink_a, failing, sink_b],
        on_error=lambda s, exc: recorded_errors.append((s, exc)),
    )

    ev = TelemetryEvent(
        event_type="guard",
        agent_id="agent:multi",
        action="read",
        resource="code/main.py",
        outcome="allow",
    )
    multi.emit(ev)
    multi.flush()

    assert len(sink_a.events) == 1
    assert len(sink_b.events) == 1
    assert sink_a.events[0] == ev
    assert sink_b.events[0] == ev
    assert sink_a.flush_count == 1
    assert sink_b.flush_count == 1
    assert len(recorded_errors) == 2
    assert recorded_errors[0][0] is failing
    assert recorded_errors[1][0] is failing


# ── End-to-End Integration Tests ───────────────────────────────────────────


def test_e2e_rac_guard_emits_allow_deny_shadow_deny_and_intent_mismatch(
    graph: PermissionGraph,
    tmp_path: Path,
) -> None:
    # Approve read on code/public/* for agent:worker
    proposal = graph.propose_grant(
        "agent:worker",
        "read",
        "code/public/*",
        proposed_by="scanner",
    )
    graph.approve_grant(proposal.grant_id, "user:secadmin")

    memory_sink = _MemorySink()
    tracer = _RecordingTracer()
    otel_sink = OpenTelemetryAuditSink(tracer=tracer)
    jsonl_sink = JsonlAuditSink(tmp_path / "guard_e2e.jsonl")
    multi_sink = MultiAuditSink([memory_sink, otel_sink, jsonl_sink])

    rac = RacGuard(
        graph,
        agent_id="agent:worker",
        mode="enforce",
        audit_hook=make_guard_audit_hook(multi_sink),
    )

    @rac.guard(extractor=extract_file_resource("path", action="read"))
    def read_file(path: str) -> str:
        return f"contents:{path}"

    @rac.guard(extractor=extract_file_resource("path", action="write"), mode="shadow")
    def shadow_write(path: str) -> str:
        return f"wrote:{path}"

    # 1. allow
    assert read_file("public/readme.md") == "contents:public/readme.md"

    # 2. deny
    with pytest.raises(AccessDeniedError):
        read_file("private/secrets.txt")

    # 3. shadow_deny
    assert shadow_write("private/secrets.txt") == "wrote:private/secrets.txt"

    # 4. intent_mismatch
    with pytest.raises(IntentMismatchError):
        read_file("public/readme.md", declared_resource="code/other.md")

    multi_sink.flush()

    assert [e.outcome for e in memory_sink.events] == [
        "allow",
        "deny",
        "shadow_deny",
        "intent_mismatch",
    ]
    assert all(e.event_type == "guard" for e in memory_sink.events)
    assert all(e.agent_id == "agent:worker" for e in memory_sink.events)
    assert memory_sink.events[0].resource == "code/public/readme.md"
    assert memory_sink.events[1].resource == "code/private/secrets.txt"
    assert memory_sink.events[2].mode == "shadow"
    assert memory_sink.events[3].attributes["declared_resource"] == "code/other.md"

    # Verify OTel spans recorded all 4 and set error status only on deny + intent_mismatch
    assert len(tracer.spans) == 4
    assert [s.attributes["rac.outcome"] for s in tracer.spans] == [
        "allow",
        "deny",
        "shadow_deny",
        "intent_mismatch",
    ]
    assert tracer.spans[0].status is None
    assert tracer.spans[1].status is not None
    assert tracer.spans[2].status is None
    assert tracer.spans[3].status is not None

    # Verify JSONL file has all 4 valid lines
    jsonl_lines = (tmp_path / "guard_e2e.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 4
    assert [json.loads(line)["outcome"] for line in jsonl_lines] == [
        "allow",
        "deny",
        "shadow_deny",
        "intent_mismatch",
    ]


def test_emit_grant_event_lifecycle(graph: PermissionGraph) -> None:
    sink = _MemorySink()

    proposed = graph.propose_grant(
        "agent:deploy",
        "execute",
        "api/k8s.internal",
        proposed_by="agent:planner",
        risk_level="high",
        reasoning="needed for rollout",
    )
    ev1 = emit_grant_event(sink, "grant.proposed", proposed)

    approved = graph.approve_grant(proposed.grant_id, "user:alice")
    ev2 = emit_grant_event(sink, "grant.approved", approved, actor_id="user:alice")

    revoked = graph.revoke_grant(proposed.grant_id, "user:bob", reason="incident response")
    ev3 = emit_grant_event(sink, "grant.revoked", revoked)

    assert len(sink.events) == 3
    assert ev1.event_type == "grant.proposed"
    assert ev1.actor_id == "agent:planner"
    assert ev1.risk_level == "high"
    assert ev1.grant_id == proposed.grant_id

    assert ev2.event_type == "grant.approved"
    assert ev2.actor_id == "user:alice"
    assert ev2.outcome == "approved"

    assert ev3.event_type == "grant.revoked"
    assert ev3.actor_id == "user:bob"
    assert ev3.outcome == "revoked"
    assert ev3.reason == "incident response"


def test_mcp_proxy_audit_hook_emits_normalized_telemetry(graph: PermissionGraph) -> None:
    sink = _MemorySink()

    def upstream(msg: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    proxy = McpPolicyProxy(
        graph,
        upstream,
        agent_id="agent:mcp-client",
        server_name="db",
        mode="enforce",
        audit_hook=make_mcp_proxy_audit_hook(sink),
    )

    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_sql", "arguments": {"query": "SELECT * FROM users"}},
        }
    )
    assert resp is not None
    assert "error" in resp
    assert len(sink.events) == 1
    ev = sink.events[0]
    assert ev.event_type == "mcp_proxy"
    assert ev.agent_id == "agent:mcp-client"
    assert ev.outcome == "deny"
    assert ev.attributes["server_name"] == "db"
    assert ev.attributes["tool_name"] == "run_sql"
