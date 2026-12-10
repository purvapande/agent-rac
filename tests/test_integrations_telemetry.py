"""Unit and integration tests for local JSONL audit telemetry."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.guard import (
    AccessDeniedError,
    IntentMismatchError,
    RacGuard,
    extract_file_resource,
)
from agent_rac.integrations.telemetry import (
    AuditSink,
    JsonlAuditSink,
    MultiAuditSink,
    TelemetryEvent,
    build_audit_sink_from_env,
    emit_grant_event,
    make_guard_audit_hook,
    make_mcp_proxy_audit_hook,
)
from agent_rac.mcp_proxy import McpPolicyProxy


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


def test_sinks_satisfy_audit_sink_protocol(tmp_path: Path) -> None:
    jsonl_sink = JsonlAuditSink(tmp_path / "audit.jsonl")
    multi_sink = MultiAuditSink([jsonl_sink])

    for sink in (jsonl_sink, multi_sink):
        assert isinstance(sink, AuditSink)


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


def test_e2e_rac_guard_emits_allow_deny_shadow_deny_and_intent_mismatch(
    graph: PermissionGraph,
    tmp_path: Path,
) -> None:
    proposal = graph.propose_grant(
        "agent:worker",
        "read",
        "code/public/*",
        proposed_by="scanner",
    )
    graph.approve_grant(proposal.grant_id, "human:secadmin", execution_mode="standing")

    memory_sink = _MemorySink()
    jsonl_sink = JsonlAuditSink(tmp_path / "guard_e2e.jsonl")
    multi_sink = MultiAuditSink([memory_sink, jsonl_sink])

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

    assert read_file("public/readme.md") == "contents:public/readme.md"

    with pytest.raises(AccessDeniedError):
        read_file("private/secrets.txt")

    assert shadow_write("private/secrets.txt") == "wrote:private/secrets.txt"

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

    approved = graph.approve_grant(proposed.grant_id, "human:alice", execution_mode="standing")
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


def test_build_audit_sink_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("AGENT_RAC_AUDIT_JSONL_PATH", raising=False)
    assert build_audit_sink_from_env() is None

    jsonl_file = tmp_path / "env-audit.jsonl"
    monkeypatch.setenv("AGENT_RAC_AUDIT_JSONL_PATH", str(jsonl_file))
    sink = build_audit_sink_from_env()
    assert sink is not None
    assert len(sink.sinks) == 1

    ev = TelemetryEvent(
        event_type="grant.approved",
        agent_id="agent:billing-bot",
        action="read",
        resource="table/orders",
        outcome="approved",
    )
    sink.emit(ev)
    sink.flush()
    lines = jsonl_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["event_type"] == "grant.approved"
