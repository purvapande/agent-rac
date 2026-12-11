"""Telemetry coverage scan: OTLP JSON parsing, span-to-decision matching, and the UI route."""

from __future__ import annotations

import base64
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.trace_coverage import (
    TraceParseError,
    analyze_coverage,
    parse_otlp_traces,
    scan_traces,
)
from agent_rac.ui_server import create_ui_server

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
TRACE_A = "0af7651916cd43dd8448eb211c80319c"
TRACE_B = "1bf7651916cd43dd8448eb211c80319d"


def _ns(dt: datetime) -> str:
    return str(int(dt.timestamp() * 1_000_000_000))


def _kv(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        v: dict[str, Any] = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    else:
        v = {"stringValue": value}
    return {"key": key, "value": v}


def _span(
    name: str,
    *,
    trace: str = TRACE_A,
    span: str,
    parent: str | None = None,
    start: datetime = T0,
    dur: float = 1.0,
    attrs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "traceId": trace,
        "spanId": span,
        "name": name,
        "startTimeUnixNano": _ns(start),
        "endTimeUnixNano": _ns(start + timedelta(seconds=dur)),
        "attributes": [_kv(k, v) for k, v in (attrs or {}).items()],
    }
    if parent:
        out["parentSpanId"] = parent
    return out


def _tool(
    tool: str,
    *,
    span: str,
    start: datetime = T0,
    trace: str = TRACE_A,
    parent: str | None = None,
    args: dict[str, Any] | None = None,
    agent: str | None = None,
) -> dict[str, Any]:
    attrs: dict[str, Any] = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": tool}
    if args is not None:
        attrs["gen_ai.tool.call.arguments"] = json.dumps(args)
    if agent is not None:
        attrs["gen_ai.agent.name"] = agent
    return _span(
        f"execute_tool {tool}", trace=trace, span=span, parent=parent, start=start, attrs=attrs
    )


def _export(*spans: dict[str, Any], service: str = "billing-svc") -> dict[str, Any]:
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": [_kv("service.name", service)]},
                "scopeSpans": [{"scope": {"name": "test"}, "spans": list(spans)}],
            }
        ]
    }


def _dec(
    resource: str,
    *,
    at: datetime,
    decision: str = "allow",
    agent: str = "agent:billing-bot",
    action: str = "execute",
    did: str = "dec_1",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "record_type": "decision",
        "decision_id": did,
        "timestamp": at.isoformat(),
        "agent_id": agent,
        "action": action,
        "resource": resource,
        "decision": decision,
        **extra,
    }


# ── Parsing ────────────────────────────────────────────────────────────────


def test_parse_genai_tool_spans_and_inherit_agent_from_parent() -> None:
    agent_span = _span(
        "invoke_agent billing-bot",
        span="a" * 16,
        attrs={"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "billing-bot"},
        dur=10,
    )
    tool = _tool("lookup_invoice", span="b" * 16, parent="a" * 16, args={"invoice_id": "42"})
    spans, stats = parse_otlp_traces(json.dumps(_export(agent_span, tool)))
    assert stats.spans_read == 2
    assert stats.conventions == ["gen_ai"]
    assert len(spans) == 1
    s = spans[0]
    assert s.tool_name == "lookup_invoice"
    assert s.agent_name == "billing-bot"
    assert s.service_name == "billing-svc"
    assert s.arguments == {"invoice_id": "42"}
    assert s.trace_id == TRACE_A


def test_nested_mcp_span_under_tool_span_is_one_call() -> None:
    outer = _tool("search_issues", span="b" * 16)
    inner = _span(
        "tools/call search_issues",
        span="c" * 16,
        parent="b" * 16,
        attrs={"mcp.method.name": "tools/call"},
    )
    spans, stats = parse_otlp_traces(json.dumps(_export(outer, inner)))
    assert [s.tool_name for s in spans] == ["search_issues"]
    assert stats.nested_tool_spans_dropped == 1


def test_parse_jsonl_base64_ids_and_openinference() -> None:
    tid = base64.b64encode(bytes.fromhex(TRACE_B)).decode()
    sid = base64.b64encode(bytes.fromhex("d" * 16)).decode()
    sp = _span(
        "fetch_page",
        trace=tid,
        span=sid,
        attrs={
            "openinference.span.kind": "TOOL",
            "tool.name": "fetch_page",
            "input.value": json.dumps({"url": "https://example.com/x"}),
        },
    )
    line1 = json.dumps(_export(sp))
    line2 = json.dumps(_export(_tool("send_email", span="e" * 16, trace=TRACE_A)))
    spans, stats = parse_otlp_traces(f"{line1}\n\n{line2}\n")
    assert {s.tool_name for s in spans} == {"fetch_page", "send_email"}
    fetch = next(s for s in spans if s.tool_name == "fetch_page")
    assert fetch.trace_id == TRACE_B
    assert fetch.span_id == "d" * 16
    assert fetch.arguments == {"url": "https://example.com/x"}
    assert stats.conventions == ["gen_ai", "openinference"]


def test_unsafe_tool_names_are_rejected() -> None:
    bad = _tool("evil" + chr(0x202E) + "tool", span="b" * 16)
    spans, stats = parse_otlp_traces(json.dumps(_export(bad)))
    assert spans == []
    assert stats.rejected_spans == 1


@pytest.mark.parametrize(
    ("payload", "fragment"),
    [
        ("", "empty"),
        ("not json at all", "not JSON"),
        (json.dumps({"hello": "world"}), "resourceSpans"),
    ],
)
def test_bad_uploads_raise(payload: str, fragment: str) -> None:
    with pytest.raises(TraceParseError, match=fragment):
        parse_otlp_traces(payload)


def test_no_tool_spans_warns() -> None:
    spans, stats = parse_otlp_traces(json.dumps(_export(_span("http GET", span="b" * 16))))
    assert spans == []
    assert any("No tool-call spans" in w for w in stats.warnings)


# ── Matching ───────────────────────────────────────────────────────────────


def _analyze(spans_export: dict[str, Any], decisions: list[dict[str, Any]], **kw: Any):
    spans, stats = parse_otlp_traces(json.dumps(spans_export))
    return analyze_coverage(spans, decisions, agent_id="billing-bot", parse_stats=stats, **kw)


def test_resource_match_and_unguarded() -> None:
    exp = _export(
        _tool("lookup_invoice", span="b" * 16, start=T0),
        _tool("send_email", span="c" * 16, start=T0 + timedelta(minutes=5)),
    )
    decs = [_dec("mcp/billing/lookup_invoice", at=T0 + timedelta(milliseconds=200))]
    rep = _analyze(exp, decs)
    assert rep.summary.observed_calls == 2
    assert rep.summary.checked_calls == 1
    assert rep.summary.unguarded_calls == 1
    assert rep.summary.checked_by_confidence == {"resource": 1}
    assert [u.tool_name for u in rep.unguarded] == ["send_email"]
    statuses = {m.tool_name: (m.status, m.confidence) for m in rep.spans}
    assert statuses["lookup_invoice"] == ("allowed", "resource")
    assert statuses["send_email"] == ("unguarded", None)


def test_resource_match_from_arguments() -> None:
    exp = _export(_tool("run_query", span="b" * 16, args={"sql": "SELECT * FROM orders"}))
    decs = [_dec("table/orders", at=T0 + timedelta(milliseconds=100), action="read")]
    rep = _analyze(exp, decs)
    assert rep.spans[0].confidence == "resource"


def test_time_only_match_is_exclusive_for_concurrent_calls() -> None:
    exp = _export(
        _tool("tool_one", span="b" * 16, start=T0),
        _tool("tool_two", span="c" * 16, start=T0 + timedelta(milliseconds=100)),
    )
    # One decision whose resource names neither tool: it can back only one call.
    decs = [_dec("api/payments.example.com", at=T0 + timedelta(milliseconds=50))]
    rep = _analyze(exp, decs)
    assert rep.summary.checked_by_confidence == {"time": 1}
    assert rep.summary.unguarded_calls == 1
    assert any("time only" in c for c in rep.caveats)


def test_trace_id_match_wins() -> None:
    exp = _export(_tool("anything", span="b" * 16, trace=TRACE_A))
    decs = [_dec("table/x", at=T0 + timedelta(milliseconds=10), trace_id=TRACE_A)]
    rep = _analyze(exp, decs)
    assert rep.spans[0].confidence == "trace"


def test_decision_outside_window_does_not_match() -> None:
    exp = _export(_tool("lookup_invoice", span="b" * 16))
    decs = [_dec("mcp/billing/lookup_invoice", at=T0 + timedelta(seconds=30))]
    rep = _analyze(exp, decs)
    assert rep.summary.unguarded_calls == 1
    assert rep.summary.decisions_in_window == 0


def test_denied_requests_are_grouped_with_codes() -> None:
    exp = _export(
        _tool("refund", span="b" * 16, start=T0),
        _tool("refund", span="c" * 16, start=T0 + timedelta(seconds=10)),
    )
    cand = [{"code": "NO_GRANTS"}]
    decs = [
        _dec("mcp/billing/refund", at=T0, decision="deny", did="dec_a", candidates=cand),
        _dec(
            "mcp/billing/refund",
            at=T0 + timedelta(seconds=10),
            decision="deny",
            did="dec_b",
            candidates=cand,
        ),
    ]
    rep = _analyze(exp, decs)
    assert len(rep.denied) == 1
    d = rep.denied[0]
    assert (d.action, d.resource, d.calls) == ("execute", "mcp/billing/refund", 2)
    assert d.codes == ["NO_GRANTS"]
    assert d.example_decision_ids == ["dec_a", "dec_b"]
    assert all(m.status == "denied" for m in rep.spans)


def test_denied_counts_calls_not_decisions() -> None:
    exp = _export(_tool("refund", span="b" * 16))
    decs = [
        _dec("mcp/billing/refund", at=T0, decision="deny", did="dec_a"),
        _dec("mcp/billing/refund", at=T0 + timedelta(milliseconds=5), decision="deny", did="dec_b"),
    ]
    rep = _analyze(exp, decs)
    assert rep.denied[0].calls == 1
    assert rep.denied[0].example_decision_ids == ["dec_a", "dec_b"]


def test_other_agents_are_ignored_and_other_agents_decisions_do_not_match() -> None:
    exp = _export(
        _tool("lookup_invoice", span="b" * 16, agent="billing-bot"),
        _tool("lookup_invoice", span="c" * 16, agent="support-bot"),
    )
    decs = [
        _dec("mcp/billing/lookup_invoice", at=T0, agent="agent:support-bot"),
    ]
    rep = _analyze(exp, decs)
    assert rep.summary.other_agent_calls == 1
    assert rep.summary.observed_calls == 1
    assert rep.summary.unguarded_calls == 1


def test_unused_grants() -> None:
    exp = _export(_tool("lookup_invoice", span="b" * 16))
    decs = [_dec("mcp/billing/lookup_invoice", at=T0, matched_grants=["g_used"])]
    used = SimpleNamespace(
        grant_id="g_used", action="execute", resource="mcp/billing/*", execution_mode="standing"
    )
    unused = SimpleNamespace(
        grant_id="g_idle", action="read", resource="table/orders", execution_mode="standing"
    )
    later = SimpleNamespace(
        grant_id="g_later",
        action="read",
        resource="table/x",
        effective_from=T0 + timedelta(days=1),
        execution_mode="standing",
    )
    rep = _analyze(exp, decs, approved_grants=[used, unused, later])
    assert [g.grant_id for g in rep.unused_grants] == ["g_idle"]
    assert any("sampled" in c for c in rep.caveats)


def test_empty_agent_result() -> None:
    rep = scan_traces(json.dumps(_export(_span("x", span="b" * 16))), [], agent_id="billing-bot")
    assert rep.summary.observed_calls == 0
    assert rep.caveats


# ── UI route ───────────────────────────────────────────────────────────────


@pytest.fixture
def ui(oxigraph_tmp_path: Path) -> Iterator[tuple[httpx.Client, PermissionGraph, Any]]:
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=10.0,
        ) as c:
            yield c, graph, server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_ui_agents_and_telemetry_scan(ui: tuple[httpx.Client, PermissionGraph, Any]) -> None:
    client, graph, _server = ui
    r = client.post(
        "/api/grants/propose",
        json={
            "subject": "agent:billing-bot",
            "action": "execute",
            "resource": "mcp/billing/lookup_invoice",
            "execution_mode": "standing",
        },
    )
    assert r.status_code == 201, r.text
    gid = r.json()["grant_id"]
    r = client.post(f"/api/grants/{gid}/approve", json={"execution_mode": "standing"})
    assert r.status_code == 200, r.text

    start = datetime.now(UTC)
    graph.explain_access("agent:billing-bot", "execute", "mcp/billing/lookup_invoice")
    graph.explain_access("agent:billing-bot", "execute", "mcp/billing/refund")
    exp = _export(
        _tool("lookup_invoice", span="b" * 16, start=start - timedelta(milliseconds=50)),
        _tool("refund", span="c" * 16, start=start - timedelta(milliseconds=40)),
        _tool("send_email", span="d" * 16, start=start + timedelta(minutes=10)),
    )

    agents = client.get("/api/agents").json()["agents"]
    assert "agent:billing-bot" in agents

    r = client.post("/api/telemetry/scan", params={"agent": "billing-bot"}, content=json.dumps(exp))
    assert r.status_code == 200, r.text
    rep = r.json()
    assert rep["log_verified"] is True
    assert rep["summary"]["agent_id"] == "agent:billing-bot"
    assert rep["summary"]["observed_calls"] == 3
    assert rep["summary"]["unguarded_calls"] == 1
    assert [u["tool_name"] for u in rep["unguarded"]] == ["send_email"]
    assert [d["resource"] for d in rep["denied"]] == ["mcp/billing/refund"]
    assert rep["unused_grants"] == []
    assert rep["snippets"] is not None


def test_ui_telemetry_scan_rejects_bad_input(ui: tuple[httpx.Client, PermissionGraph, Any]) -> None:
    client, _graph, server = ui
    r = client.post("/api/telemetry/scan", params={"agent": "billing-bot"}, content=b"nope")
    assert r.status_code == 400
    assert r.json()["code"] == "bad_trace_file"

    r = client.post("/api/telemetry/scan", content=b"{}")
    assert r.status_code == 400

    r = client.post("/api/telemetry/scan", params={"agent": "billing-bot"}, content=b"")
    assert r.status_code == 400

    base = f"http://127.0.0.1:{server.server_address[1]}"
    r = httpx.post(f"{base}/api/telemetry/scan", params={"agent": "x"}, content=b"{}")
    assert r.status_code == 401


def test_ui_telemetry_scan_size_limit(
    ui: tuple[httpx.Client, PermissionGraph, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_rac import trace_coverage

    monkeypatch.setattr(trace_coverage, "MAX_TRACE_BYTES", 10)
    client, _graph, _server = ui
    r = client.post("/api/telemetry/scan", params={"agent": "billing-bot"}, content=b"x" * 100)
    assert r.status_code == 413


def test_ui_html_has_activity_tab() -> None:
    html = (
        Path(__file__).resolve().parent.parent / "src" / "agent_rac" / "ui_static" / "index.html"
    ).read_text()
    assert 'data-arg="activity"' in html
    assert 'data-action="runTelemetryScan"' in html
    assert "proposeFromTelemetry" in html


# ── Review regressions ─────────────────────────────────────────────────────


def test_guarded_call_does_not_vouch_for_a_retry() -> None:
    exp = _export(
        _tool("send_email", span="b" * 16, start=T0),
        _tool("send_email", span="c" * 16, start=T0 + timedelta(milliseconds=1500)),
    )
    decs = [_dec("mcp/mail/send_email", at=T0 + timedelta(milliseconds=10))]
    rep = _analyze(exp, decs)
    assert rep.summary.checked_calls == 1
    assert rep.summary.unguarded_calls == 1
    by_span = {m.span_id: m.status for m in rep.spans}
    assert by_span["b" * 16] == "allowed"
    assert by_span["c" * 16] == "unguarded"


def test_trace_match_is_exclusive_too() -> None:
    exp = _export(
        _tool("a", span="b" * 16, start=T0),
        _tool("b", span="c" * 16, start=T0 + timedelta(milliseconds=500)),
    )
    decs = [_dec("table/x", at=T0 + timedelta(milliseconds=5), trace_id=TRACE_A)]
    rep = _analyze(exp, decs)
    assert rep.summary.checked_calls == 1


def test_nested_call_to_a_different_tool_is_kept() -> None:
    outer = _tool("run_workflow", span="b" * 16)
    inner = _tool("delete_db", span="c" * 16, parent="b" * 16)
    spans, stats = parse_otlp_traces(json.dumps(_export(outer, inner)))
    assert sorted(s.tool_name for s in spans) == ["delete_db", "run_workflow"]
    assert stats.nested_tool_spans_dropped == 0


def test_agent_names_compare_loosely_and_untagged_calls_are_flagged() -> None:
    exp = _export(
        _tool("x", span="b" * 16, agent="Billing Bot"),
        _tool("y", span="c" * 16, agent="billing_bot"),
        _tool("z", span="d" * 16),
        _tool("w", span="e" * 16, agent="support-bot"),
    )
    rep = _analyze(exp, [])
    assert rep.summary.observed_calls == 3
    assert rep.summary.untagged_calls == 1
    assert rep.summary.other_agent_calls == 1
    assert any("no agent name" in c for c in rep.caveats)


def test_denied_call_that_ran_without_error_is_flagged() -> None:
    ok = _tool("refund", span="b" * 16, start=T0)
    failed = _tool("refund", span="c" * 16, start=T0 + timedelta(seconds=10))
    failed["status"] = {"code": 2}
    decs = [
        _dec("mcp/billing/refund", at=T0, decision="deny", did="dec_a"),
        _dec("mcp/billing/refund", at=T0 + timedelta(seconds=10), decision="deny", did="dec_b"),
    ]
    rep = _analyze(_export(ok, failed), decs)
    assert rep.denied[0].calls == 2
    assert rep.denied[0].ran_without_error == 1
    assert any("may have run anyway" in c for c in rep.caveats)


def test_time_only_match_looks_only_near_the_start() -> None:
    long_call = _span(
        "execute_tool slow",
        span="b" * 16,
        dur=600,
        attrs={"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "slow"},
    )
    decs = [_dec("table/unrelated", at=T0 + timedelta(minutes=5))]
    rep = _analyze(_export(long_call), decs)
    assert rep.summary.unguarded_calls == 1


@pytest.mark.parametrize(
    "payload",
    [
        (
            '{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"execute_tool t",'
            '"startTimeUnixNano":1e400,"attributes":[{"key":"gen_ai.operation.name",'
            '"value":{"stringValue":"execute_tool"}}]}]}]}]}'
        ),
        '{"resourceSpans":[{"resource":"x","scopeSpans":[]}]}',
        '{"resourceSpans":[{"scopeSpans":[{"spans":5}]}]}',
        '{"resourceSpans":[{"scopeSpans":"nope"}]}',
    ],
)
def test_malformed_shapes_do_not_crash(payload: str) -> None:
    spans, _stats = parse_otlp_traces(payload)
    assert spans == []


def test_deeply_nested_json_is_a_parse_error() -> None:
    with pytest.raises(TraceParseError):
        parse_otlp_traces("[" * 100_000 + "]" * 100_000)
