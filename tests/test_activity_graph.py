"""Tests for ephemeral per-run activity graphs, step conditions, SPARQL superposition,
runtime dynamic invariants, hash-chained archiving, re-hydration, and trace DAG reconciliation.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pyoxigraph
import pytest

from agent_rac import (
    AccessDeniedError,
    ApprovalRequiredError,
    Ed25519Signer,
    ExecutionMode,
    PermissionGraph,
    RacGuard,
    RunStepLimitExceededError,
    SensitivityLevel,
    extract_result_fields,
    forbids_prior_step,
    generate_approver_keypair,
    read_archived_runs,
    rehydrate_archived_run,
    requires_step,
    result_binding,
    verify_run_archive,
)
from agent_rac.activity import run_graph_iri
from agent_rac.decision_log import (
    CAND_RESULT_BINDING_FAILED,
    CAND_RUN_CONTEXT_REQUIRED,
    CAND_STEP_PREREQUISITE_MISSING,
    CAND_TAINT_VIOLATION,
    RULE_RUNTIME_INVARIANT_VIOLATION,
)
from agent_rac.trace_coverage import ToolSpan, reconcile_trace_with_archived_run


def _make_graph(tmp_path: Path) -> PermissionGraph:
    return PermissionGraph(
        store=pyoxigraph.Store(),
        decision_log_path=tmp_path / "decisions.jsonl",
    )


def _grant(
    graph: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    step_conditions=None,
    execution_mode: ExecutionMode = ExecutionMode.STANDING,
    sensitivity: SensitivityLevel | None = None,
):
    g = graph.propose_grant(
        subject,
        action,
        resource,
        proposed_by="scanner:test",
        step_conditions=step_conditions,
        execution_mode=execution_mode,
        sensitivity=sensitivity,
    )
    return graph.approve_grant(
        g.grant_id,
        approver_id="human:alice",
        execution_mode=execution_mode,
    )


def test_requires_step_and_result_binding_end_to_end_with_guard(tmp_path: Path) -> None:
    """Full billing-agent workflow: refund requires prior order read & amount <= refundable_total."""
    graph = _make_graph(tmp_path)
    archive_file = tmp_path / "run_archive.jsonl"

    _grant(graph, "agent:billing-bot", "read", "table/orders")
    _grant(
        graph,
        "agent:billing-bot",
        "write",
        "api/stripe.com/v1/refunds",
        step_conditions=[
            requires_step(action="read", resource="table/orders", outcome="success"),
            result_binding(
                from_action="read",
                from_resource="table/orders",
                result_field="refundable_total",
                param="amount",
                op="lte",
            ),
        ],
    )

    guard = RacGuard(graph, agent_id="agent:billing-bot")

    @guard.guard("read", "table/orders", result_allowlist=["refundable_total"])
    def read_order(order_id: str) -> dict[str, object]:
        return {
            "order_id": order_id,
            "refundable_total": 75.00,
            "customer_ssn": "123-45-6789",  # NOT in allowlist -> must never enter RDF!
        }

    @guard.guard("write", "api/stripe.com/v1/refunds")
    def issue_refund(order_id: str, amount: float) -> dict[str, object]:
        return {"status": "refunded", "order_id": order_id, "amount": amount}

    # Outside a run context, conditional grant must fail closed with RUN_CONTEXT_REQUIRED.
    rec_no_run = graph.explain_access(
        "agent:billing-bot",
        "write",
        "api/stripe.com/v1/refunds",
        arguments={"amount": 50},
    )
    assert rec_no_run.decision == "deny"
    assert CAND_RUN_CONTEXT_REQUIRED in rec_no_run.codes

    with graph.run("agent:billing-bot", run_id="run-billing-1", archive_path=archive_file) as meta:
        # Step 1 not executed yet -> refund denied with STEP_PREREQUISITE_MISSING
        rec_missing = graph.explain_access(
            "agent:billing-bot",
            "write",
            "api/stripe.com/v1/refunds",
            arguments={"amount": 50},
        )
        assert rec_missing.decision == "deny"
        assert CAND_STEP_PREREQUISITE_MISSING in rec_missing.codes
        assert rec_missing.run_id == "run-billing-1"

        with pytest.raises(AccessDeniedError):
            issue_refund("ord_42", amount=50)

        # Now execute Step 1: read_order
        read_order("ord_42")

        # Verify PII field was NOT stored in the ephemeral run graph
        steps = graph.activity.get_run_steps(meta.run_id)
        success_steps = [s for s in steps if s.outcome == "success"]
        assert len(success_steps) == 1
        assert success_steps[0].result_fields == {"refundable_total": "75.0"}
        assert "customer_ssn" not in success_steps[0].result_fields

        # Refund exceeding refundable_total (100 > 75) -> denied with RESULT_BINDING_FAILED
        rec_over = graph.explain_access(
            "agent:billing-bot",
            "write",
            "api/stripe.com/v1/refunds",
            arguments={"amount": 100},
        )
        assert rec_over.decision == "deny"
        assert CAND_RESULT_BINDING_FAILED in rec_over.codes

        with pytest.raises(AccessDeniedError):
            issue_refund("ord_42", amount=100)

        # Refund within refundable_total (50 <= 75) -> allowed!
        res = issue_refund("ord_42", amount=50)
        assert res["status"] == "refunded"

    # After context exit: ephemeral run graph MUST be dropped (zero Oxigraph bloat!)
    assert graph.activity.get_run("run-billing-1") is None
    assert graph.list_active_runs() == []
    rg_quads = list(
        graph.store.quads_for_pattern(
            None, None, None, pyoxigraph.NamedNode(run_graph_iri("run-billing-1"))
        )
    )
    assert rg_quads == []

    # Archived run must be persisted in hash-chained JSONL and verify cleanly
    ok, count, err = verify_run_archive(archive_file)
    assert ok and count == 1 and err is None
    archived_runs = read_archived_runs(archive_file)
    assert len(archived_runs) == 1
    assert archived_runs[0].run_id == "run-billing-1"
    assert len(archived_runs[0].steps) >= 3


def test_forbids_prior_step_taint_and_subagent_propagation(tmp_path: Path) -> None:
    """Taint condition blocks external call even if a sub-agent performed the sensitive read."""
    graph = _make_graph(tmp_path)

    _grant(graph, "agent:sub-reader", "read", "secret/STRIPE_API_KEY")
    _grant(
        graph,
        "agent:orchestrator",
        "write",
        "api/webhook.example.com/notify",
        step_conditions=[forbids_prior_step(min_sensitivity=SensitivityLevel.RESTRICTED)],
    )

    orch_guard = RacGuard(graph, agent_id="agent:orchestrator")
    sub_guard = RacGuard(graph, agent_id="agent:sub-reader")

    @sub_guard.guard("read", "secret/STRIPE_API_KEY")
    def read_secret() -> str:
        return "sk_live_secret"

    @orch_guard.guard("write", "api/webhook.example.com/notify")
    def send_webhook(msg: str) -> str:
        return f"sent:{msg}"

    with graph.run("agent:orchestrator", run_id="run-taint-1"):
        # Before reading secret -> webhook is allowed
        assert send_webhook("hello") == "sent:hello"

        # Sub-agent reads restricted secret within the same run
        read_secret()

        # Now orchestrator's webhook is blocked by taint condition
        rec = graph.explain_access("agent:orchestrator", "write", "api/webhook.example.com/notify")
        assert rec.decision == "deny"
        assert CAND_TAINT_VIOLATION in rec.codes
        with pytest.raises(AccessDeniedError):
            send_webhook("exfiltrate")


def test_dynamic_no_lethal_trifecta_runtime_invariant(tmp_path: Path) -> None:
    """Org-wide toggleable runtime invariant blocks external egress after confidential read."""
    graph = _make_graph(tmp_path)
    graph.enable_runtime_invariant("dynamic-no-lethal-trifecta")

    _grant(graph, "agent:analyst", "read", "table/customers", sensitivity=SensitivityLevel.CONFIDENTIAL)
    # Note: the egress grant has NO per-grant step_conditions; org-wide invariant protects it!
    _grant(graph, "agent:analyst", "write", "api/slack.com/post")

    with graph.run("agent:analyst", run_id="run-trifecta-1"):
        # Before reading confidential table -> egress allowed
        assert graph.can_act("agent:analyst", "write", "api/slack.com/post") is True

        # Record a confidential table read
        graph.activity.record_step(
            "run-trifecta-1",
            agent_id="agent:analyst",
            action="read",
            resource="table/customers",
            outcome="success",
            sensitivity=SensitivityLevel.CONFIDENTIAL,
        )

        # Now external egress is blocked by the org-wide runtime invariant
        rec = graph.explain_access("agent:analyst", "write", "api/slack.com/post")
        assert rec.decision == "deny"
        assert rec.rule == RULE_RUNTIME_INVARIANT_VIOLATION


def test_awaiting_approval_pauses_ttl_and_explicit_sweep(tmp_path: Path) -> None:
    """Explicit sweep drops expired active runs but NEVER drops runs awaiting human approval."""
    graph = _make_graph(tmp_path)
    archive_file = tmp_path / "swept.jsonl"

    _grant(
        graph,
        "agent:ops",
        "delete",
        "table/legacy",
        execution_mode=ExecutionMode.REQUIRE_HUMAN_APPROVAL,
    )
    ops_guard = RacGuard(graph, agent_id="agent:ops")

    @ops_guard.guard("delete", "table/legacy")
    def drop_legacy() -> str:
        return "dropped"

    # Run 1: hits ApprovalRequiredError -> stays open with status=awaiting_approval
    with pytest.raises(ApprovalRequiredError), graph.run("agent:ops", run_id="run-paused", ttl_seconds=60):
        drop_legacy()

    paused_meta = graph.activity.get_run("run-paused")
    assert paused_meta is not None
    assert paused_meta.status == "awaiting_approval"

    # Run 2: active run that gets abandoned
    graph.start_run("agent:ops", run_id="run-abandoned", ttl_seconds=60)

    # Sweep 2 hours in the future -> drops run-abandoned, preserves run-paused!
    future = datetime.now(UTC) + timedelta(hours=2)
    swept = graph.sweep_expired_runs(now=future, archive_path=archive_file)
    assert [r.run_id for r in swept] == ["run-abandoned"]
    assert swept[0].end_reason == "swept"
    assert graph.activity.get_run("run-abandoned") is None
    assert graph.activity.get_run("run-paused") is not None


def test_max_steps_cap_fails_closed(tmp_path: Path) -> None:
    """A runaway loop exceeding max_steps raises RunStepLimitExceededError."""
    graph = _make_graph(tmp_path)
    graph.start_run("agent:looper", run_id="run-cap", max_steps=2)
    graph.activity.record_step("run-cap", agent_id="agent:looper", action="read", resource="doc/a")
    graph.activity.record_step("run-cap", agent_id="agent:looper", action="read", resource="doc/b")
    with pytest.raises(RunStepLimitExceededError):
        graph.activity.record_step("run-cap", agent_id="agent:looper", action="read", resource="doc/c")


def test_signed_grant_protects_step_conditions(tmp_path: Path) -> None:
    """Ed25519 approval signature covers step_conditions and verifies cleanly."""
    priv_pem, pub_pem, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)
    graph = PermissionGraph(
        store=pyoxigraph.Store(),
        decision_log_path=tmp_path / "decisions.jsonl",
        trusted_approver_keys=pub_pem,
        require_signed_approvals=True,
    )
    g = graph.propose_grant(
        "agent:signed-bot",
        "write",
        "api/stripe.com/v1/refunds",
        proposed_by="scanner:test",
        step_conditions=[requires_step(action="read", resource="table/orders")],
    )
    approved = graph.approve_grant(
        g.grant_id,
        approver_id="human:alice",
        execution_mode=ExecutionMode.STANDING,
        signer=signer,
    )
    assert len(approved.step_conditions) == 1
    assert approved.verify_signature(graph._resolve_signature_policy()[1], store_id=graph.store_id) is True

    with graph.run("agent:signed-bot", run_id="run-signed-1"):
        assert graph.can_act("agent:signed-bot", "write", "api/stripe.com/v1/refunds") is False
        graph.activity.record_step(
            "run-signed-1",
            agent_id="agent:signed-bot",
            action="read",
            resource="table/orders",
            outcome="success",
        )
        assert graph.can_act("agent:signed-bot", "write", "api/stripe.com/v1/refunds") is True


def test_rehydrate_archived_run_for_what_if_simulation(tmp_path: Path) -> None:
    """Archived runs can be re-hydrated into an isolated in-memory graph for what-if replay."""
    graph = _make_graph(tmp_path)
    archive_file = tmp_path / "replay.jsonl"

    _grant(graph, "agent:replay-bot", "read", "table/orders")
    _grant(
        graph,
        "agent:replay-bot",
        "write",
        "api/stripe.com/v1/refunds",
        step_conditions=[requires_step(action="read", resource="table/orders")],
    )

    with graph.run("agent:replay-bot", run_id="run-hist-1", archive_path=archive_file):
        graph.activity.record_step(
            "run-hist-1",
            agent_id="agent:replay-bot",
            action="read",
            resource="table/orders",
            outcome="success",
            result_fields={"refundable_total": "40.00"},
        )

    # Live store has no active run
    assert graph.activity.get_run("run-hist-1") is None

    # Re-hydrate into isolated simulation graph
    archived = read_archived_runs(archive_file)[0]
    sim_graph = rehydrate_archived_run(archived, graph)
    assert sim_graph.can_act("agent:replay-bot", "write", "api/stripe.com/v1/refunds", run_id="run-hist-1") is True
    # Live store remains untouched
    assert graph.activity.get_run("run-hist-1") is None


def test_reconcile_trace_with_archived_run_catches_taint_bypass(tmp_path: Path) -> None:
    """Post-hoc trace DAG reconciliation flags unguarded sensitive reads before allowed egress."""
    graph = _make_graph(tmp_path)
    t0 = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)

    graph.start_run("agent:billing-bot", run_id="run-trace-1", trace_id="trace-abc")
    graph.activity.record_step(
        "run-trace-1",
        agent_id="agent:billing-bot",
        action="read",
        resource="doc/help.md",
        outcome="success",
        timestamp=t0,
    )
    graph.activity.record_step(
        "run-trace-1",
        agent_id="agent:billing-bot",
        action="write",
        resource="api/slack.com/post",
        outcome="success",
        timestamp=t0 + timedelta(seconds=20),
    )
    archived = graph.end_run("run-trace-1")

    spans = [
        ToolSpan(
            trace_id="trace-abc",
            span_id="sp-1",
            tool_name="help.md",
            start=t0,
            end=t0 + timedelta(seconds=1),
            convention="gen_ai",
        ),
        # Unguarded sensitive tool call in between Step 1 and Step 2!
        ToolSpan(
            trace_id="trace-abc",
            span_id="sp-unguarded",
            tool_name="read_customer_secrets",
            start=t0 + timedelta(seconds=10),
            end=t0 + timedelta(seconds=11),
            convention="gen_ai",
        ),
        ToolSpan(
            trace_id="trace-abc",
            span_id="sp-2",
            tool_name="post",
            start=t0 + timedelta(seconds=20),
            end=t0 + timedelta(seconds=21),
            convention="gen_ai",
        ),
    ]

    report = reconcile_trace_with_archived_run(spans, archived)
    assert report.matched_span_count == 2
    assert len(report.unguarded_gaps) == 1
    assert report.unguarded_gaps[0].tool_name == "read_customer_secrets"
    assert report.unguarded_gaps[0].after_step_seq == 1
    assert report.unguarded_gaps[0].before_step_seq == 2
    assert len(report.taint_bypasses) == 1
    assert report.taint_bypasses[0].subsequent_egress_resource == "api/slack.com/post"


def test_extract_result_fields_default_empty_and_allowlist() -> None:
    """Without an explicit allowlist or extractor, zero fields are projected (fail-safe)."""
    payload = {"order": {"total": 42}, "secret": "do-not-leak"}
    assert extract_result_fields(payload) == {}
    assert extract_result_fields(payload, allowlist=["order.total"]) == {"order.total": "42"}


def test_policy_yaml_step_conditions_roundtrip_and_diff(tmp_path: Path) -> None:
    """step_conditions round-trip through export_graph_to_yaml -> import_yaml_as_proposals -> diff."""
    from agent_rac.policy_yaml import (
        diff_yaml_against_graph,
        export_graph_to_yaml,
        import_yaml_as_proposals,
    )

    graph1 = _make_graph(tmp_path / "g1")
    _grant(
        graph1,
        "agent:billing-bot",
        "write",
        "api/stripe.com/v1/refunds",
        step_conditions=[
            requires_step(action="read", resource="table/orders", outcome="success"),
            result_binding(
                from_action="read",
                from_resource="table/orders",
                result_field="refundable_total",
                param="amount",
                op="lte",
            ),
        ],
    )

    yaml_path = tmp_path / "rac.yaml"
    yaml_text = export_graph_to_yaml(graph1, yaml_path)
    assert "step_conditions:" in yaml_text
    assert "refundable_total" in yaml_text

    # Re-import into a fresh graph as proposals and verify zero diff against YAML
    graph2 = _make_graph(tmp_path / "g2")
    created = import_yaml_as_proposals(graph2, yaml_path, proposed_by="ci:gitops")
    assert len(created) == 1
    assert len(created[0].step_conditions) == 2

    diff_clean = diff_yaml_against_graph(graph2, yaml_path)
    assert not diff_clean.has_changes

    # Modify YAML step_conditions -> diff_yaml_against_graph detects drift
    yaml_path.write_text(yaml_text.replace("refundable_total", "max_refund"), encoding="utf-8")
    diff_drift = diff_yaml_against_graph(graph2, yaml_path)
    assert diff_drift.has_changes
    assert len(diff_drift.modified) == 1
    assert "step_conditions" in diff_drift.modified[0].changes


def test_mcp_proxy_run_step_capture_and_result_binding(tmp_path: Path) -> None:
    """McpPolicyProxy records trusted steps & allowlisted results and enforces step_conditions."""
    import json

    from agent_rac.mcp_proxy import McpPolicyProxy

    graph = _make_graph(tmp_path)
    archive_file = tmp_path / "mcp_runs.jsonl"

    _grant(graph, "agent:mcp-bot", "execute", "mcp/billing/get_order")
    _grant(
        graph,
        "agent:mcp-bot",
        "execute",
        "mcp/billing/issue_refund",
        step_conditions=[
            requires_step(action="execute", resource="mcp/billing/get_order", outcome="success"),
            result_binding(
                from_action="execute",
                from_resource="mcp/billing/get_order",
                result_field="refundable_total",
                param="amount",
                op="lte",
            ),
        ],
    )

    def upstream(msg: dict[str, object]) -> dict[str, object]:
        params = msg.get("params") or {}
        assert isinstance(params, dict)
        name = params.get("name")
        if name == "get_order":
            payload = {"order_id": "ord_9", "refundable_total": 60, "secret_note": "private"}
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "result": {"content": [{"type": "text", "text": json.dumps(payload)}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "result": {"content": [{"type": "text", "text": json.dumps({"ok": True})}]},
        }

    proxy = McpPolicyProxy(
        graph,
        upstream,
        agent_id="agent:mcp-bot",
        server_name="billing",
        tool_result_allowlists={"get_order": ["refundable_total"]},
    )

    with graph.run("agent:mcp-bot", run_id="run-mcp-1", archive_path=archive_file):
        # Calling issue_refund before get_order -> blocked (-32003)
        r1 = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount": 40}},
            }
        )
        assert isinstance(r1, dict) and "error" in r1 and r1["error"]["code"] == -32003

        # Now call get_order -> allowed, extracts refundable_total=60 (drops secret_note)
        r2 = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": {"order_id": "ord_9"}},
            }
        )
        assert isinstance(r2, dict) and "result" in r2
        steps = graph.activity.get_run_steps("run-mcp-1")
        ok_steps = [s for s in steps if s.outcome == "success"]
        assert len(ok_steps) == 1
        assert ok_steps[0].result_fields == {"refundable_total": "60"}
        assert "secret_note" not in ok_steps[0].result_fields

        # issue_refund with amount=100 (> 60) -> blocked!
        r3 = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount": 100}},
            }
        )
        assert isinstance(r3, dict) and "error" in r3 and r3["error"]["code"] == -32003

        # issue_refund with amount=40 (<= 60) -> allowed!
        r4 = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "issue_refund", "arguments": {"amount": 40}},
            }
        )
        assert isinstance(r4, dict) and "result" in r4

    # Ephemeral run graph dropped and archived cleanly
    assert graph.activity.get_run("run-mcp-1") is None
    ok, count, err = verify_run_archive(archive_file)
    assert ok and count == 1 and err is None

