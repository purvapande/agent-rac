"""Decision records: one test per refusal code, approval_required, and the always-on log.

Covers the approved design:
- every whole-request stop (rule) and every per-grant refusal (candidate) has its own code;
- approval_required is its own outcome in the evaluator, the tool proxy and the function guard;
- agents get a decision_id, never the reasons;
- the log is always on, falls back to a hash-chained spool, replays it automatically,
  and stops the system when neither can be written.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyoxigraph
import pytest

from agent_rac import decision_log as dl
from agent_rac import grants as G
from agent_rac.decision_log import (
    DecisionLog,
    DecisionLogSpoolWarning,
    DecisionLogUnavailableError,
    DecisionRecord,
    read_chain,
)
from agent_rac.graph import PermissionGraph
from agent_rac.guard import AccessDeniedError, ApprovalRequiredError, RacGuard
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import (
    ACCESS_DENIED_ERROR_CODE,
    APPROVAL_REQUIRED_ERROR_CODE,
    McpPolicyProxy,
)
from agent_rac.signing import Ed25519Signer, generate_approver_keypair

_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)


# ── helpers ───────────────────────────────────────────────────────────────────


def _approve(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    mode: str = "standing",
    **kwargs: Any,
) -> G.GrantNode:
    with G.proposer_for(pg, subject, "scanner", created_by="human:test") as by:
        p = pg.propose_grant(subject, action, resource, proposed_by=by)
    return pg.approve_grant(p.grant_id, "human:alice", execution_mode=mode, **kwargs)


def _replace(pg: PermissionGraph, iri: str, pred: str, *values: str) -> None:
    node = pyoxigraph.NamedNode(iri)
    p = pyoxigraph.NamedNode(pred)
    for q in list(pg.store.quads_for_pattern(node, p, None, _GRAPH)):
        pg.store.remove(q)
    for v in values:
        pg.store.add(pyoxigraph.Quad(node, p, pyoxigraph.Literal(v), _GRAPH))


def _signed_graph(tmp_path: Path, **extra: Any) -> tuple[PermissionGraph, str]:
    priv, pub, _ = generate_approver_keypair()
    pg = PermissionGraph(
        trusted_approver_keys=[pub],
        approval_signer=Ed25519Signer(priv),
        revocation_watermark_path=tmp_path / "wm",
        **extra,
    )
    return pg, pub


def _codes(rec: DecisionRecord) -> list[str]:
    return [c.code for c in rec.candidates]


def _logged(pg: PermissionGraph, decision_id: str) -> dict[str, Any]:
    for r in pg.decision_log.records():
        if r.get("decision_id") == decision_id and r.get("record_type") == "decision":
            return r
    raise AssertionError(f"decision {decision_id} not in log")


class _MockServer:
    def __call__(self, msg: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}


def _tool_call(name: str, args: dict[str, Any] | None = None, mid: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": mid,
        "method": "tools/call",
        "params": {"name": name, "arguments": args or {}},
    }


# ── Whole-request stops (rule codes) ──────────────────────────────────────────


def test_rule_invalid_resource(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("agent:a", "read", "table/../secrets")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_INVALID_RESOURCE
    assert rec.candidates == []


def test_rule_invalid_subject_chars(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("agent:a\u200bb", "read", "table/orders")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_INVALID_SUBJECT_CHARS


def test_rule_invalid_subject(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("   ", "read", "table/orders")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_INVALID_SUBJECT


def test_rule_control_plane_protected(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("agent:a", "write", "table/audit_log")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_CONTROL_PLANE_PROTECTED


@pytest.mark.parametrize(
    "resource",
    ["table/rac_grants", "table/signing_keys", "table/revocation_list", "table/decision_log"],
)
@pytest.mark.parametrize("action", ["read", "write", "execute"])
def test_rule_permission_system_protected(
    oxigraph_tmp_path: Path, resource: str, action: str
) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("agent:a", action, resource)
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_PERMISSION_SYSTEM_PROTECTED


def test_rule_no_trusted_keys(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph(require_signed_approvals=True)
    rec = pg.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_NO_TRUSTED_KEYS
    assert rec.policy["require_signed"] is True


def test_rule_revocation_list_unverified(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    pg, _ = _signed_graph(tmp_path)
    _approve(pg, "agent:a", "read", "table/orders")
    assert pg.evaluate_access("agent:a", "read", "table/orders") == "allow"
    (tmp_path / "wm").write_text("not-a-number", encoding="utf-8")
    fresh = PermissionGraph(
        trusted_approver_keys=pg._trusted_approver_keys_arg,
        revocation_watermark_path=tmp_path / "wm",
    )
    rec = fresh.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_REVOCATION_LIST_UNVERIFIED


def test_rule_grant_tampered(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:a", "read", "table/orders")
    _replace(pg, g.iri, G.P_EXECUTION_MODE, "bogus")
    rec = pg.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert rec.rule == dl.RULE_GRANT_TAMPERED
    assert g.grant_id in (rec.rule_detail or "")


def test_rule_input_rejected(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("agent:a", "not-a-real-action", "table/orders")
    assert rec.decision == "deny"
    assert rec.decided_by == "input_rejected"
    assert rec.rule == dl.RULE_INPUT_REJECTED
    # evaluate_access keeps its old contract: a plain string, no exception.
    assert pg.evaluate_access("agent:a", "not-a-real-action", "table/orders") == "deny"


# ── Per-grant refusals (candidate codes) ──────────────────────────────────────


def test_candidate_no_grants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rec = pg.explain_access("agent:nobody", "read", "table/orders")
    assert rec.decision == "deny"
    assert rec.rule is None
    assert _codes(rec) == [dl.CAND_NO_GRANTS]


def test_candidate_subject_mismatch(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pg = PermissionGraph()
    other = _approve(pg, "agent:other", "read", "table/orders")
    # A multi-subject node is normally tampering (R7); feed one untampered foreign grant in.
    monkeypatch.setattr(
        G.GrantStore, "_hydrate_active_candidate_grants", lambda self, subj: [other]
    )
    rec = pg.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_SUBJECT_MISMATCH]
    assert rec.candidates[0].grant_id == other.grant_id


def test_candidate_revoked(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    pg, _ = _signed_graph(tmp_path)
    g = _approve(pg, "agent:a", "read", "table/orders")
    pg.revoke_grant(g.grant_id, "human:alice")
    rec = pg.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_REVOKED]


def test_candidate_outside_window(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    start = datetime.now(UTC) + timedelta(days=2)
    _approve(
        pg,
        "agent:a",
        "read",
        "table/orders",
        effective_from=start,
        effective_until=start + timedelta(days=1),
    )
    rec = pg.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_OUTSIDE_WINDOW]


def test_candidate_signature_invalid(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    unsigned = PermissionGraph()
    _approve(unsigned, "agent:a", "read", "table/orders")
    enf, _ = _signed_graph(tmp_path)
    rec = enf.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_SIGNATURE_INVALID]


def test_candidate_ttl_exceeded(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")  # no end date
    enf = PermissionGraph(max_approval_ttl_seconds=3600)
    rec = enf.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_TTL_EXCEEDED]


def test_candidate_resource_no_match(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:a", "read", "table/orders")
    rec = pg.explain_access("agent:a", "read", "table/users")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_RESOURCE_NO_MATCH]
    assert rec.candidates[0].grant_id == g.grant_id
    assert rec.candidates[0].grant_resource == "table/orders"


def test_candidate_inherit_refused(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "code/src/*")
    assert pg.evaluate_access("agent:a", "read", "code/src/main.py") == "allow"
    rec = pg.explain_access("agent:a", "read", "code/src/.env")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_INHERIT_REFUSED]
    assert rec.candidates[0].detail  # the human-readable reason is kept, not thrown away


def test_candidate_action_too_low(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    rec = pg.explain_access("agent:a", "write", "table/orders")
    assert rec.decision == "deny"
    assert _codes(rec) == [dl.CAND_ACTION_TOO_LOW]


def test_every_code_is_covered_by_a_test() -> None:
    covered_rules = {
        dl.RULE_INVALID_RESOURCE,
        dl.RULE_INVALID_SUBJECT_CHARS,
        dl.RULE_INVALID_SUBJECT,
        dl.RULE_CONTROL_PLANE_PROTECTED,
        dl.RULE_PERMISSION_SYSTEM_PROTECTED,
        dl.RULE_NO_TRUSTED_KEYS,
        dl.RULE_REVOCATION_LIST_UNVERIFIED,
        dl.RULE_GRANT_TAMPERED,
        dl.RULE_INPUT_REJECTED,
        dl.RULE_RUNTIME_INVARIANT_VIOLATION,
        dl.RULE_LINKED_RESOURCE,  # tests/test_agent_bypass.py
    }
    covered_candidates = {
        dl.CAND_SUBJECT_MISMATCH,
        dl.CAND_REVOKED,
        dl.CAND_OUTSIDE_WINDOW,
        dl.CAND_SIGNATURE_INVALID,
        dl.CAND_TTL_EXCEEDED,
        dl.CAND_RESOURCE_NO_MATCH,
        dl.CAND_INHERIT_REFUSED,
        dl.CAND_ACTION_TOO_LOW,
        dl.CAND_RUN_CONTEXT_REQUIRED,
        dl.CAND_STEP_PREREQUISITE_MISSING,
        dl.CAND_TAINT_VIOLATION,
        dl.CAND_RESULT_BINDING_FAILED,
        dl.CAND_NO_GRANTS,
    }
    # Adding a new code without a test above fails here.
    assert set(dl.RULE_CODES) == covered_rules
    assert set(dl.CANDIDATE_CODES) == covered_candidates


def test_all_refusals_are_kept_not_just_one(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    _approve(pg, "agent:a", "read", "table/users")
    rec = pg.explain_access("agent:a", "write", "table/orders")
    assert sorted(_codes(rec)) == sorted([dl.CAND_ACTION_TOO_LOW, dl.CAND_RESOURCE_NO_MATCH])


# ── Allow and approval_required ───────────────────────────────────────────────


def test_allow_record_lists_matched_grant(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:a", "read", "table/orders")
    rec = pg.explain_access("agent:a", "read", "table/orders")
    assert rec.decision == "allow"
    assert rec.decided_by == "agent"
    assert rec.matched_grants == [g.grant_id]
    assert rec.codes == []


def test_approval_required_record(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    standing = _approve(pg, "agent:a", "read", "code/src/*")
    stop = _approve(pg, "agent:a", "read", "code/src/deploy.py", mode="require_human_approval")
    assert pg.evaluate_access("agent:a", "read", "code/src/main.py") == "allow"
    rec = pg.explain_access("agent:a", "read", "code/src/deploy.py")
    assert rec.decision == "approval_required"
    assert set(rec.matched_grants) == {standing.grant_id, stop.grant_id}
    modes = {c.grant_id: c.execution_mode for c in rec.candidates}
    assert modes[stop.grant_id] == "require_human_approval"
    assert pg.evaluate_access("agent:a", "read", "code/src/deploy.py") == "approval_required"


def test_approval_required_decided_by_user(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    _approve(pg, "user:bob", "read", "table/orders", mode="require_human_approval")
    rec = pg.explain_access("agent:a", "read", "table/orders", on_behalf_of="bob")
    assert rec.decision == "approval_required"
    assert rec.decided_by == "user"
    assert [s.subject for s in rec.subjects] == ["agent:a", "user:bob"]


def test_user_refusal_is_recorded(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    rec = pg.explain_access("agent:a", "read", "table/orders", on_behalf_of="bob")
    assert rec.decision == "deny"
    assert rec.decided_by == "user_fallback_can"
    assert _codes(rec) == [dl.CAND_NO_GRANTS]


# ── The log is always on ──────────────────────────────────────────────────────


def test_every_evaluation_is_logged_and_chain_verifies(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    assert pg.can_act("agent:a", "read", "table/orders") is True
    assert pg.evaluate_access("agent:a", "write", "table/orders") == "deny"
    rec = pg.explain_access("agent:a", "read", "table/users")
    decisions = [r for r in pg.decision_log.records() if r["record_type"] == "decision"]
    assert [d["decision"] for d in decisions] == ["allow", "deny", "deny"]
    assert decisions[-1]["decision_id"] == rec.decision_id
    assert pg.decision_log.verify()[0] is True


def test_log_cannot_be_switched_off(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    with pytest.raises(ValueError, match="always on"):
        pg.decision_log = None


def test_request_records_never_enter_the_permission_graph(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    before = len(list(pg.store.quads_for_pattern(None, None, None, None)))
    for _ in range(5):
        pg.evaluate_access("agent:a", "read", "table/orders")
    after = len(list(pg.store.quads_for_pattern(None, None, None, None)))
    assert after == before


# ── Backup spool, alert, replay, and the double-failure stop ─────────────────


def _broken_dir(tmp_path: Path, name: str) -> Path:
    """A path whose parent is a regular file, so any write under it raises OSError."""
    blocker = tmp_path / name
    blocker.write_text("x", encoding="utf-8")
    return blocker / "decisions.jsonl"


def test_spool_used_when_log_fails_and_access_keeps_working(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    alerts: list[tuple[str, str]] = []
    log = DecisionLog(
        _broken_dir(tmp_path, "blocked"),
        spool_path=tmp_path / "spool" / "s.jsonl",
        on_alert=lambda code, detail: alerts.append((code, detail)),
    )
    pg = PermissionGraph(decision_log=log)
    _approve(pg, "agent:a", "read", "table/orders")
    with pytest.warns(DecisionLogSpoolWarning):
        assert pg.evaluate_access("agent:a", "read", "table/orders") == "allow"
    assert pg.evaluate_access("agent:a", "write", "table/orders") == "deny"
    # Alert fires once, on first use, not on every record.
    assert [a[0] for a in alerts] == ["SPOOL_IN_USE"]
    ok, payloads, err = read_chain(log.spool_path)
    assert ok, err
    assert [p["decision"] for p in payloads] == ["allow", "deny"]


def test_spool_replays_into_log_once_log_works(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    log_path = _broken_dir(tmp_path, "blocked")
    log = DecisionLog(log_path, spool_path=tmp_path / "spool" / "s.jsonl", replay_interval_s=0)
    pg = PermissionGraph(decision_log=log)
    with pytest.warns(DecisionLogSpoolWarning):
        first = pg.explain_access("agent:a", "read", "table/orders")
    second = pg.explain_access("agent:a", "read", "table/users")
    assert log.spool_pending()

    # The log location comes back.
    (tmp_path / "blocked").unlink()
    third = pg.explain_access("agent:a", "read", "table/x")

    assert not log.spool_pending()
    ok, _count, err = log.verify()
    assert ok, err
    recs = log.records()
    ids = [r.get("decision_id") for r in recs if r["record_type"] == "decision"]
    # Order is kept: spooled records first, then the new one.
    assert ids == [first.decision_id, second.decision_id, third.decision_id]
    notices = [r for r in recs if r["record_type"] == "log_alert"]
    assert [n["code"] for n in notices] == ["SPOOL_REPLAYED"]
    assert notices[0]["count"] == 2


def test_tampered_spool_is_kept_aside_and_reported(tmp_path: Path) -> None:
    log_path = _broken_dir(tmp_path, "blocked")
    spool = tmp_path / "spool" / "s.jsonl"
    log = DecisionLog(log_path, spool_path=spool, replay_interval_s=0)
    with pytest.warns(DecisionLogSpoolWarning):
        log.write({"record_type": "decision", "decision": "deny", "decision_id": "dec_1"})
    log.write({"record_type": "decision", "decision": "allow", "decision_id": "dec_2"})
    lines = spool.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["decision"] = "allow"  # someone edits a refusal into an allow
    lines[0] = json.dumps(rec)
    spool.write_text("\n".join(lines) + "\n", encoding="utf-8")

    (tmp_path / "blocked").unlink()
    log.write({"record_type": "decision", "decision": "deny", "decision_id": "dec_3"})
    recs = log.records()
    assert recs[0]["record_type"] == "log_alert"
    assert recs[0]["code"] == "SPOOL_VERIFY_FAILED"
    kept = list(spool.parent.glob("s.jsonl.unverified-*"))
    assert len(kept) == 1  # nothing silently dropped


def test_double_failure_raises_and_stops(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    log = DecisionLog(
        _broken_dir(tmp_path, "blocked-log"),
        spool_path=_broken_dir(tmp_path, "blocked-spool"),
    )
    pg = PermissionGraph(decision_log=log)
    _approve(pg, "agent:a", "read", "table/orders")
    with pytest.raises(DecisionLogUnavailableError):
        pg.evaluate_access("agent:a", "read", "table/orders")
    assert log.halted is True
    # Even after the disk recovers, the system stays stopped until an operator resumes it.
    (tmp_path / "blocked-log").unlink()
    (tmp_path / "blocked-spool").unlink()
    with pytest.raises(DecisionLogUnavailableError, match="halted"):
        pg.can_act("agent:a", "read", "table/orders")
    log.resume()
    assert pg.can_act("agent:a", "read", "table/orders") is True


def test_double_failure_is_not_swallowed_by_proxy(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    log = DecisionLog(
        _broken_dir(tmp_path, "blocked-log"),
        spool_path=_broken_dir(tmp_path, "blocked-spool"),
    )
    pg = PermissionGraph()
    # Startup registers the onboarding agent while the log still works.
    proxy = McpPolicyProxy(pg, _MockServer(), agent_id="agent:a", server_name="github")
    pg.decision_log = log
    with pytest.raises(DecisionLogUnavailableError):
        proxy.handle_message(_tool_call("create_pr"))


def test_double_failure_is_not_swallowed_by_guard(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    log = DecisionLog(
        _broken_dir(tmp_path, "blocked-log"),
        spool_path=_broken_dir(tmp_path, "blocked-spool"),
    )
    pg = PermissionGraph(decision_log=log)
    rac = RacGuard(pg, "agent:a")

    @rac.guard("read", "table/orders")
    def f() -> str:
        return "ran"

    with pytest.raises(DecisionLogUnavailableError):
        f()


def test_restart_replays_leftover_spool(tmp_path: Path) -> None:
    spool = tmp_path / "spool" / "s.jsonl"
    down = DecisionLog(_broken_dir(tmp_path, "blocked"), spool_path=spool)
    with pytest.warns(DecisionLogSpoolWarning):
        down.write({"record_type": "decision", "decision": "deny", "decision_id": "dec_old"})
    # A new process with a working log picks the spool up on its first write.
    up = DecisionLog(tmp_path / "ok" / "decisions.jsonl", spool_path=spool)
    up.write({"record_type": "decision", "decision": "allow", "decision_id": "dec_new"})
    ids = [r.get("decision_id") for r in up.records() if r["record_type"] == "decision"]
    assert ids == ["dec_old", "dec_new"]
    assert not spool.exists()


def test_replay_retry_is_throttled_while_log_is_down(tmp_path: Path) -> None:
    log = DecisionLog(
        _broken_dir(tmp_path, "blocked"),
        spool_path=tmp_path / "spool" / "s.jsonl",
        replay_interval_s=3600,
    )
    with pytest.warns(DecisionLogSpoolWarning):
        log.write({"record_type": "decision", "decision": "deny"})
    (tmp_path / "blocked").unlink()
    log.write({"record_type": "decision", "decision": "deny"})
    assert log.spool_pending()  # not retried yet
    assert log.replay() == 2  # an operator (or the next interval) moves them over
    assert not log.spool_pending()


def test_default_spool_lives_in_temp_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(dl.ENV_DECISION_SPOOL_PATH, raising=False)
    sp = dl.default_spool_path(tmp_path / "decisions.jsonl")
    import tempfile

    assert str(sp).startswith(tempfile.gettempdir())


# ── What the agent sees: decision_id only ─────────────────────────────────────


def test_proxy_deny_returns_decision_id_without_reasons(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    proxy = McpPolicyProxy(pg, _MockServer(), agent_id="agent:a", server_name="github")
    resp = proxy.handle_message(_tool_call("merge_pull_request"))
    assert resp is not None
    err = resp["error"]
    assert err["code"] == ACCESS_DENIED_ERROR_CODE
    data = err["data"]
    did = data["decision_id"]
    assert did.startswith("dec_")
    # No reason codes, grant ids or candidate details leak to the agent.
    text = json.dumps(data)
    for code in (*dl.RULE_CODES, *dl.CANDIDATE_CODES):
        assert code not in text
    assert "candidates" not in data
    logged = _logged(pg, did)
    assert logged["decision"] == "deny"
    assert proxy.observed_calls[-1].decision_id == did


def test_proxy_approval_required_returns_decision_id(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(
        pg, "agent:a", "execute", "mcp/github/merge_pull_request", mode="require_human_approval"
    )
    proxy = McpPolicyProxy(pg, _MockServer(), agent_id="agent:a", server_name="github")
    resp = proxy.handle_message(_tool_call("merge_pull_request", {"pr": 42}))
    assert resp is not None
    err = resp["error"]
    assert err["code"] == APPROVAL_REQUIRED_ERROR_CODE
    did = err["data"]["decision_id"]
    assert _logged(pg, did)["decision"] == "approval_required"
    assert err["data"]["execution_mode"] == "require_human_approval"


def test_proxy_proposal_outcome_logged_and_linked(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    proxy = McpPolicyProxy(
        pg, _MockServer(), agent_id="agent:a", server_name="github", auto_propose=True
    )
    r1 = proxy.handle_message(_tool_call("create_pr", mid=1))
    r2 = proxy.handle_message(_tool_call("create_pr", mid=2))
    assert r1 is not None and r2 is not None
    d1 = r1["error"]["data"]["decision_id"]
    props = [r for r in pg.decision_log.records() if r["record_type"] == "proposal"]
    assert [(p["status"], p["code"]) for p in props] == [
        ("created", dl.PROPOSAL_CREATED),
        ("existing", dl.PROPOSAL_EXISTING),
    ]
    assert props[0]["decision_id"] == d1
    grant = pg.get_grant(props[0]["grant_id"])
    assert grant is not None and d1 in (grant.evidence or "")


def test_proxy_proposal_skip_reason_logged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    proxy = McpPolicyProxy(
        pg, _MockServer(), agent_id="agent:a", server_name="github", auto_propose=True
    )
    proxy._max_auto_proposals = 0
    proxy.handle_message(_tool_call("create_pr"))
    props = [r for r in pg.decision_log.records() if r["record_type"] == "proposal"]
    assert props[-1]["status"] == "skipped"
    assert props[-1]["code"] == dl.PROPOSAL_INSTANCE_CAP

    off = McpPolicyProxy(pg, _MockServer(), agent_id="agent:b", server_name="github")
    off.handle_message(_tool_call("create_pr"))
    props = [r for r in pg.decision_log.records() if r["record_type"] == "proposal"]
    assert props[-1]["code"] == dl.PROPOSAL_AUTO_PROPOSE_OFF


def test_guard_deny_carries_decision_id(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    rac = RacGuard(pg, "agent:a")

    @rac.guard("write", "table/orders")
    def f() -> str:
        return "ran"

    with pytest.raises(AccessDeniedError) as exc_info:
        f()
    assert not isinstance(exc_info.value, ApprovalRequiredError)
    did = exc_info.value.decision_id
    assert did and _logged(pg, did)["decision"] == "deny"
    assert rac.events[-1].decision_id == did
    assert rac.events[-1].outcome == "deny"


def test_guard_approval_required_is_not_a_plain_deny(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "write", "table/orders", mode="require_human_approval")
    rac = RacGuard(pg, "agent:a")

    @rac.guard("write", "table/orders")
    def f() -> str:
        return "ran"

    with pytest.raises(ApprovalRequiredError) as exc_info:
        f()
    # Still an AccessDeniedError, so existing handlers keep blocking the call.
    assert isinstance(exc_info.value, AccessDeniedError)
    did = exc_info.value.decision_id
    assert did and _logged(pg, did)["decision"] == "approval_required"
    assert rac.events[-1].outcome == "approval_required"


def test_guard_shadow_mode_records_approval_required(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "write", "table/orders", mode="require_human_approval")
    rac = RacGuard(pg, "agent:a", mode="shadow")

    @rac.guard("write", "table/orders")
    def f() -> str:
        return "ran"

    assert f() == "ran"
    assert rac.events[-1].outcome == "shadow_deny"
    assert rac.events[-1].decision_id is not None


def test_guard_allow_is_logged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    rac = RacGuard(pg, "agent:a")

    @rac.guard("read", "table/orders")
    def f() -> str:
        return "ran"

    assert f() == "ran"
    decisions = [r for r in pg.decision_log.records() if r["record_type"] == "decision"]
    assert decisions[-1]["decision"] == "allow"


def test_log_path_env_is_respected(oxigraph_tmp_path: Path, _isolated_decision_log: Path) -> None:
    pg = PermissionGraph()
    pg.evaluate_access("agent:a", "read", "table/orders")
    assert Path(os.environ[dl.ENV_DECISION_LOG_PATH]).is_file()
    assert pg.decision_log.path == _isolated_decision_log / "decisions.jsonl"


# ── Permanent rule: agents cannot touch the permission system ────────────────


def test_agents_cannot_read_permission_system_but_people_can(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "human:carol", "read", "table/rac_grants")
    assert g.status.value == "approved"
    assert pg.evaluate_access("human:carol", "read", "table/rac_grants") == "allow"
    assert pg.explain_access("agent:a", "read", "table/rac_grants").rule == (
        dl.RULE_PERMISSION_SYSTEM_PROTECTED
    )


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_no_grant_can_open_the_permission_system_to_an_agent(oxigraph_tmp_path: Path) -> None:
    from agent_rac.exceptions import PermissionInvariantViolation

    pg = PermissionGraph()
    for res in ("permissions/graph", "table/rac_grants", "code/home/u/.agent_rac/decisions.jsonl"):
        p = pg.propose_grant("agent:a", "read", res, proposed_by="scanner")
        with pytest.raises(PermissionInvariantViolation, match="permission system"):
            pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


def test_business_audit_table_keeps_old_rule(oxigraph_tmp_path: Path) -> None:
    # A business audit table is not the permission system: agents may read, never write.
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/audit_log")
    assert pg.evaluate_access("agent:a", "read", "table/audit_log") == "allow"
    assert pg.explain_access("agent:a", "write", "table/audit_log").rule == (
        dl.RULE_CONTROL_PLANE_PROTECTED
    )


def _file_tool(rac: RacGuard) -> Any:
    from agent_rac.guard import extract_file_resource

    @rac.guard(extractor=extract_file_resource("path", "read"))
    def read_file(path: str) -> str:
        return Path(path).read_text(encoding="utf-8")

    return read_file


def test_agent_cannot_read_decision_log_or_spool_even_with_broad_grant(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    log = DecisionLog(tmp_path / "logs" / "decisions.jsonl", spool_path=tmp_path / "sp" / "s.jsonl")
    pg = PermissionGraph(decision_log=log)
    _approve(pg, "agent:a", "read", "code/*")
    read_file = _file_tool(RacGuard(pg, "agent:a"))

    ordinary = tmp_path / "notes.txt"
    ordinary.write_text("hello", encoding="utf-8")
    assert read_file(str(ordinary)) == "hello"  # the broad grant works for normal files

    assert log.path.is_file()
    with pytest.raises(AccessDeniedError) as exc_info:
        read_file(str(log.path))
    rec = _logged(pg, exc_info.value.decision_id)
    assert rec["rule"] == dl.RULE_PERMISSION_SYSTEM_PROTECTED

    log.spool_path.parent.mkdir(parents=True)
    log.spool_path.write_text("", encoding="utf-8")
    with pytest.raises(AccessDeniedError):
        read_file(str(log.spool_path))


def test_agent_cannot_read_store_or_watermark_files(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    pg = PermissionGraph(revocation_watermark_path=tmp_path / "wm")
    _approve(pg, "agent:a", "read", "code/*")
    read_file = _file_tool(RacGuard(pg, "agent:a"))
    (tmp_path / "wm").write_text("0", encoding="utf-8")
    with pytest.raises(AccessDeniedError):
        read_file(str(tmp_path / "wm"))
    store_file = next(p for p in oxigraph_tmp_path.rglob("*") if p.is_file())
    with pytest.raises(AccessDeniedError):
        read_file(str(store_file))


def test_agent_rac_folder_is_protected_by_name(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "code/*")
    rec = pg.explain_access("agent:a", "read", "code/home/someone/.agent_rac/keys.json")
    assert rec.rule == dl.RULE_PERMISSION_SYSTEM_PROTECTED
    assert pg.evaluate_access("agent:a", "read", "code/src/rac-utils.py") == "allow"


# ── People can look a decision up: command line ──────────────────────────────


def test_cli_decision_lookup(
    oxigraph_tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_rac.cli import main as cli_main

    pg = PermissionGraph()
    _approve(pg, "agent:a", "read", "table/orders")
    rec = pg.explain_access("agent:a", "write", "table/orders")
    capsys.readouterr()

    assert cli_main(["decision", rec.decision_id]) == 0
    out = capsys.readouterr().out
    assert rec.decision_id in out
    assert "DENY" in out
    assert dl.CAND_ACTION_TOO_LOW in out
    assert dl.CODE_DESCRIPTIONS[dl.CAND_ACTION_TOO_LOW] in out

    assert cli_main(["decision", rec.decision_id, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["log_verified"] is True
    assert payload["records"][0]["decision_id"] == rec.decision_id

    assert cli_main(["decision", "dec_doesnotexist"]) == 1
    assert "No decision" in capsys.readouterr().out


def test_cli_decision_finds_records_still_in_spool(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_rac.cli import main as cli_main

    blocked = _broken_dir(tmp_path, "blocked")
    spool = tmp_path / "sp" / "s.jsonl"
    log = DecisionLog(blocked, spool_path=spool)
    with pytest.warns(DecisionLogSpoolWarning):
        log.write({"record_type": "decision", "decision": "deny", "decision_id": "dec_abc"})
    assert cli_main(["decision", "dec_abc", "--log", str(blocked), "--spool", str(spool)]) == 0
    assert "backup file" in capsys.readouterr().out


def test_cli_decisions_list(oxigraph_tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from agent_rac.cli import main as cli_main

    pg = PermissionGraph()
    pg.evaluate_access("agent:a", "read", "table/orders")
    pg.evaluate_access("agent:b", "read", "table/orders")
    capsys.readouterr()
    assert cli_main(["decisions", "--agent", "agent:a"]) == 0
    out = capsys.readouterr().out
    assert "agent:a" in out and "agent:b" not in out
    assert dl.CAND_NO_GRANTS in out


# ── People can look a decision up: dashboard ─────────────────────────────────


@pytest.fixture
def ui(oxigraph_tmp_path: Path) -> Any:
    import threading

    import httpx

    from agent_rac.ui_server import create_ui_server

    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with httpx.Client(
            base_url=base, headers={"X-RAC-Token": server.auth_token}, timeout=5.0
        ) as client:
            yield client, graph, base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_ui_lists_and_explains_decisions(ui: Any) -> None:
    client, graph, _ = ui
    _approve(graph, "agent:a", "read", "table/orders")
    rec = graph.explain_access("agent:a", "write", "table/orders")

    data = client.get("/api/decisions", params={"agent": "agent:a"}).json()
    assert data["log_verified"] is True
    assert data["decisions"][0]["decision_id"] == rec.decision_id
    assert dl.CAND_ACTION_TOO_LOW in data["descriptions"]

    one = client.get(f"/api/decisions/{rec.decision_id}").json()
    assert one["records"][0]["candidates"][0]["code"] == dl.CAND_ACTION_TOO_LOW
    assert "DENY" in one["text"]
    assert client.get("/api/decisions/dec_missing").status_code == 404
    assert client.get("/api/decisions/not-an-id").status_code == 404


def test_ui_decisions_require_login(ui: Any) -> None:
    import httpx

    _, _, base = ui
    with httpx.Client(base_url=base, timeout=5.0) as anon:
        assert anon.get("/api/decisions").status_code in (401, 403)


def test_ui_simulator_shows_reasons(ui: Any) -> None:
    client, graph, _ = ui
    _approve(graph, "agent:a", "read", "table/orders")
    res = client.post(
        "/api/simulate",
        json={"agent_id": "agent:a", "action": "write", "resource": "table/orders"},
    ).json()
    assert res["decision"] == "deny"
    assert res["decision_id"].startswith("dec_")
    assert res["record"]["candidates"][0]["code"] == dl.CAND_ACTION_TOO_LOW


def test_ui_page_has_decisions_tab(ui: Any) -> None:
    client, _, _ = ui
    html = client.get("/").text
    assert 'data-arg="decisions"' in html
    assert 'id="act-sub-decisions"' in html
    assert "showDecision" in html


# ── Browser automation cannot reach the permission system ────────────────────


def test_dashboard_host_is_blocked_for_agents(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_rac import hierarchy

    monkeypatch.setattr(hierarchy, "_PERMISSION_SYSTEM_HOSTS", set())
    monkeypatch.setenv("AGENT_RAC_UI_HOSTS", "rac.example.com")
    pg = PermissionGraph()
    _approve(pg, "agent:a", "execute", "api/*")
    assert pg.evaluate_access("agent:a", "execute", "api/shop.example.com") == "allow"
    rec = pg.explain_access("agent:a", "execute", "api/rac.example.com")
    assert rec.rule == dl.RULE_PERMISSION_SYSTEM_PROTECTED
    # People can still use the dashboard.
    _approve(pg, "human:carol", "execute", "api/rac.example.com")
    assert pg.evaluate_access("human:carol", "execute", "api/rac.example.com") == "allow"


def test_starting_dashboard_registers_its_host(ui: Any) -> None:
    from agent_rac.hierarchy import is_permission_system_resource

    assert is_permission_system_resource("api/127.0.0.1")
    assert is_permission_system_resource("api/localhost")


def test_browser_tool_cannot_open_dashboard_even_if_internal_hosts_allowed(
    ui: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A browser tool call through the proxy that targets the dashboard is refused."""
    _client, graph, base = ui
    _approve(graph, "agent:a", "execute", "mcp/browser/*")
    _approve(graph, "agent:a", "execute", "api/*")
    proxy = McpPolicyProxy(graph, _MockServer(), agent_id="agent:a", server_name="browser")
    for url in (base, f"{base}/api/grants", "http://localhost:8787/"):
        resp = proxy.handle_message(_tool_call("browser_navigate", {"url": url}))
        assert resp is not None and "error" in resp, url
        assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    # Even when this agent's tools may reach internal hosts, the dashboard stays blocked.
    from agent_rac.guard import extract_http_resource

    rac = RacGuard(graph, "agent:a")

    @rac.guard(extractor=extract_http_resource("url", allow_internal_hosts=True))
    def fetch(url: str) -> str:
        return "fetched"

    with pytest.raises(AccessDeniedError) as exc_info:
        fetch(base + "/api/grants")
    assert _logged(graph, exc_info.value.decision_id)["rule"] == (
        dl.RULE_PERMISSION_SYSTEM_PROTECTED
    )




# ── One onboarding flow: every request comes from an onboarding run ─────────


def _run(pg: PermissionGraph, subject: str, **kw: Any) -> str:
    return pg.start_onboarding_session(subject, created_by="human:alice", **kw).agent_id


def test_startup_switches_rule_on_and_creates_no_identity(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    assert pg.onboarding_runs_required() is False
    pg.require_onboarding_runs()
    pg.require_onboarding_runs()  # idempotent
    assert pg.onboarding_runs_required() is True
    types = [r.get("record_type") for r in pg.decision_log.records()]
    assert types.count("onboarding_runs_required") == 1
    assert "onboarding_agent_registered" not in types


def test_after_startup_only_an_open_run_may_propose(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    pg.require_onboarding_runs()
    for other in ("agent:billing-bot", "mcp-proxy", "scanner", "rac-ui"):
        with pytest.raises(G.ProposalRefusedError) as exc:
            pg.propose_grant("agent:billing-bot", "read", "table/invoices", proposed_by=other)
        assert exc.value.code == G.PROPOSAL_REFUSED_PROPOSER and exc.value.decision_id
    run = _run(pg, "agent:billing-bot")
    g = pg.propose_grant("agent:billing-bot", "read", "table/invoices", proposed_by=run)
    assert g.proposed_by == run
    assert pg.evaluate_access("agent:billing-bot", "read", "table/invoices") == "deny"
    with pytest.raises(ValueError):
        pg.approve_grant(g.grant_id, run, execution_mode="standing")
    pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")
    assert pg.evaluate_access("agent:billing-bot", "read", "table/invoices") == "allow"


def test_retires_store_wide_agent_from_earlier_build(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    cfg = pyoxigraph.NamedNode(G.CONFIG_GRAPH_IRI)
    old = G.ONBOARDING_AGENT_PREFIX + "ab" * 8
    pg.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(G._CONFIG_NODE),
            pyoxigraph.NamedNode(G.P_ONBOARDING_AGENT),
            pyoxigraph.Literal(old),
            cfg,
        )
    )
    pending = pg.propose_grant("agent:a", "read", "table/x", proposed_by="scanner")  # filed earlier
    pg.require_onboarding_runs()
    retired = [r for r in pg.decision_log.records() if r.get("record_type") == "onboarding_agent_retired"]
    assert retired and retired[0]["agent_id"] == old
    with pytest.raises(G.ProposalRefusedError) as exc:
        pg.propose_grant("agent:a", "read", "table/y", proposed_by=old)
    assert exc.value.code == G.PROPOSAL_REFUSED_PROPOSER
    # What it filed before stays for a person to decide.
    assert pg.get_grant(pending.grant_id).status == G.GrantStatus.PROPOSED  # type: ignore[union-attr]


def test_agent_request_on_permission_store_is_denied_and_not_queued(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    pg.require_onboarding_runs()
    run = _run(pg, "agent:billing-bot")
    for action, res in (("write", "table/rac_grants"), ("read", "table/rac_grants"), ("admin", "permissions/policy")):
        with pytest.raises(G.ProposalRefusedError) as exc:
            pg.propose_grant("agent:billing-bot", action, res, proposed_by=run)
        assert exc.value.code == G.PROPOSAL_REFUSED_PERMISSION_SYSTEM
    assert pg.list_grants(status=G.GrantStatus.PROPOSED) == []
    refused = [
        r
        for r in pg.decision_log.records()
        if r.get("record_type") == "proposal" and r.get("status") == "refused"
    ]
    assert len(refused) == 3
    assert exc.value.decision_id and exc.value.decision_id in str(exc.value)
    found = dl.search_records(pg.decision_log, decision_id=exc.value.decision_id)
    assert found and found[0]["code"] == G.PROPOSAL_REFUSED_PERMISSION_SYSTEM


def test_proxy_never_files_once_startup_ran(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    pg.require_onboarding_runs()
    proxy = McpPolicyProxy(
        pg, _MockServer(), agent_id="agent:a", server_name="github", auto_propose=True
    )
    resp = proxy.handle_message(_tool_call("create_pr"))
    assert resp["error"]["data"]["decision_id"].startswith("dec_")
    assert pg.list_grants(status=G.GrantStatus.PROPOSED) == []
    props = [r for r in pg.decision_log.records() if r.get("record_type") == "proposal"]
    assert props and props[-1]["code"] == G.PROPOSAL_ONBOARDING_RUN_REQUIRED


def test_each_onboarding_run_gets_its_own_scoped_agent(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    pg.require_onboarding_runs()
    s1 = _run(pg, "agent:billing-bot")
    s2 = _run(pg, "agent:support-bot")
    assert s1 != s2 and s1.startswith(G.ONBOARDING_AGENT_PREFIX)
    pg.propose_grant("agent:billing-bot", "read", "table/invoices", proposed_by=s1)
    with pytest.raises(G.ProposalRefusedError) as exc:
        pg.propose_grant("agent:support-bot", "read", "table/tickets", proposed_by=s1)
    assert exc.value.code == G.PROPOSAL_REFUSED_SCOPE and exc.value.decision_id
    pg.propose_grant("agent:support-bot", "read", "table/tickets", proposed_by=s2)
    pg.close_onboarding_session(s1)
    with pytest.raises(G.ProposalRefusedError) as exc:
        pg.propose_grant("agent:billing-bot", "read", "table/payments", proposed_by=s1)
    assert exc.value.code == G.PROPOSAL_REFUSED_SESSION_CLOSED
    types = [r.get("record_type") for r in pg.decision_log.records()]
    assert types.count("onboarding_session_started") == 2
    assert "onboarding_session_closed" in types


def test_onboarding_run_expires(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    run = _run(pg, "agent:a", ttl=timedelta(seconds=1))
    sess = pg.get_onboarding_session(run)
    assert sess is not None and sess.active()
    assert not sess.active(datetime.now(UTC) + timedelta(seconds=5))


def test_onboarding_agents_cannot_receive_grants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    run = _run(pg, "agent:a")
    with pytest.raises(ValueError):
        pg.start_onboarding_session(run, created_by="human:alice")
    other = _run(pg, "agent:b")
    with pytest.raises(G.ProposalRefusedError) as exc:
        pg.propose_grant(run, "read", "table/x", proposed_by=other)
    assert exc.value.code in (G.PROPOSAL_REFUSED_SCOPE, G.PROPOSAL_REFUSED_SELF_GRANT)


def test_onboarding_agents_cannot_touch_the_permission_system(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    run = _run(pg, "agent:a")
    assert pg.evaluate_access(run, "read", "table/rac_grants") == "deny"


def test_unknown_onboarding_id_is_refused(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    with pytest.raises(G.ProposalRefusedError) as exc:
        pg.propose_grant("agent:a", "read", "table/x", proposed_by=G.ONBOARDING_AGENT_PREFIX + "0" * 16)
    assert exc.value.code == G.PROPOSAL_REFUSED_PROPOSER


def _ui(pg: PermissionGraph) -> Any:
    import threading

    from agent_rac.ui_server import create_ui_server

    server = create_ui_server(pg, host="127.0.0.1", port=0, approver_id="human:alice")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, t


def test_dashboard_startup_and_every_form_use_runs(oxigraph_tmp_path: Path) -> None:
    import httpx

    pg = PermissionGraph(store_path=oxigraph_tmp_path)
    server, t = _ui(pg)
    try:
        assert pg.onboarding_runs_required() is True
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=5.0,
        ) as c:
            ids = []
            for agent in ("agent:app-one", "agent:app-two"):
                r = c.post(
                    "/api/onboarding/stage",
                    json={
                        "agent_id": agent,
                        "grants": [
                            {"action": "read", "resource": "table/orders"},
                            {"action": "write", "resource": "table/rac_grants"},
                        ],
                    },
                )
                assert r.status_code == 201, r.text
                body = r.json()
                assert body["staged_count"] == 1
                assert body["refused"][0]["code"] == G.PROPOSAL_REFUSED_PERMISSION_SYSTEM
                oid = body["onboarding_agent_id"]
                sess = pg.get_onboarding_session(oid)
                assert sess is not None and sess.scope == agent and sess.created_by == "human:alice"
                assert not sess.active()
                ids.append(oid)
            assert ids[0] != ids[1]
            # The Propose Grant form uses the same flow: a one-request run.
            r = c.post(
                "/api/grants/propose",
                json={"subject": "agent:app-three", "action": "read", "resource": "table/x"},
            )
            assert r.status_code == 201, r.text
            by = r.json()["proposed_by"]
            assert by.startswith(G.ONBOARDING_AGENT_PREFIX) and by not in ids
            assert not pg.get_onboarding_session(by).active()  # type: ignore[union-attr]
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_cli_import_opens_a_run_per_agent(tmp_path: Path) -> None:
    import yaml

    from agent_rac.cli import main as cli_main

    store = str(tmp_path / "store")
    doc = {
        "version": "0.2",
        "grants": [
            {"subject": "agent:billing-bot", "action": "read", "resource": "table/invoices"},
            {"subject": "agent:billing-bot", "action": "read", "resource": "table/customers"},
            {"subject": "agent:support-bot", "action": "read", "resource": "table/tickets"},
        ],
    }
    path = tmp_path / "rac.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert cli_main(["import", str(path), "--store", store]) == 0
    PermissionGraph._store = None
    pg = PermissionGraph(store_path=store)
    grants = pg.list_grants(status=G.GrantStatus.PROPOSED)
    by_subject: dict[str, set[str]] = {}
    for g in grants:
        by_subject.setdefault(g.subject, set()).add(g.proposed_by)
    assert all(len(v) == 1 for v in by_subject.values())
    assert by_subject["agent:billing-bot"] != by_subject["agent:support-bot"]
    for (pid,) in by_subject.values():
        sess = pg.get_onboarding_session(pid)
        assert sess is not None and sess.created_by.startswith("human:") and not sess.active()


def test_cli_onboard_agent_then_import(tmp_path: Path, capsys: Any) -> None:
    import yaml

    from agent_rac.cli import main as cli_main

    store = str(tmp_path / "store")
    assert cli_main(["onboard-agent", "--for", "agent:billing-bot", "--by", "human:alice", "--store", store]) == 0
    out = capsys.readouterr().out
    oid = out.split("Onboarding agent: ")[1].split()[0]
    doc = {"version": "0.2", "grants": [{"subject": "agent:billing-bot", "action": "read", "resource": "table/invoices"}]}
    path = tmp_path / "rac.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert cli_main(["import", str(path), "--proposed-by", oid, "--store", store]) == 0
    assert cli_main(["onboard-agent", "--for", "x", "--close", oid, "--store", store]) == 0
    assert cli_main(["import", str(path), "--proposed-by", oid, "--store", store]) == 2


def test_scan_stages_under_one_run(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    from agent_rac.scanner import scan_directory

    app = tmp_path / "app"
    app.mkdir()
    (app / "tools.py").write_text("def run():\n    return open('invoices/q4.csv').read()\n", encoding="utf-8")
    pg = PermissionGraph()
    pg.require_onboarding_runs()
    report = scan_directory(app, "agent:billing", graph=pg, stage_proposals=True, created_by="human:alice")
    assert report.staged_grants
    ids = {g.proposed_by for g in report.staged_grants}
    assert len(ids) == 1
    (pid,) = ids
    sess = pg.get_onboarding_session(pid)
    assert sess is not None and sess.created_by == "human:alice" and not sess.active()
