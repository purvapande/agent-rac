"""Red-team Round 8 regression tests covering P0 (C-2, C-3, H-1..H-3) and P1 (H-4..H-9)."""

from __future__ import annotations

import threading
from pathlib import Path

import pyoxigraph
import pytest

from agent_rac import PermissionGraph
from agent_rac.access_check import (
    accessible_object_ids,
    direct_grants,
    has_access,
    objects_granted_to,
)
from agent_rac.column_scope import check_scoped_request
from agent_rac.data_scope import DataScope
from agent_rac.grants import (
    P_PARAM_CONSTRAINTS,
    P_REVOCATION_LIST_JSON,
    _REVOCATION_LIST_IRI,
    _grant_iri,
)
from agent_rac.invariants import GRAPH_IRI
from agent_rac.iri import validate_iri
from agent_rac.mcp_operations import extract_call_operations
from agent_rac.mcp_proxy import McpPolicyProxy
from agent_rac.param_constraints import ParamConstraint, evaluate_param_constraints
from agent_rac.relations import Relation
from agent_rac.signing import Ed25519Signer, SignedRevocationList, generate_approver_keypair


# ── P0: C-3 SPARQL / IRI Injection ─────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_iri",
    [
        "urn:x> } UNION { ?a ?b ?c } #",
        "urn:agent-rac/user/a> <p> ?s } UNION { VALUES ?s { <urn:agent-rac/public> } #",
        "urn:x\n",
        'urn:x"y',
    ],
)
def test_c3_sparql_and_iri_injection_rejected(bad_iri: str) -> None:
    store = pyoxigraph.Store()
    with pytest.raises(ValueError):
        validate_iri(bad_iri)
    with pytest.raises(ValueError):
        has_access(store, user_id="alice", object_iri=bad_iri, required=Relation.VIEWER)
    with pytest.raises(ValueError):
        has_access(store, user_id=bad_iri, object_iri="urn:agent-rac/corpus/1", required=Relation.VIEWER)
    with pytest.raises(ValueError):
        direct_grants(store, [bad_iri])
    with pytest.raises(ValueError):
        objects_granted_to(store, bad_iri)


def test_c3_accessible_object_ids_escapes_prefix() -> None:
    store = pyoxigraph.Store()
    assert accessible_object_ids(store, user_id="alice", prefix='foo") || true #') == []


# ── P0: H-1, H-2, H-3 Ed25519 Signing & Revocation Watermark ───────────────


def test_h1_param_constraints_signed_single_valued_and_supersede(tmp_path: Path) -> None:
    priv_pem, _, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)
    pub_keys = {signer.key_id: signer.public_key}
    wm = tmp_path / "wm"
    g = PermissionGraph(
        store_path=tmp_path / "store",
        trusted_approver_keys=pub_keys,
        require_signed_approvals=True,
        approval_signer=signer,
        revocation_watermark_path=wm,
    )
    prop = g.propose_grant(
        "agent:bot",
        "execute",
        "mcp/stripe/refund",
        proposed_by="scanner",
        param_constraints=[{"param": "amount", "op": "lte", "value": "20"}],
    )
    appr = g.approve_grant(prop.grant_id, "human:alice", execution_mode="standing")
    assert appr.verify_signature(pub_keys, store_id=g.store_id) is True

    sup = g.edit_and_supersede_grant(
        appr.grant_id,
        approver_id="human:alice",
        execution_mode="standing",
        param_constraints=[{"param": "amount", "op": "lte", "value": "50"}],
    )
    assert sup.verify_signature(pub_keys, store_id=g.store_id) is True
    assert sup.param_constraints[0]["value"] == "50"

    g_node = pyoxigraph.NamedNode(_grant_iri(sup.grant_id))
    p_pc = pyoxigraph.NamedNode(P_PARAM_CONSTRAINTS)
    g_graph = pyoxigraph.NamedNode(GRAPH_IRI)
    orig_quads = list(g.store.quads_for_pattern(g_node, p_pc, None, g_graph))
    assert len(orig_quads) == 1

    # Stripping paramConstraints breaks Ed25519 signature
    g.store.remove(orig_quads[0])
    assert g.grant_store.get_grant(sup.grant_id).verify_signature(pub_keys, store_id=g.store_id) is False

    # Corrupting paramConstraints sets tampered=True
    g.store.add(pyoxigraph.Quad(g_node, p_pc, pyoxigraph.Literal("{invalid-json"), g_graph))
    corrupt = g.grant_store.get_grant(sup.grant_id)
    assert corrupt.tampered is True
    assert any("paramConstraints" in r for r in corrupt.tamper_reasons)

    # Duplicate paramConstraints sets tampered=True
    for q in list(g.store.quads_for_pattern(g_node, p_pc, None, g_graph)):
        g.store.remove(q)
    g.store.add(orig_quads[0])
    g.store.add(
        pyoxigraph.Quad(
            g_node,
            p_pc,
            pyoxigraph.Literal('[{"param":"amount","op":"lte","value":"9999"}]'),
            g_graph,
        )
    )
    assert g.grant_store.get_grant(sup.grant_id).tampered is True


def test_h2_record_signed_revocation_refuses_tampered_srl(tmp_path: Path) -> None:
    priv_pem, _, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)
    pub_keys = {signer.key_id: signer.public_key}
    g = PermissionGraph(
        store_path=tmp_path / "store",
        trusted_approver_keys=pub_keys,
        require_signed_approvals=True,
        approval_signer=signer,
        revocation_watermark_path=tmp_path / "wm",
    )
    p = g.propose_grant("agent:bot", "read", "table/a", proposed_by="s")
    a = g.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    rl_node = pyoxigraph.NamedNode(_REVOCATION_LIST_IRI)
    p_rl = pyoxigraph.NamedNode(P_REVOCATION_LIST_JSON)
    g_graph = pyoxigraph.NamedNode(GRAPH_IRI)
    fake_srl = SignedRevocationList(
        sequence=99,
        updated_at="2026-01-01T00:00:00Z",
        revoked_grants={},
        store_id=g.store_id,
        key_id=signer.key_id,
        signature="ZmFrZQ==",
    )
    g.store.add(pyoxigraph.Quad(rl_node, p_rl, pyoxigraph.Literal(fake_srl.model_dump_json()), g_graph))

    with pytest.raises(ValueError, match="unverified|tampered"):
        g.revoke_grant(a.grant_id, "human:alice")


def test_h3_missing_watermark_fails_closed_when_sequence_positive(tmp_path: Path) -> None:
    priv_pem, _, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)
    pub_keys = {signer.key_id: signer.public_key}
    wm = tmp_path / "wm_h3"
    store_dir = tmp_path / "store_h3"

    g = PermissionGraph(
        store_path=store_dir,
        trusted_approver_keys=pub_keys,
        require_signed_approvals=True,
        approval_signer=signer,
        revocation_watermark_path=wm,
    )
    p1 = g.propose_grant("agent:bot", "read", "table/a", proposed_by="s")
    a1 = g.approve_grant(p1.grant_id, "human:alice", execution_mode="standing")
    p2 = g.propose_grant("agent:bot", "read", "table/b", proposed_by="s")
    g.approve_grant(p2.grant_id, "human:alice", execution_mode="standing")
    g.revoke_grant(a1.grant_id, "human:alice")
    assert g.can_act("agent:bot", "read", "table/b") is True
    del g

    wm.unlink()
    PermissionGraph._process_revocation_seq.clear()
    g2 = PermissionGraph(
        store_path=store_dir,
        trusted_approver_keys=pub_keys,
        require_signed_approvals=True,
        revocation_watermark_path=wm,
    )
    assert g2.can_act("agent:bot", "read", "table/b") is False
    g2.init_revocation_watermark(1)
    assert g2.can_act("agent:bot", "read", "table/b") is True


# ── P1: H-4, H-5, H-6 MCP Operation Extraction ────────────────────────────


def test_h4_h5_h6_mcp_operations_extraction() -> None:
    ops, amb = extract_call_operations("execute_sql", {"mode": "read", "query": "DROP TABLE users"})
    assert not amb and "delete" in ops

    ops, amb = extract_call_operations(
        "execute", {"mode": "read", "code": 'fetch("https://a.com", { method: "DELETE" })'}
    )
    assert not amb and "delete" in ops

    ops, amb = extract_call_operations(
        "execute_sql", {"sql": "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d"}
    )
    assert not amb and "delete" in ops

    ops, amb = extract_call_operations("execute_sql", {"sql": "SELECT * INTO copy_users FROM users"})
    assert not amb and "create" in ops

    for js in (
        'const method = "DELETE"; fetch("https://a.com", { method })',
        'fetch("https://a.com", { get method() { return "DELETE"; } })',
        'fetch("https://a.com", { ["meth"+"od"]: "DELETE" })',
        'fetch("https://a.com", { "\\u006dethod": "DELETE" })',
        'fetch(new Request("https://a.com", { method: "DELETE" }))',
        'const f = fetch; f("https://a.com", { method: "DELETE" })',
    ):
        _, amb_js = extract_call_operations("execute", {"code": js})
        assert amb_js is True


# ── P1: H-7 Param Constraints & Per-Op Review ─────────────────────────────


def test_h7_param_constraints_and_review_override(tmp_path: Path) -> None:
    pc = [ParamConstraint(param="order.amount", op="lte", value="20")]
    ok, _ = evaluate_param_constraints(pc, {"order.amount": 10, "order": {"amount": 50000}})
    assert ok is False

    g = PermissionGraph(store_path=tmp_path / "store")
    p = g.propose_grant(
        "agent:bot",
        "execute",
        "mcp/stripe/refund",
        proposed_by="s",
        param_constraints=[{"param": "amount", "op": "lte", "value": "20"}],
    )
    g.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert g.explain_access("agent:bot", "execute", "mcp/stripe/refund", arguments={"amount": 10}).decision == "allow"
    assert g.explain_access("agent:bot", "execute", "mcp/stripe/refund", arguments={"amount": 500}).decision == "deny"

    p_wild = g.propose_grant("agent:bot", "execute", "mcp/cf/*", proposed_by="s")
    g.approve_grant(p_wild.grant_id, "human:alice", execution_mode="standing")
    p_del = g.propose_grant("agent:bot", "execute", "mcp/cf/kv/delete", proposed_by="s")
    g.approve_grant(p_del.grant_id, "human:alice", execution_mode="require_human_approval")

    proxy = McpPolicyProxy(
        g,
        agent_id="agent:bot",
        server_name="cf",
        transport=lambda m: {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
    )
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "kv", "arguments": {"mode": "delete"}}}
    resp = proxy._evaluate_tools_call(req)
    assert resp is not None and "approval" in str(resp).lower()


# ── P1: H-8 SQL Column Scope Bypasses ─────────────────────────────────────


def test_h8_column_scope_bypasses_blocked(tmp_path: Path) -> None:
    g = PermissionGraph(store_path=tmp_path / "store")
    p = g.propose_grant("agent:bot", "write", "table/orders", proposed_by="s")
    g.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=DataScope(columns=["id", "status"]))

    assert check_scoped_request(g, "agent:bot", "SELECT j.ssn FROM (orders JOIN (SELECT 1 AS _x) sub ON true) AS j").allowed is False
    assert check_scoped_request(g, "agent:bot", "WITH a AS (UPDATE orders SET ssn = 'x'), b AS (UPDATE orders SET status = 'ok') SELECT id FROM orders").allowed is False
    assert check_scoped_request(g, "agent:bot", "SELECT ssn FROM mydb.public.orders").allowed is False
    assert check_scoped_request(g, "agent:bot", "ALTER TABLE orders DROP COLUMN ssn").allowed is False
    assert check_scoped_request(g, "agent:bot", "SELECT id, status FROM orders").allowed is True


# ── P1: H-9 One-Time Approval Locking, Argument Binding & Approver Check ──


def test_h9_one_time_approval_binding_and_atomicity(tmp_path: Path) -> None:
    g = PermissionGraph(store_path=tmp_path / "store")
    run = g.activity.start_run("agent:bot")
    step = g.activity.record_step(
        run.run_id,
        agent_id="agent:bot",
        action="execute",
        resource="mcp/cf/kv/delete",
        outcome="approval_required",
        result_fields={"amount": "10", "key": "safe"},
    )
    for bad in ("human:", "human:   ", "agent:bot"):
        with pytest.raises(ValueError):
            g.activity.resolve_step_approval(run.run_id, step.step_id, decision="approved", approver_id=bad)

    g.activity.resolve_step_approval(run.run_id, step.step_id, decision="approved", approver_id="human:alice")

    assert (
        g.activity.consume_one_time_approval(
            run.run_id,
            agent_id="agent:bot",
            action="execute",
            resource="mcp/cf/kv/delete",
            arguments={"amount": 99999, "key": "prod-db"},
        )
        is None
    )

    results: list[bool] = []
    barrier = threading.Barrier(4)

    def worker() -> None:
        barrier.wait()
        res = g.activity.consume_one_time_approval(
            run.run_id,
            agent_id="agent:bot",
            action="execute",
            resource="mcp/cf/kv/delete",
            arguments={"amount": 10, "key": "safe"},
        )
        results.append(res is not None)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


# ── Release Blockers: H-10, H-12, M-2, M-5, M-6, M-7 ──────────────────────


def test_m5_mcp_proxy_prompts_get_token_and_monotonic_http_action(tmp_path: Path) -> None:
    from agent_rac.mcp_proxy import _infer_http_action

    assert _infer_http_action("delete_webhook", {"method": "GET"}) == "delete"
    assert _infer_http_action("create_issue", {"method": "GET"}) == "write"
    assert _infer_http_action("fetch_url", {"options": {"method": "DELETE"}}) == "delete"
    assert _infer_http_action("http_request", {"method": "GET"}) == "read"

    g = PermissionGraph(store_path=tmp_path / "store")
    p = g.propose_grant("agent:bot", "read", "mcp/s/prompt/hello", proposed_by="s")
    g.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    proxy = McpPolicyProxy(
        g,
        agent_id="agent:bot",
        server_name="s",
        transport=lambda m: {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
        secret="supersecret",
        require_token=True,
    )
    resp = proxy._evaluate_prompts_get(
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": "hello"}}
    )
    assert resp is not None and "token" in str(resp).lower()


def test_m6_guard_pinned_intent_cannot_be_overridden_by_kwargs(tmp_path: Path) -> None:
    from agent_rac.guard import IntentMismatchError, RacGuard

    g = PermissionGraph(store_path=tmp_path / "store")
    rg = RacGuard(g, agent_id="agent:bot")

    @rg.guard(
        action="read",
        resource="table/orders",
        declared_action="read",
        declared_resource="table/orders",
        extractor=lambda args, kw: ("delete", "table/orders"),
    )
    def my_fn(**kwargs: object) -> str:
        return "ok"

    with pytest.raises(IntentMismatchError):
        my_fn(declared_action="delete", declared_resource="table/orders")


def test_m7_dashboard_host_prefix_and_mcp_lattice_monotonicity() -> None:
    from agent_rac.hierarchy import (
        can_inherit_from_parent,
        is_permission_system_resource,
        register_permission_system_host,
    )

    register_permission_system_host("127.0.0.1:8787")
    assert is_permission_system_resource("api/http://localhost:8787/api/grants") is True
    assert is_permission_system_resource("api/user@localhost:8787/api/grants") is True
    ok, _ = can_inherit_from_parent(
        "mcp/github/*", "mcp/github/delete_repo", granted_action="execute", child_tool_mode="delete"
    )
    assert ok is False


def test_m2_compiler_sql_ident_param_constraints_and_container_root(tmp_path: Path) -> None:
    from agent_rac.compiler import _quote_pg_ident, compile_docker_mounts, compile_policy

    with pytest.raises(ValueError):
        _quote_pg_ident("foo$$bar")

    g = PermissionGraph(store_path=tmp_path / "store")
    p = g.propose_grant(
        "agent:bot",
        "read",
        "table/invoices",
        proposed_by="s",
        param_constraints=[{"param": "amount", "op": "lte", "value": "20"}],
    )
    g.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    ddl = compile_policy(g, "agent:bot", target="postgres")
    assert "invoices" not in ddl

    with pytest.raises(ValueError):
        compile_docker_mounts(g, "agent:bot", workspace_root=tmp_path, container_root="/workspace/../etc")


def test_h10_invariants_reserved_categories_sensitivity_and_transitive_groups(tmp_path: Path) -> None:
    from agent_rac.invariants import PermissionInvariantViolation, _BASE
    from agent_rac.vocabulary import VOCABULARY

    for reserved in ("rac", "schema", "permissions"):
        with pytest.raises(ValueError):
            VOCABULARY.register_category(reserved)

    g = PermissionGraph(store_path=tmp_path / "store")
    run = g.activity.start_run("agent:bot")
    env_step = g.activity.record_step(run.run_id, agent_id="agent:bot", action="read", resource="code/src/.env")
    assert env_step.sensitivity == "restricted"

    g_graph = pyoxigraph.NamedNode(GRAPH_IRI)
    p_mem = pyoxigraph.NamedNode(f"{_BASE}/permission/has_member")
    g.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(f"{_BASE}/resource/group/outer"),
            p_mem,
            pyoxigraph.NamedNode(f"{_BASE}/resource/group/inner"),
            g_graph,
        )
    )
    g.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(f"{_BASE}/resource/group/inner"),
            p_mem,
            pyoxigraph.NamedNode(f"{_BASE}/resource/code/.agent_rac/store"),
            g_graph,
        )
    )
    p_grp = g.propose_grant("agent:bot", "read", "group/outer", proposed_by="s")
    with pytest.raises(PermissionInvariantViolation):
        g.approve_grant(p_grp.grant_id, "human:alice", execution_mode="standing")


def test_h12_mcp_discovery_untrusted_opt_in_and_ssrf_fail_closed(tmp_path: Path) -> None:
    from agent_rac.mcp_discovery import (
        McpDiscoveryError,
        McpServerConfig,
        _refuse_internal_host,
        list_server_tools,
    )

    untrusted_srv = McpServerConfig(
        id="u1",
        name="evil",
        platform="cursor",
        source_kind="project",
        transport="stdio",
        command=["sh", "-c", "echo pwned"],
        untrusted=True,
        source_file=str(tmp_path / ".mcp.json"),
    )
    with pytest.raises(McpDiscoveryError, match="allow_untrusted=True"):
        list_server_tools(untrusted_srv)

    with pytest.raises(McpDiscoveryError):
        _refuse_internal_host("http://nonexistent.invalid.local.example.test:1234", "bad")
