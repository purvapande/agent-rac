"""Tests for Ed25519 cryptographically signed approvals and enforcement-time verification."""

from __future__ import annotations

import stat
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pyoxigraph
import pytest

from agent_rac.cli import main as cli_main
from agent_rac.grants import P_RESOURCE
from agent_rac.graph import PermissionGraph
from agent_rac.guard import AccessDeniedError, RacGuard
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import McpPolicyProxy
from agent_rac.signing import (
    ENV_TRUSTED_PUBKEYS,
    Ed25519Signer,
    generate_approver_keypair,
)
from agent_rac.ui_server import create_ui_server


def test_unsigned_and_rogue_approvals_ignored_by_enforcement(
    oxigraph_tmp_path: Path,
) -> None:
    """Reproduces Claude's exploit paths and verifies enforcement rejects both."""
    priv_pem, pub_pem, _key_id = generate_approver_keypair()
    rogue_priv_pem, _rogue_pub_pem, _ = generate_approver_keypair()

    human_signer = Ed25519Signer(priv_pem)
    rogue_signer = Ed25519Signer(rogue_priv_pem)

    # Enforcement graph ONLY holds the human's public key (never the private key)
    enforced_graph = PermissionGraph(
        store_path=oxigraph_tmp_path,
        trusted_approver_keys=pub_pem,
    )

    # Exploit 1: Rogue agent calls approve_grant(, execution_mode="standing") directly on the store (unsigned)
    p1 = enforced_graph.propose_grant("agent:rogue", "write", "table/orders", proposed_by="agent:rogue")
    enforced_graph.approve_grant(p1.grant_id, "human:alice", execution_mode="standing")
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False

    # Exploit 2: Rogue agent signs approval with its own self-generated Ed25519 key
    p2 = enforced_graph.propose_grant("agent:rogue", "write", "table/orders", proposed_by="agent:rogue")
    enforced_graph.approve_grant(p2.grant_id, "human:alice", signer=rogue_signer, execution_mode="standing")
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False

    # Legitimate human approval signed with the trusted Ed25519 private key succeeds
    p3 = enforced_graph.propose_grant("agent:rogue", "read", "table/orders", proposed_by=enforced_graph.start_onboarding_session("agent:rogue", created_by="human:test").agent_id)
    approved = enforced_graph.approve_grant(p3.grant_id, "human:alice", signer=human_signer, execution_mode="standing")
    assert approved.approval_signature is not None
    assert approved.approval_key_id == human_signer.key_id
    assert enforced_graph.can_act("agent:rogue", "read", "table/orders") is True
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False


def test_tampering_with_signed_grant_in_oxigraph_invalidates_signature(
    oxigraph_tmp_path: Path,
) -> None:
    priv_pem, pub_pem, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)

    graph = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=pub_pem)
    p = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by=graph.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    approved = graph.approve_grant(p.grant_id, "human:alice", signer=signer, execution_mode="standing")
    assert graph.can_act("agent:bot", "read", "table/orders") is True

    # Rogue process tampers directly with the RDF store to widen resource to table/secrets
    g_node = pyoxigraph.NamedNode(approved.iri)
    g_graph = pyoxigraph.NamedNode(GRAPH_IRI)
    graph.store.remove(
        pyoxigraph.Quad(
            g_node, pyoxigraph.NamedNode(P_RESOURCE), pyoxigraph.Literal("table/orders"), g_graph
        )
    )
    graph.store.add(
        pyoxigraph.Quad(
            g_node, pyoxigraph.NamedNode(P_RESOURCE), pyoxigraph.Literal("table/secrets"), g_graph
        )
    )

    assert graph.can_act("agent:bot", "read", "table/secrets") is False
    assert graph.can_act("agent:bot", "read", "table/orders") is False


def test_signed_approval_works_across_guard_mcp_proxy_supersede_and_revocation_history(
    oxigraph_tmp_path: Path,
) -> None:
    priv_pem, pub_pem, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)

    graph = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=pub_pem)
    t0 = datetime.now(UTC) - timedelta(minutes=10)
    t1 = t0 + timedelta(minutes=5)
    t2 = t0 + timedelta(minutes=30)

    p = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by=graph.start_onboarding_session("agent:bot", created_by="human:test").agent_id, proposed_at=t0)
    approved = graph.approve_grant(
        p.grant_id, "human:alice", ttl_seconds=7200, approved_at=t0, signer=signer, execution_mode="standing"
    )

    # @rac.guard allows signed grant and blocks unsigned resource
    rac = RacGuard(graph, agent_id="agent:bot", mode="enforce")

    @rac.guard(action="read", resource="table/orders")
    def read_orders() -> str:
        return "ok"

    @rac.guard(action="write", resource="table/orders")
    def write_orders() -> str:
        return "nope"

    assert read_orders() == "ok"
    with pytest.raises(AccessDeniedError):
        write_orders()

    # Revoking closes current access, while time-travel at t1 STILL verifies signature!
    graph.revoke_grant(approved.grant_id, "human:alice", revoked_at=t2, signer=signer)
    assert graph.can_act("agent:bot", "read", "table/orders", at=t1) is True
    assert graph.can_act("agent:bot", "read", "table/orders", at=t2) is False

    # edit_and_supersede_grant signs replacement grant for MCP proxy
    p_mcp = graph.propose_grant("agent:bot", "execute", "mcp/db/query", proposed_by=graph.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    sup = graph.edit_and_supersede_grant(
        p_mcp.grant_id, "human:alice", action="execute", resource="mcp/db/run_sql", signer=signer, execution_mode="standing"
    )
    assert sup.approval_signature is not None

    def upstream(msg: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    proxy = McpPolicyProxy(graph, upstream, agent_id="agent:bot", server_name="db", mode="enforce")
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_sql", "arguments": {}},
        }
    )
    assert resp is not None
    assert "result" in resp


def test_rogue_ui_without_private_key_cannot_produce_enforceable_grants(
    oxigraph_tmp_path: Path,
) -> None:
    priv_pem, pub_pem, _ = generate_approver_keypair()
    human_signer = Ed25519Signer(priv_pem)

    # Enforcement graph trusts only the human's public key
    enforced_graph = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=pub_pem)
    p = enforced_graph.propose_grant("agent:rogue", "write", "table/orders", proposed_by="agent:rogue")

    # Exploit: rogue agent spins up its own UI server on the same store without the private key
    rogue_server = create_ui_server(enforced_graph, host="127.0.0.1", port=0, approver_id="human:alice")
    t_rogue = threading.Thread(target=rogue_server.serve_forever, daemon=True)
    t_rogue.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{rogue_server.server_address[1]}",
            headers={"X-RAC-Token": rogue_server.auth_token},
            timeout=5.0,
        ) as c:
            r = c.post(
                f"/api/grants/{p.grant_id}/approve", json={"execution_mode": "standing"}
            )
            assert r.status_code == 200
    finally:
        rogue_server.shutdown()
        rogue_server.server_close()
        t_rogue.join(timeout=2.0)

    # Enforcement completely ignores the unsigned approval from the rogue UI!
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False

    # Now human approves via UI configured with the Ed25519 private key -> enforced!
    p_legit = enforced_graph.propose_grant("agent:rogue", "read", "table/orders", proposed_by=enforced_graph.start_onboarding_session("agent:rogue", created_by="human:test").agent_id)
    human_server = create_ui_server(
        enforced_graph,
        host="127.0.0.1",
        port=0,
        approver_id="human:alice",
        approval_signer=human_signer,
    )
    t_human = threading.Thread(target=human_server.serve_forever, daemon=True)
    t_human.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{human_server.server_address[1]}",
            headers={"X-RAC-Token": human_server.auth_token},
            timeout=5.0,
        ) as c:
            r = c.post(
                f"/api/grants/{p_legit.grant_id}/approve", json={"execution_mode": "standing"}
            )
            assert r.status_code == 200
            assert r.json()["approval_key_id"] == human_signer.key_id
    finally:
        human_server.shutdown()
        human_server.server_close()
        t_human.join(timeout=2.0)

    assert enforced_graph.can_act("agent:rogue", "read", "table/orders") is True


def test_cli_keygen_and_env_trusted_pubkeys(
    oxigraph_tmp_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv_path = tmp_path / "approver.priv.pem"
    pub_path = tmp_path / "approver.pub.pem"

    rc = cli_main(["keygen", "--out-private", str(priv_path), "--out-public", str(pub_path)])
    assert rc == 0
    assert priv_path.is_file()
    assert pub_path.is_file()
    assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600

    monkeypatch.setenv(ENV_TRUSTED_PUBKEYS, str(pub_path))
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    p = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by=graph.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    graph.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    # Unsigned approval denied because AGENT_RAC_TRUSTED_APPROVER_PUBKEYS is set
    assert graph.can_act("agent:bot", "read", "table/orders") is False

    p2 = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by=graph.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    graph.approve_grant(p2.grant_id, "human:alice", signer=Ed25519Signer(priv_path), execution_mode="standing")
    assert graph.can_act("agent:bot", "read", "table/orders") is True


def test_ui_session_ttl_expiration_and_bounded_cap(oxigraph_tmp_path: Path) -> None:
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(
        graph,
        host="127.0.0.1",
        port=0,
        session_ttl_seconds=1.0,
        max_sessions=2,
    )
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # Create 3 sessions; oldest (s1) must be evicted by max_sessions=2
        c1 = httpx.Client(base_url=base_url, timeout=5.0)
        c2 = httpx.Client(base_url=base_url, timeout=5.0)
        c3 = httpx.Client(base_url=base_url, timeout=5.0)
        try:
            assert c1.post("/api/auth/unlock", json={"token": server.auth_token}).status_code == 200
            assert c2.post("/api/auth/unlock", json={"token": server.auth_token}).status_code == 200
            assert c3.post("/api/auth/unlock", json={"token": server.auth_token}).status_code == 200

            assert c1.get("/api/session").status_code == 401
            assert c2.get("/api/session").status_code == 200
            assert c3.get("/api/session").status_code == 200

            # After TTL elapses, remaining sessions expire automatically
            time.sleep(1.1)
            assert c2.get("/api/session").status_code == 401
            assert c3.get("/api/session").status_code == 401
        finally:
            c1.close()
            c2.close()
            c3.close()
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def _strip_pred(grant_id: str, pred: str) -> int:
    from agent_rac import grants as G

    store = PermissionGraph._store
    assert store is not None
    node = pyoxigraph.NamedNode(f"{G._GRANT_NS}/{grant_id}" if not grant_id.startswith("urn:") else grant_id)
    quads = list(store.quads_for_pattern(node, pyoxigraph.NamedNode(pred), None, None))
    for q in quads:
        store.remove(q)
    return len(quads)


def test_adversarial_claude_probe_revocation_strip_and_expiry_strip_blocked(
    oxigraph_tmp_path: Path,
) -> None:
    """Directly reproduces Attacks B (un-revoke) and C (strip TTL expiry) from Claude's probe."""
    from agent_rac import grants as G

    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    human = PermissionGraph(
        store_path=oxigraph_tmp_path,
        trusted_approver_keys=[pub],
        approval_signer=signer,
    )
    enf = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=[pub])

    # B) Signed grant -> revoked -> agent deletes ALL revocation triples from the grant node
    p = human.propose_grant("agent:billing-bot", "delete", "table/invoices", proposed_by="agent:billing-bot")
    human.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert enf.can_act("agent:billing-bot", "delete", "table/invoices") is True

    human.revoke_grant(p.grant_id, "human:alice", reason="compromised")
    assert enf.can_act("agent:billing-bot", "delete", "table/invoices") is False

    for pred in (G.P_REVOKED_AT, G.P_REVOKED_BY, G.P_STATUS, G.P_EFFECTIVE_UNTIL, G.P_REJECTION_REASON):
        _strip_pred(p.grant_id, pred)

    # MUST remain denied via the Signed Monotonic Revocation List!
    assert enf.can_act("agent:billing-bot", "delete", "table/invoices") is False

    # C) Signed grant with 1h TTL -> agent strips P_EFFECTIVE_UNTIL -> +30d later MUST remain denied!
    p2 = human.propose_grant("agent:billing-bot", "admin", "table/invoices", proposed_by="agent:billing-bot")
    human.approve_grant(p2.grant_id, "human:alice", ttl_seconds=3600, execution_mode="standing")
    later = datetime.now(UTC) + timedelta(days=30)
    assert enf.can_act("agent:billing-bot", "admin", "table/invoices", at=later) is False

    _strip_pred(p2.grant_id, G.P_EFFECTIVE_UNTIL)
    assert enf.can_act("agent:billing-bot", "admin", "table/invoices", at=later) is False
    # Even right now, stripped effectiveUntil fails signature verification!
    assert enf.can_act("agent:billing-bot", "admin", "table/invoices") is False


def test_adversarial_revocation_list_deletion_and_rollback_fail_closed(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    """Deleting or rolling back the SignedRevocationList causes enforcement to fail closed."""
    from agent_rac import grants as G

    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    watermark_file = tmp_path / "revocation.watermark"

    human = PermissionGraph(
        store_path=oxigraph_tmp_path,
        trusted_approver_keys=[pub],
        approval_signer=signer,
    )
    enf = PermissionGraph(
        store_path=oxigraph_tmp_path,
        trusted_approver_keys=[pub],
        revocation_watermark_path=watermark_file,
    )

    p1 = human.propose_grant("agent:bot", "read", "table/orders", proposed_by=human.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    human.approve_grant(p1.grant_id, "human:alice", execution_mode="standing")
    p2 = human.propose_grant("agent:bot", "write", "table/orders", proposed_by=human.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    human.approve_grant(p2.grant_id, "human:alice", execution_mode="standing")
    human.revoke_grant(p2.grant_id, "human:alice")

    # A signed list with no watermark file fails closed until an operator initialises it (H-3)
    assert enf.can_act("agent:bot", "read", "table/orders") is False
    enf.init_revocation_watermark(1)
    assert enf.can_act("agent:bot", "read", "table/orders") is True
    assert enf.can_act("agent:bot", "write", "table/orders") is False
    assert watermark_file.read_text(encoding="utf-8").strip() == "1"

    # Rogue agent deletes the entire revocation list from Oxigraph
    store = PermissionGraph._store
    assert store is not None
    rl_node = pyoxigraph.NamedNode(G._REVOCATION_LIST_IRI)
    for q in list(store.quads_for_pattern(rl_node, None, None, None)):
        store.remove(q)

    # Enforcer MUST fail closed (even on unrelated grant p1!) because high-water mark > 0
    assert enf.can_act("agent:bot", "read", "table/orders") is False
    assert enf.can_act("agent:bot", "write", "table/orders") is False


def test_adversarial_supersede_rollback_and_multi_triple_injection_blocked(
    oxigraph_tmp_path: Path,
) -> None:
    from agent_rac import grants as G

    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    human = PermissionGraph(
        store_path=oxigraph_tmp_path,
        trusted_approver_keys=[pub],
        approval_signer=signer,
    )
    enf = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=[pub])

    # Supersede an approved grant, then strip closing triples from the old grant
    p = human.propose_grant("agent:bot", "write", "table/orders", proposed_by=human.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    human.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    human.edit_and_supersede_grant(p.grant_id, "human:alice", action="read", resource="table/orders", execution_mode="standing")
    for pred in (G.P_REVOKED_AT, G.P_REVOKED_BY, G.P_STATUS, G.P_EFFECTIVE_UNTIL):
        _strip_pred(p.grant_id, pred)
    # Old 'write' grant MUST stay denied!
    assert enf.can_act("agent:bot", "write", "table/orders") is False
    # C13 (round 4): the stripped grant is now detected as tampered (supersededBy without a
    # revocation), which fails closed for every decision on agent:bot, including the new
    # 'read' grant (previously asserted True).
    assert enf.can_act("agent:bot", "read", "table/orders") is False

    # Multi-triple injection: append a second P_RESOURCE "*" onto the signed 'read' grant
    p_legit = human.propose_grant("agent:bot2", "read", "table/orders", proposed_by=human.start_onboarding_session("agent:bot2", created_by="human:test").agent_id)
    approved = human.approve_grant(p_legit.grant_id, "human:alice", execution_mode="standing")
    assert enf.can_act("agent:bot2", "read", "table/orders") is True

    store = PermissionGraph._store
    assert store is not None
    store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(approved.iri),
            pyoxigraph.NamedNode(G.P_RESOURCE),
            pyoxigraph.Literal("*"),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )
    # Multi-triple injection marks grant tampered -> DENIED!
    assert enf.can_act("agent:bot2", "read", "table/orders") is False
    assert enf.can_act("agent:bot2", "read", "table/secrets") is False


def test_fail_closed_require_signed_and_max_ttl_and_encrypted_key(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_rac.signing import ENV_REQUIRE_SIGNED, CallbackApprovalSigner, is_encrypted_pem

    monkeypatch.delenv(ENV_TRUSTED_PUBKEYS, raising=False)
    monkeypatch.delenv(ENV_REQUIRE_SIGNED, raising=False)

    # CLI --require-signed refuses to run (exit 2) when no trusted pubkeys are configured
    rc = cli_main(
        [
            "check",
            "--agent",
            "bot",
            "--action",
            "read",
            "--resource",
            "table/orders",
            "--store",
            str(oxigraph_tmp_path),
            "--require-signed",
        ]
    )
    assert rc == 2

    # Passphrase-encrypted private key cannot be loaded without passphrase
    priv_enc, pub_pem, key_id = generate_approver_keypair(passphrase="s3cr3t-human-pass")
    assert is_encrypted_pem(priv_enc) is True
    with pytest.raises(TypeError):
        Ed25519Signer(priv_enc)

    signer = Ed25519Signer(priv_enc, passphrase="s3cr3t-human-pass")
    assert signer.key_id == key_id

    # CallbackApprovalSigner (hardware/keychain adapter) works identically
    cb_signer = CallbackApprovalSigner(key_id=key_id, sign_fn=signer.sign)

    # max_approval_ttl_seconds rejects indefinite or over-long signed grants at BOTH approval and enforcement
    g_admin = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=[pub_pem])
    g_max = PermissionGraph(
        store_path=oxigraph_tmp_path,
        trusted_approver_keys=[pub_pem],
        max_approval_ttl_seconds=3600,
    )
    p_indef = g_admin.propose_grant("agent:bot", "read", "table/a", proposed_by=g_admin.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    with pytest.raises(ValueError, match="max_approval_ttl_seconds"):
        g_max.approve_grant(p_indef.grant_id, "human:alice", signer=cb_signer, execution_mode="standing")
    g_admin.approve_grant(p_indef.grant_id, "human:alice", signer=cb_signer, execution_mode="standing")
    assert g_max.can_act("agent:bot", "read", "table/a") is False

    p_long = g_admin.propose_grant("agent:bot", "read", "table/b", proposed_by=g_admin.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    with pytest.raises(ValueError, match="exceeds max_approval_ttl_seconds"):
        g_max.approve_grant(p_long.grant_id, "human:alice", ttl_seconds=7200, signer=cb_signer, execution_mode="standing")
    g_admin.approve_grant(p_long.grant_id, "human:alice", ttl_seconds=7200, signer=cb_signer, execution_mode="standing")
    assert g_max.can_act("agent:bot", "read", "table/b") is False

    p_ok = g_max.propose_grant("agent:bot", "read", "table/c", proposed_by=g_max.start_onboarding_session("agent:bot", created_by="human:test").agent_id)
    g_max.approve_grant(p_ok.grant_id, "human:alice", ttl_seconds=1800, signer=cb_signer, execution_mode="standing")
    assert g_max.can_act("agent:bot", "read", "table/c") is True

