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

    # Exploit 1: Rogue agent calls approve_grant() directly on the store (unsigned)
    p1 = enforced_graph.propose_grant("agent:rogue", "write", "table/orders", proposed_by="agent:rogue")
    enforced_graph.approve_grant(p1.grant_id, "human:alice")
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False

    # Exploit 2: Rogue agent signs approval with its own self-generated Ed25519 key
    p2 = enforced_graph.propose_grant("agent:rogue", "write", "table/orders", proposed_by="agent:rogue")
    enforced_graph.approve_grant(p2.grant_id, "human:alice", signer=rogue_signer)
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False

    # Legitimate human approval signed with the trusted Ed25519 private key succeeds
    p3 = enforced_graph.propose_grant("agent:rogue", "read", "table/orders", proposed_by="scanner")
    approved = enforced_graph.approve_grant(p3.grant_id, "human:alice", signer=human_signer)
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
    p = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by="scanner")
    approved = graph.approve_grant(p.grant_id, "human:alice", signer=signer)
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

    p = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by="scanner", proposed_at=t0)
    approved = graph.approve_grant(
        p.grant_id, "human:alice", ttl_seconds=7200, approved_at=t0, signer=signer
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
    graph.revoke_grant(approved.grant_id, "human:alice", revoked_at=t2)
    assert graph.can_act("agent:bot", "read", "table/orders", at=t1) is True
    assert graph.can_act("agent:bot", "read", "table/orders", at=t2) is False

    # edit_and_supersede_grant signs replacement grant for MCP proxy
    p_mcp = graph.propose_grant("agent:bot", "execute", "mcp/db/query", proposed_by="scanner")
    sup = graph.edit_and_supersede_grant(
        p_mcp.grant_id, "human:alice", action="execute", resource="mcp/db/run_sql", signer=signer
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
            r = c.post(f"/api/grants/{p.grant_id}/approve", json={})
            assert r.status_code == 200
    finally:
        rogue_server.shutdown()
        rogue_server.server_close()
        t_rogue.join(timeout=2.0)

    # Enforcement completely ignores the unsigned approval from the rogue UI!
    assert enforced_graph.can_act("agent:rogue", "write", "table/orders") is False

    # Now human approves via UI configured with the Ed25519 private key -> enforced!
    p_legit = enforced_graph.propose_grant("agent:rogue", "read", "table/orders", proposed_by="scanner")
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
            r = c.post(f"/api/grants/{p_legit.grant_id}/approve", json={})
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
    p = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by="scanner")
    graph.approve_grant(p.grant_id, "human:alice")
    # Unsigned approval denied because AGENT_RAC_TRUSTED_APPROVER_PUBKEYS is set
    assert graph.can_act("agent:bot", "read", "table/orders") is False

    p2 = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by="scanner")
    graph.approve_grant(p2.grant_id, "human:alice", signer=Ed25519Signer(priv_path))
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
