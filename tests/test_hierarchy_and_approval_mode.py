"""Tests for Resource Hierarchy (`perm:parent`), Sensitivity-Guarded Inheritance,
MCP `perm:toolMode` scoping, Per-Grant `require_human_approval`, and Resource Tree UI.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import httpx
import pyoxigraph

from agent_rac import (
    ExecutionMode,
    PermissionGraph,
)
from agent_rac.grants import P_EXECUTION_MODE
from agent_rac.hierarchy import (
    ancestors_for_resource,
    build_resource_tree,
    classify_mcp_tool_mode,
    derive_parent_chain,
    materialize_resource_hierarchy,
)
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import (
    APPROVAL_REQUIRED_ERROR_CODE,
    InMemoryMcpTransport,
    McpPolicyProxy,
)
from agent_rac.signing import Ed25519Signer, generate_approver_keypair
from agent_rac.ui_server import create_ui_server


def _approve(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    execution_mode: str = "standing",
    signer: Any = None,
) -> Any:
    p = pg.propose_grant(
        subject,
        action,
        resource,
        proposed_by="test",
        execution_mode=execution_mode,
    )
    return pg.approve_grant(
        p.grant_id,
        "human:alice",
        execution_mode=execution_mode,
        signer=signer,
    )


def test_derive_parent_chain_covers_all_10_categories() -> None:
    assert [k for k, _ in derive_parent_chain("code/src/billing/invoice.py")] == [
        "code/src",
        "code/src/billing",
        "code/src/billing/invoice.py",
    ]
    assert [k for k, _ in derive_parent_chain("table/prod_db.orders.customer_ssn")] == [
        "table/prod_db",
        "table/prod_db.orders",
        "table/prod_db.orders.customer_ssn",
    ]
    assert [k for k, _ in derive_parent_chain("mcp/github/create_pr")] == [
        "mcp/github",
        "mcp/github/create_pr",
    ]
    assert [k for k, _ in derive_parent_chain("api/api.stripe.com/v1/charges")] == [
        "api/api.stripe.com",
        "api/api.stripe.com/v1",
        "api/api.stripe.com/v1/charges",
    ]
    assert [k for k, _ in derive_parent_chain("secret/prod/STRIPE_API_KEY")] == [
        "secret/prod",
        "secret/prod/STRIPE_API_KEY",
    ]
    assert [k for k, _ in derive_parent_chain("doc/finance/q4/report.pdf")] == [
        "doc/finance",
        "doc/finance/q4",
        "doc/finance/q4/report.pdf",
    ]
    assert [k for k, _ in derive_parent_chain("queue/billing/invoices.created")] == [
        "queue/billing",
        "queue/billing/invoices.created",
    ]
    assert [k for k, _ in derive_parent_chain("infra/prod/us-east/web-1")] == [
        "infra/prod",
        "infra/prod/us-east",
        "infra/prod/us-east/web-1",
    ]
    assert [k for k, _ in derive_parent_chain("pii/customer/ssn")] == [
        "pii/customer",
        "pii/customer/ssn",
    ]
    assert [k for k, _ in derive_parent_chain("permissions/agent:bot")] == [
        "permissions/agent:bot",
    ]


def test_sparql_parent_inheritance_and_sensitivity_guard(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    materialize_resource_hierarchy(pg.store, "code/src/billing/invoice.py")
    materialize_resource_hierarchy(pg.store, "code/src/.env")
    materialize_resource_hierarchy(pg.store, "table/prod_db.orders.total")
    materialize_resource_hierarchy(pg.store, "table/prod_db.orders.customer_ssn")

    ancestors = ancestors_for_resource(pg.store, "code/src/billing/invoice.py")
    assert "code/src/billing" in ancestors
    assert "code/src" in ancestors

    # Grant read on folder code/src
    _approve(pg, "agent:dev", "read", "code/src")
    assert pg.can_act("agent:dev", "read", "code/src/billing/invoice.py") is True
    # Sensitivity guard: .env is restricted > internal, so NOT inherited!
    assert pg.can_act("agent:dev", "read", "code/src/.env") is False

    # Grant read on table/prod_db.orders
    _approve(pg, "agent:analyst", "read", "table/prod_db.orders")
    assert pg.can_act("agent:analyst", "read", "table/prod_db.orders.total") is True
    # Sensitivity guard: customer_ssn is restricted > confidential, so NOT inherited!
    assert pg.can_act("agent:analyst", "read", "table/prod_db.orders.customer_ssn") is False

    # Secrets never inherit automatically
    _approve(pg, "agent:ops", "read", "secret/prod")
    assert pg.can_act("agent:ops", "read", "secret/prod/STRIPE_API_KEY") is False


def test_mcp_server_grant_enforces_tool_mode_inheritance(oxigraph_tmp_path: Path) -> None:
    assert classify_mcp_tool_mode("list_issues") == "read"
    assert classify_mcp_tool_mode("create_pr") == "write"
    assert classify_mcp_tool_mode("delete_branch") == "delete"
    assert classify_mcp_tool_mode("run_sql") == "read-write"

    pg = PermissionGraph()
    materialize_resource_hierarchy(pg.store, "mcp/github/list_issues")
    materialize_resource_hierarchy(pg.store, "mcp/github/create_pr")
    materialize_resource_hierarchy(pg.store, "mcp/github/delete_branch")

    # Server-level `read` covers read tools only
    _approve(pg, "agent:reader", "read", "mcp/github")
    assert pg.can_act("agent:reader", "execute", "mcp/github/list_issues") is True
    assert pg.can_act("agent:reader", "execute", "mcp/github/create_pr") is False
    assert pg.can_act("agent:reader", "execute", "mcp/github/delete_branch") is False

    # Server-level `write` covers read + write tools, denies delete
    _approve(pg, "agent:writer", "write", "mcp/github")
    assert pg.can_act("agent:writer", "execute", "mcp/github/list_issues") is True
    assert pg.can_act("agent:writer", "execute", "mcp/github/create_pr") is True
    assert pg.can_act("agent:writer", "execute", "mcp/github/delete_branch") is False


def test_require_human_approval_signed_and_enforced_in_mcp_proxy(
    oxigraph_tmp_path: Path,
) -> None:
    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    pg = PermissionGraph(
        trusted_approver_keys=[pub],
        require_signed_approvals=True,
        approval_signer=signer,
    )

    g = _approve(
        pg,
        "agent:billing-bot",
        "execute",
        "mcp/payments/charge_card",
        execution_mode=ExecutionMode.REQUIRE_HUMAN_APPROVAL.value,
        signer=signer,
    )
    assert g.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL
    # Fail-closed in can_act, explicit approval_required in evaluate_access
    assert pg.can_act("agent:billing-bot", "execute", "mcp/payments/charge_card") is False
    assert (
        pg.evaluate_access("agent:billing-bot", "execute", "mcp/payments/charge_card")
        == "approval_required"
    )

    # MCP proxy returns -32004 APPROVAL_REQUIRED_ERROR_CODE with exact tool call details
    called: list[dict[str, Any]] = []

    def handler(msg: dict[str, Any]) -> dict[str, Any]:
        called.append(msg)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    proxy = McpPolicyProxy(
        pg,
        InMemoryMcpTransport(handler),
        agent_id="agent:billing-bot",
        server_name="payments",
    )
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "charge_card", "arguments": {"amount": 5000}},
        }
    )
    assert resp is not None
    assert resp["error"]["code"] == APPROVAL_REQUIRED_ERROR_CODE
    assert "Human approval required" in resp["error"]["message"]
    assert resp["error"]["data"]["tool_name"] == "charge_card"
    assert resp["error"]["data"]["arguments"] == {"amount": 5000}
    assert called == []

    # Tampering P_EXECUTION_MODE in raw store from require_human_approval -> standing MUST fail signature
    g_node = pyoxigraph.NamedNode(g.iri)
    pred = pyoxigraph.NamedNode(P_EXECUTION_MODE)
    graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
    for q in list(pg.store.quads_for_pattern(g_node, pred, None, graph_node)):
        pg.store.remove(q)
    pg.store.add(pyoxigraph.Quad(g_node, pred, pyoxigraph.Literal("standing"), graph_node))
    assert pg.can_act("agent:billing-bot", "execute", "mcp/payments/charge_card") is False
    assert (
        pg.evaluate_access("agent:billing-bot", "execute", "mcp/payments/charge_card") == "deny"
    )


def test_ui_resource_tree_endpoint_and_approval_mode(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    materialize_resource_hierarchy(pg.store, "code/src/billing/invoice.py")
    materialize_resource_hierarchy(pg.store, "code/src/.env")
    _approve(pg, "agent:dev", "read", "code/src")

    # Verify build_resource_tree metadata directly
    roots = build_resource_tree(pg, subject="agent:dev")
    src_node = next(r for r in roots if r["resource"] == "code/src")
    assert ".env" in src_node["excluded_descendants"]
    env_node = next(c for c in src_node["children"] if c["resource"] == "code/src/.env")
    assert env_node["excluded_from_parent"] is True

    # Verify HTTP UI endpoints + zero inline handlers
    server = create_ui_server(pg, host="127.0.0.1", port=0, approver_id="human:alice")
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=base) as client:
            html_resp = client.get("/")
            assert html_resp.status_code == 200
            assert "onclick=" not in html_resp.text
            assert "onchange=" not in html_resp.text
            assert "oninput=" not in html_resp.text
            assert "By Resource" in html_resp.text
            assert '<option value="require_human_approval">Review</option>' in html_resp.text

            unlock = client.post("/api/auth/unlock", json={"token": server.auth_token})
            assert unlock.status_code == 200
            csrf = unlock.json()["csrf_token"]
            headers = {"X-RAC-CSRF": csrf, "Origin": base}

            tree_resp = client.get("/api/resources/tree?subject=agent:dev")
            assert tree_resp.status_code == 200
            assert len(tree_resp.json()["roots"]) >= 1

            # Propose & approve with execution_mode=require_human_approval via UI API
            prop = client.post(
                "/api/grants/propose",
                headers=headers,
                json={
                    "subject": "agent:dev",
                    "action": "delete",
                    "resource": "table/invoices",
                    "risk_level": "high",
                    "execution_mode": "require_human_approval",
                },
            )
            assert prop.status_code == 201
            gid = prop.json()["grant_id"]

            # Delete rights are flagged "not recommended": the admin must confirm first.
            first = client.post(
                f"/api/grants/{gid}/approve",
                headers=headers,
                json={"execution_mode": "require_human_approval", "ttl_seconds": 3600},
            )
            assert first.status_code == 409
            assert first.json()["code"] == "acknowledge_required"
            appr = client.post(
                f"/api/grants/{gid}/approve",
                headers=headers,
                json={
                    "execution_mode": "require_human_approval",
                    "ttl_seconds": 3600,
                    "acknowledge_recommendation": True,
                },
            )
            assert appr.status_code == 200
            assert appr.json()["execution_mode"] == "require_human_approval"

            sim = client.post(
                "/api/simulate",
                headers=headers,
                json={
                    "agent_id": "agent:dev",
                    "action": "delete",
                    "resource": "table/invoices",
                },
            )
            assert sim.status_code == 200
            assert sim.json()["allowed"] is False
            assert sim.json()["decision"] == "approval_required"
    finally:
        server.shutdown()
        server.server_close()
