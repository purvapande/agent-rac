"""Tests for the embedded local Open Source UI (`rac ui`) and Guided Onboarding."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from agent_rac.cli import main as cli_main
from agent_rac.graph import PermissionGraph
from agent_rac.ui_server import create_ui_server


@pytest.fixture
def ui_client(oxigraph_tmp_path: Path, tmp_path: Path) -> Iterator[tuple[httpx.Client, Path]]:
    scan_root = tmp_path / "workspace"
    app_dir = scan_root / "billing_agent"
    app_dir.mkdir(parents=True)
    (app_dir / "tools.py").write_text(
        "import os\nSTRIPE_KEY = os.getenv('STRIPE_API_KEY')\n"
        "def run():\n    return open('invoices/q4.csv', 'r').read()\n",
        encoding="utf-8",
    )

    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(
        graph,
        host="127.0.0.1",
        port=0,
        approver_id="human:alice",
        scan_root=scan_root,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=5.0) as client:
            yield client, scan_root
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_ui_serves_html_and_health(ui_client: tuple[httpx.Client, Path]) -> None:
    client, _ = ui_client
    r_html = client.get("/")
    assert r_html.status_code == 200
    assert "text/html" in r_html.headers["content-type"]
    assert "Guided Agent Onboarding Wizard" in r_html.text

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    data = r_health.json()
    assert data["status"] == "ok"
    assert data["mode"] == "oss-local-ui"
    assert data["scan_root_configured"] is True


def test_ui_grant_lifecycle_and_time_travel_simulation(
    ui_client: tuple[httpx.Client, Path],
) -> None:
    client, _ = ui_client

    # Propose grant
    r_prop = client.post(
        "/api/grants/propose",
        json={
            "subject": "agent:demo-bot",
            "action": "read",
            "resource": "table/orders",
            "risk_level": "medium",
            "reasoning": "Read orders for support",
        },
    )
    assert r_prop.status_code == 201
    grant_id = r_prop.json()["grant_id"]

    # Default-deny before approval
    r_sim_before = client.post(
        "/api/simulate",
        json={"agent_id": "agent:demo-bot", "action": "read", "resource": "table/orders"},
    )
    assert r_sim_before.status_code == 200
    assert r_sim_before.json()["allowed"] is False

    # Approve with 1h TTL
    r_app = client.post(f"/api/grants/{grant_id}/approve", json={"ttl_seconds": 3600})
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "approved"
    assert r_app.json()["approved_by"] == "human:alice"

    # Now allowed
    r_sim_after = client.post(
        "/api/simulate",
        json={"agent_id": "agent:demo-bot", "action": "read", "resource": "table/orders"},
    )
    assert r_sim_after.status_code == 200
    assert r_sim_after.json()["allowed"] is True

    # Lineage endpoint
    r_lin = client.get(f"/api/grants/{grant_id}/lineage")
    assert r_lin.status_code == 200
    assert len(r_lin.json()["lineage"]) == 1

    # Revoke
    r_rev = client.post(f"/api/grants/{grant_id}/revoke", json={"reason": "Done"})
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == "revoked"


def test_ui_guided_onboarding_catalog_browse_scan_and_stage(
    ui_client: tuple[httpx.Client, Path],
) -> None:
    client, _ = ui_client

    # 1. Tool catalog (9 categories)
    r_cat = client.get("/api/onboarding/catalog")
    assert r_cat.status_code == 200
    tools = r_cat.json()["tools"]
    assert len(tools) == 9
    tool_ids = {t["id"] for t in tools}
    assert {"email", "database", "github", "payments", "chat"}.issubset(tool_ids)

    # 2. Sandboxed directory browse + path traversal blocked
    r_browse = client.get("/api/onboarding/browse?path=")
    assert r_browse.status_code == 200
    names = {e["name"] for e in r_browse.json()["entries"]}
    assert "billing_agent" in names

    r_escape = client.get("/api/onboarding/browse?path=../../etc")
    assert r_escape.status_code in (400, 403)

    # 3. Scan ONLY mapped directory
    r_scan = client.post(
        "/api/onboarding/scan",
        json={"agent_id": "billing-bot", "paths": ["billing_agent"]},
    )
    assert r_scan.status_code == 200
    assert r_scan.json()["finding_count"] >= 2

    # 4. Stage proposals + receive integration snippets
    r_stage = client.post(
        "/api/onboarding/stage",
        json={
            "agent_id": "billing-bot",
            "selected_tools": ["email", "github"],
            "grants": [
                {
                    "action": "read",
                    "resource": "mcp/email/read_inbox",
                    "risk_level": "medium",
                    "sensitivity": "confidential",
                    "reasoning": "Read support emails",
                }
            ],
        },
    )
    assert r_stage.status_code == 201
    staged = r_stage.json()
    assert staged["staged_count"] == 1
    assert "mcp_config_json" in staged["snippets"]
    assert "cli_shadow_to_enforce" in staged["snippets"]
    assert "python_sdk" in staged["snippets"]


def test_ui_sample_agent_and_lethal_trifecta_block(
    ui_client: tuple[httpx.Client, Path],
) -> None:
    client, _ = ui_client
    r_sample = client.post("/api/onboarding/sample", json={})
    assert r_sample.status_code == 201
    grants = r_sample.json()["grants"]
    assert len(grants) == 5

    secret_g = next(g for g in grants if g["resource"] == "secret/STRIPE_API_KEY")
    egress_g = next(g for g in grants if g["resource"] == "api/hooks.partner.example/notify")

    assert client.post(f"/api/grants/{secret_g['grant_id']}/approve", json={}).status_code == 200
    r_blocked = client.post(f"/api/grants/{egress_g['grant_id']}/approve", json={})
    assert r_blocked.status_code == 409
    assert "no-lethal-trifecta" in r_blocked.json()["detail"]


def test_cli_ui_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main(["ui", "--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--port" in out
    assert "--scan-root" in out
    assert "--no-open" in out
