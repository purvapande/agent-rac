"""Tests for the embedded local Open Source UI (`rac ui`), Guided Onboarding, and security."""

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
def ui_env(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> Iterator[tuple[str, str, Path, PermissionGraph]]:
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
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base_url, server.auth_token, scan_root, graph
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.fixture
def ui_client(
    ui_env: tuple[str, str, Path, PermissionGraph],
) -> Iterator[tuple[httpx.Client, Path]]:
    base_url, token, scan_root, _graph = ui_env
    with httpx.Client(
        base_url=base_url,
        headers={"X-RAC-Token": token},
        timeout=5.0,
    ) as client:
        yield client, scan_root


def test_ui_serves_html_without_leaking_token_and_health(
    ui_env: tuple[str, str, Path, PermissionGraph],
) -> None:
    base_url, token, _, _ = ui_env
    with httpx.Client(base_url=base_url, timeout=5.0) as anon:
        r_html = anon.get("/")
        assert r_html.status_code == 200
        assert "text/html" in r_html.headers["content-type"]
        assert "Onboard an Agent" in r_html.text
        # Critical: unauthenticated HTML must NEVER leak the session token
        assert token not in r_html.text

        r_health = anon.get("/api/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"


def test_security_unauthenticated_requests_rejected(
    ui_env: tuple[str, str, Path, PermissionGraph],
) -> None:
    base_url, _token, _scan_root, graph = ui_env
    proposal = graph.propose_grant("agent:rogue", "write", "table/orders", proposed_by=graph.start_onboarding_session("agent:rogue", created_by="human:test").agent_id)

    with httpx.Client(base_url=base_url, timeout=5.0) as anon:
        assert anon.get("/api/grants").status_code == 401
        assert anon.get("/api/onboarding/catalog").status_code == 401
        assert anon.get("/api/onboarding/browse?path=").status_code == 401
        assert anon.post("/api/grants/propose", json={"subject": "a", "action": "read", "resource": "table/x"}).status_code == 401
        assert anon.post(f"/api/grants/{proposal.grant_id}/approve", json={}).status_code == 401
        assert anon.post(f"/api/grants/{proposal.grant_id}/reject", json={}).status_code == 401
        assert anon.post(f"/api/grants/{proposal.grant_id}/revoke", json={}).status_code == 401
        assert anon.post(f"/api/grants/{proposal.grant_id}/supersede", json={}).status_code == 401
        assert anon.post("/api/onboarding/sample", json={}).status_code == 401

    # Proposal must remain unapproved
    reloaded = graph.get_grant(proposal.grant_id)
    assert reloaded is not None
    assert reloaded.status.value == "proposed"


def test_security_approver_id_in_body_is_ignored_and_never_spoofable(
    ui_client: tuple[httpx.Client, Path],
) -> None:
    client, _ = ui_client
    r_prop = client.post(
        "/api/grants/propose",
        json={"subject": "agent:bot", "action": "read", "resource": "table/orders"},
    )
    assert r_prop.status_code == 201
    grant_id = r_prop.json()["grant_id"]

    # Attempt to spoof approver_id in body on approve and revoke
    r_app = client.post(
        f"/api/grants/{grant_id}/approve",
        json={"approver_id": "human:spoofed-boss", "execution_mode": "standing"},
    )
    assert r_app.status_code == 200
    assert r_app.json()["approved_by"] == "human:alice"

    r_rev = client.post(
        f"/api/grants/{grant_id}/revoke",
        json={"approver_id": "human:spoofed-boss", "reason": "done"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["revoked_by"] == "human:alice"


def test_security_cookie_bootstrap_csrf_and_origin_host_checks(
    ui_env: tuple[str, str, Path, PermissionGraph],
) -> None:
    base_url, token, _scan_root, graph = ui_env
    proposal = graph.propose_grant("agent:bot", "read", "table/orders", proposed_by=graph.start_onboarding_session("agent:bot", created_by="human:test").agent_id)

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=5.0) as browser:
        # Query-string ?token= unlock is disabled (A14) so tokens never leak via URL/history
        assert browser.get("/?token=wrong-token").status_code == 400
        assert browser.get(f"/?token={token}").status_code == 400

        # Valid POST /api/auth/unlock sets HttpOnly SameSite=Strict cookie
        r_boot = browser.post("/api/auth/unlock", json={"token": token})
        assert r_boot.status_code == 200
        set_cookie = r_boot.headers.get("set-cookie", "")
        assert "HttpOnly" in set_cookie
        assert "SameSite=Strict" in set_cookie

        # Authenticated session endpoint returns CSRF token
        r_sess = browser.get("/api/session")
        assert r_sess.status_code == 200
        csrf = r_sess.json()["csrf_token"]
        assert csrf

        # Cookie POST without X-RAC-CSRF is blocked (403)
        r_no_csrf = browser.post(f"/api/grants/{proposal.grant_id}/approve", json={})
        assert r_no_csrf.status_code == 403

        # Cross-origin POST is blocked (403)
        r_cross = browser.post(
            f"/api/grants/{proposal.grant_id}/approve",
            json={},
            headers={"X-RAC-CSRF": csrf, "Origin": "https://evil.example"},
        )
        assert r_cross.status_code == 403

        # DNS-rebinding Host header is blocked (403)
        r_host = browser.get("/api/grants", headers={"Host": "evil.example:8787"})
        assert r_host.status_code == 403

        # Cookie POST WITH valid X-RAC-CSRF and same-origin succeeds
        r_ok = browser.post(
            f"/api/grants/{proposal.grant_id}/approve",
            json={"execution_mode": "standing"},
            headers={"X-RAC-CSRF": csrf, "Origin": base_url},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["approved_by"] == "human:alice"


def test_security_rejects_agent_approver_at_startup(oxigraph_tmp_path: Path) -> None:
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    with pytest.raises(ValueError, match="human identity"):
        create_ui_server(graph, port=0, approver_id="agent:evil")


def test_ui_grant_lifecycle_and_time_travel_simulation(
    ui_client: tuple[httpx.Client, Path],
) -> None:
    client, _ = ui_client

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

    r_sim_before = client.post(
        "/api/simulate",
        json={"agent_id": "agent:demo-bot", "action": "read", "resource": "table/orders"},
    )
    assert r_sim_before.status_code == 200
    assert r_sim_before.json()["allowed"] is False

    r_app = client.post(f"/api/grants/{grant_id}/approve", json={"ttl_seconds": 3600, "execution_mode": "standing"})
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "approved"
    assert r_app.json()["approved_by"] == "human:alice"

    r_sim_after = client.post(
        "/api/simulate",
        json={"agent_id": "agent:demo-bot", "action": "read", "resource": "table/orders"},
    )
    assert r_sim_after.status_code == 200
    assert r_sim_after.json()["allowed"] is True

    r_lin = client.get(f"/api/grants/{grant_id}/lineage")
    assert r_lin.status_code == 200
    assert len(r_lin.json()["lineage"]) == 1

    r_rev = client.post(f"/api/grants/{grant_id}/revoke", json={"reason": "Done"})
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == "revoked"


def test_ui_guided_onboarding_catalog_browse_scan_and_stage(
    ui_client: tuple[httpx.Client, Path],
) -> None:
    client, _ = ui_client

    r_cat = client.get("/api/onboarding/catalog")
    assert r_cat.status_code == 200
    tools = r_cat.json()["tools"]
    assert len(tools) == 9
    tool_ids = {t["id"] for t in tools}
    assert {"email", "database", "github", "payments", "chat"}.issubset(tool_ids)

    r_browse = client.get("/api/onboarding/browse?path=")
    assert r_browse.status_code == 200
    names = {e["name"] for e in r_browse.json()["entries"]}
    assert "billing_agent" in names

    r_escape = client.get("/api/onboarding/browse?path=../../etc")
    assert r_escape.status_code in (400, 403)

    r_scan = client.post(
        "/api/onboarding/scan",
        json={"agent_id": "billing-bot", "paths": ["billing_agent"]},
    )
    assert r_scan.status_code == 200
    assert r_scan.json()["finding_count"] >= 2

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

    # Raw secrets are flagged "not recommended"; the admin confirms to approve anyway.
    assert secret_g["recommendation"] == "reject"
    flagged = client.post(
        f"/api/grants/{secret_g['grant_id']}/approve", json={"execution_mode": "standing"}
    )
    assert flagged.status_code == 409 and flagged.json()["code"] == "acknowledge_required"
    standing = {"execution_mode": "standing", "acknowledge_recommendation": True}
    assert client.post(f"/api/grants/{secret_g['grant_id']}/approve", json=standing).status_code == 200
    r_blocked = client.post(f"/api/grants/{egress_g['grant_id']}/approve", json=standing)
    assert r_blocked.status_code == 409
    assert "no-lethal-trifecta" in r_blocked.json()["detail"]


def test_cli_ui_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main(["ui", "--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--port" in out
    assert "--scan-root" in out
    assert "--no-scan-root" in out
    assert "--no-open" in out


def test_ui_html_omits_load_sample_agent(authed_client: tuple[httpx.Client, Path]) -> None:
    client, _ = authed_client
    r = client.get("/")
    assert r.status_code == 200
    assert "Load Sample Agent" not in r.text
    assert "loadSampleAgent" not in r.text


def test_cli_ui_defaults_scan_root_to_cwd_and_supports_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[dict[str, object]] = []

    def fake_serve_ui(graph: object, **kwargs: object) -> None:
        captured.append(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AGENT_RAC_SCAN_ROOT", raising=False)
    monkeypatch.setattr("agent_rac.ui_server.serve_ui", fake_serve_ui)

    store = tmp_path / "store"
    assert cli_main(["ui", "--store", str(store), "--no-open"]) == 0
    assert captured[-1]["scan_root"] == tmp_path.resolve()
    assert captured[-1]["disable_scan_root"] is False

    assert cli_main(["ui", "--store", str(store), "--no-scan-root", "--no-open"]) == 0
    assert captured[-1]["scan_root"] is None
    assert captured[-1]["disable_scan_root"] is True
