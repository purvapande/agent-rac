"""Tests for the five-step onboarding routes of `rac ui`."""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.ui_server import create_ui_server

sys.path.insert(0, str(Path(__file__).parent))
from test_mcp_discovery import FAKE_SERVER


@pytest.fixture
def env(
    oxigraph_tmp_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[httpx.Client, Path, PermissionGraph]]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    root = tmp_path / "ws"
    (root / "app" / "src").mkdir(parents=True)
    (root / "app" / "src" / "tools.py").write_text(
        "from langchain_core.tools import tool\n\n"
        "@tool\n"
        "def read_invoice(path: str) -> str:\n"
        "    '''Read.'''\n"
        "    return open('invoices/q4.csv').read()\n",
        encoding="utf-8",
    )
    (root / "app" / ".env").write_text("X=1\n", encoding="utf-8")
    script = tmp_path / "fake_mcp.py"
    script.write_text(FAKE_SERVER, encoding="utf-8")
    (root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fake": {"command": sys.executable, "args": [str(script)]}}}),
        encoding="utf-8",
    )
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(
        graph, host="127.0.0.1", port=0, approver_id="human:alice", scan_root=root
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=30.0,
        ) as client:
            yield client, root, graph
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_agent_profile_roundtrip_and_slug_validation(env) -> None:  # type: ignore[no-untyped-def]
    client, _root, _graph = env
    r = client.get("/api/onboarding/agent", params={"agent": "billing-bot"})
    assert r.status_code == 200 and r.json()["exists"] is False
    r = client.post(
        "/api/onboarding/agent",
        json={
            "agent_id": "billing-bot",
            "display_name": "Billing",
            "purpose": "Invoices",
            "owner": "alice",
            "runtime": "both",
        },
    )
    assert r.status_code == 200, r.text
    prof = client.get("/api/onboarding/agent", params={"agent": "agent:billing-bot"}).json()
    assert prof["exists"] is True
    assert prof["profile"]["display_name"] == "Billing"
    assert prof["profile"]["runtime"] == "both"
    assert prof["profile"]["workspace_root"]
    for bad in ["Bad Name", "../x", "", "a" * 80]:
        assert client.post("/api/onboarding/agent", json={"agent_id": bad}).status_code == 400
    assert (
        client.post(
            "/api/onboarding/agent", json={"agent_id": "ok", "runtime": "shell"}
        ).status_code
        == 400
    )


def test_mcp_discovery_and_tools_by_id_only(env) -> None:  # type: ignore[no-untyped-def]
    client, _root, _graph = env
    servers = client.get("/api/onboarding/mcp/servers").json()["servers"]
    fake = next(s for s in servers if s["name"] == "fake")
    assert fake["untrusted"] is True
    assert "command" not in fake and "url" not in fake
    # A server from a project file runs only after the person confirms it.
    r = client.post("/api/onboarding/mcp/tools", json={"server_id": fake["id"]})
    assert r.status_code == 409
    r = client.post(
        "/api/onboarding/mcp/tools", json={"server_id": fake["id"], "confirm_untrusted": True}
    )
    assert r.status_code == 200, r.text
    tools = r.json()["tools"]
    assert tools and all(t["resource"].startswith("mcp/fake/") for t in tools)
    # The browser can name a server only by a discovered id, never by a command.
    r = client.post(
        "/api/onboarding/mcp/tools", json={"server_id": "x", "command": ["sh", "-c", "id"]}
    )
    assert r.status_code == 404


def test_files_browse_and_plan(env) -> None:  # type: ignore[no-untyped-def]
    client, _root, _graph = env
    top = client.get("/api/onboarding/files").json()
    assert top["parent_path"] is None
    names = {e["name"] for e in top["entries"]}
    assert "app" in names
    sub = client.get("/api/onboarding/files", params={"path": "app"}).json()
    env_entry = next(e for e in sub["entries"] if e["name"] == ".env")
    assert env_entry["sensitive"] is True
    assert client.get("/api/onboarding/files", params={"path": "../.."}).status_code in (400, 403)
    plan = client.post(
        "/api/onboarding/files/plan", json={"selections": [{"path": "app", "access": "read"}]}
    ).json()
    assert [g["resource"] for g in plan["grants"]] == ["code/app/*"]
    assert any(x["path"].endswith(".env") for x in plan["excluded"])
    r = client.post(
        "/api/onboarding/files/plan", json={"selections": [{"path": ".", "access": "read"}]}
    )
    assert r.status_code == 400


def test_code_tree_and_snippets(env) -> None:  # type: ignore[no-untyped-def]
    client, _root, _graph = env
    tree = client.post(
        "/api/onboarding/code-tree", json={"paths": ["app"], "server_name": "billing"}
    ).json()
    tools = [t for f in tree["files"] for t in f["tools"]]
    assert any(t["name"] == "read_invoice" for t in tools)
    assert tools[0]["suggested_grant"]["resource"] == "mcp/billing/read_invoice"
    assert client.post("/api/onboarding/code-tree", json={"paths": ["../"]}).status_code in (
        400,
        403,
    )
    assert client.post("/api/onboarding/code-tree", json={"paths": []}).status_code == 400

    servers = client.get("/api/onboarding/mcp/servers").json()["servers"]
    snip = client.post(
        "/api/onboarding/snippets",
        json={"agent_id": "billing-bot", "runtime": "both", "server_ids": [servers[0]["id"]]},
    ).json()
    cfg = json.loads(snip["mcp_config_json"])
    entry = next(iter(cfg["mcpServers"].values()))
    assert "mcp-proxy" in entry["args"] and "shadow" in entry["args"]
    assert "billing-bot" in snip["python_sdk"]


def test_stage_files_and_code_grants(env) -> None:  # type: ignore[no-untyped-def]
    client, _root, _graph = env
    plan = client.post(
        "/api/onboarding/files/plan", json={"selections": [{"path": "app/src", "access": "read"}]}
    ).json()
    r = client.post(
        "/api/onboarding/stage",
        json={"agent_id": "agent:billing-bot", "grants": plan["grants"]},
    )
    assert r.status_code in (200, 201), r.text
    assert r.json()["staged_count"] == 1
    rows = client.get("/api/grants").json()["grants"]
    assert any(g["resource"] == "code/app/src/*" for g in rows), [g["resource"] for g in rows]
