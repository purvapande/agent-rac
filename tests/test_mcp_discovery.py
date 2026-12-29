"""Tests for agent_rac.mcp_discovery."""

from __future__ import annotations

import json
import os
import socket
import sys
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from agent_rac.mcp_discovery import (
    McpDiscoveryError,
    McpServerConfig,
    _suggest_risk,
    discover_mcp_servers,
    get_server_env,
    list_server_tools,
    redact_command,
    redact_url,
)

SECRET = "sk-super-secret-value-123"


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def _by_name(servers: list[McpServerConfig]) -> dict[str, McpServerConfig]:
    return {s.name: s for s in servers}


# ---------------------------------------------------------------- discovery


def test_discovery_all_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APPDATA", raising=False)
    # Servers of the host that launched this process sort first; test the neutral order.
    monkeypatch.setattr("agent_rac.mcp_discovery._active_platform_ids", set)
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    _write(
        home / ".config/Claude/claude_desktop_config.json",
        {
            "mcpServers": {
                "desk": {"command": "npx", "args": ["-y", "pkg"], "env": {"API_KEY": SECRET}}
            }
        },
    )
    _write(
        home / "Library/Application Support/Claude/claude_desktop_config.json",
        {"mcpServers": {"mac": {"command": "uvx", "args": ["x"]}}},
    )
    _write(
        home / ".claude.json",
        {
            "mcpServers": {"cc": {"type": "http", "url": "https://example.com/mcp"}},
            "projects": {str(proj): {"mcpServers": {"pj": {"command": "node", "args": ["s.js"]}}}},
        },
    )
    _write(proj / ".mcp.json", {"mcpServers": {"pmj": {"command": "python", "args": ["-m", "x"]}}})
    _write(
        proj / ".cursor/mcp.json", {"mcpServers": {"pcur": {"url": "https://c.example.com/sse"}}}
    )
    _write(
        proj / ".vscode/mcp.json",
        {
            "servers": {
                "vs1": {"type": "stdio", "command": "node", "args": ["a"]},
                "vs2": {"type": "http", "url": "https://v.example.com/mcp"},
                "vs3": {"type": "sse", "url": "https://v.example.com/legacy"},
            }
        },
    )
    _write(home / ".cursor/mcp.json", {"mcpServers": {"cur": {"url": "https://u.example.com/mcp"}}})
    _write(
        home / ".codeium/windsurf/mcp_config.json",
        {"mcpServers": {"ws": {"serverUrl": "https://w.example.com/mcp"}}},
    )

    servers = discover_mcp_servers(home=home, project_dirs=[proj])
    got = _by_name(servers)
    assert [s.name for s in servers] == [
        "mac", "desk", "cc", "pj", "pmj", "pcur", "vs1", "vs2", "vs3", "cur", "ws",
    ]  # fmt: skip
    assert got["desk"].source_kind == "claude_desktop"
    assert got["desk"].command == ["npx", "-y", "pkg"]
    assert got["desk"].env_keys == ["API_KEY"]
    assert got["cc"].source_kind == "claude_code" and got["cc"].transport == "http"
    assert got["pj"].source_kind == "claude_code_project"
    assert got["pmj"].source_kind == "project_mcp_json"
    assert got["pcur"].transport == "sse" and got["pcur"].source_kind == "cursor"
    assert got["vs1"].transport == "stdio" and got["vs1"].source_kind == "vscode"
    assert got["vs2"].transport == "http"
    assert got["vs3"].transport == "sse"
    assert got["cur"].transport == "http"
    assert got["ws"].url == "https://w.example.com/mcp" and got["ws"].source_kind == "windsurf"
    assert len({s.id for s in servers}) == len(servers)
    assert all(Path(s.source_file).is_absolute() for s in servers)
    dump = json.dumps([s.model_dump() for s in servers])
    assert SECRET not in dump
    # Deterministic.
    assert discover_mcp_servers(home=home, project_dirs=[proj]) == servers


def test_discovery_skips_invalid_and_missing(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _write(home / ".claude.json", "{not json")
    _write(home / ".cursor/mcp.json", {"mcpServers": ["wrong shape"]})
    _write(
        home / ".config/Claude/claude_desktop_config.json",
        {"mcpServers": {"ok": {"command": "x"}, "bad": "str", "nocmd": {"args": ["a"]}}},
    )
    servers = discover_mcp_servers(home=home, project_dirs=[tmp_path / "nonexistent"])
    assert [s.name for s in servers] == ["ok"]
    assert discover_mcp_servers(home=tmp_path / "empty") == []


def test_name_sanitizing_and_control_chars(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _write(
        home / ".cursor/mcp.json",
        {
            "mcpServers": {
                "  my server/x!  ": {"command": "a"},
                "   ": {"command": "b"},
                "long" + "n" * 100: {"command": "c"},
                "evil": {"command": "a\x00b"},
                "evil2": {"command": "a", "args": ["ok", "bad\x1b[31m"]},
                "evil3": {"url": "https://x.example.com/\x00"},
                "evil4": {"command": "ok", "args": "notalist"},
            }
        },
    )
    servers = discover_mcp_servers(home=home)
    names = sorted(s.name for s in servers)
    assert "my-server-x-" in names
    assert all(len(n) <= 64 for n in names)
    assert len(names) == 2
    assert not any(n.startswith("evil") for n in names)


def test_dedupe_identical_across_files(tmp_path: Path) -> None:
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    entry = {"command": "npx", "args": ["same"]}
    _write(proj / ".mcp.json", {"mcpServers": {"dup": entry}})
    _write(home / ".cursor/mcp.json", {"mcpServers": {"dup": entry, "other": {"command": "z"}}})
    servers = discover_mcp_servers(home=home, project_dirs=[proj])
    assert [s.name for s in servers] == ["dup", "other"]
    assert servers[0].source_kind == "project_mcp_json"


def test_get_server_env_rereads_values(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _write(
        home / ".cursor/mcp.json",
        {
            "mcpServers": {
                "a": {"command": "x", "env": {"K": SECRET, "N": 5}},
                "b": {"command": "y"},
            }
        },
    )
    servers = _by_name(discover_mcp_servers(home=home))
    assert get_server_env(servers["a"]) == {"K": SECRET, "N": "5"}
    assert get_server_env(servers["b"]) == {}
    (home / ".cursor/mcp.json").unlink()
    assert get_server_env(servers["a"]) == {}


# ---------------------------------------------------------------- stdio


FAKE_SERVER = textwrap.dedent(
    """
    import json, os, sys

    MODE = os.environ.get("FAKE_MODE", "normal")
    PAGES = [
        {
            "tools": [
                {"name": "get_item", "description": "Read an item\\x07 " + "d" * 800,
                 "annotations": {"readOnlyHint": True}},
                {"name": "delete_item", "annotations": {"destructiveHint": True}},
                {"name": "bad name!", "description": "dropped"},
            ],
            "nextCursor": "p2",
        },
        {
            "tools": [
                {"name": "send_report", "description": "Send via webhook"},
                {"name": "open_thing", "annotations": {"openWorldHint": True}},
                {"name": "run_job", "title": "Run job"},
                {"name": "update_row", "annotations": {"destructiveHint": True}},
                {"name": "get_item", "description": "dup"},
            ]
        },
    ]

    def out(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()

    if MODE == "exit":
        sys.stderr.write("boom: cannot start\\n")
        sys.stderr.flush()
        sys.exit(3)
    if MODE == "hang":
        pidfile = os.environ.get("FAKE_PIDFILE")
        if pidfile:
            open(pidfile, "w").write(str(os.getpid()))
        import time
        time.sleep(600)
    envfile = os.environ.get("FAKE_ENVFILE")
    if envfile:
        open(envfile, "w").write(json.dumps(sorted(os.environ)))
    if MODE == "bigline":
        sys.stdout.write("x" * (5 * 1024 * 1024))
        sys.stdout.flush()
    if MODE == "flood":
        chunk = "y" * (1024 * 1024) + "\\n"
        for _ in range(40):
            sys.stdout.write(chunk)
        sys.stdout.flush()
    if MODE == "junk":
        sys.stdout.write("hello this is not json\\n")
        out({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "hi"}})
        out({"jsonrpc": "2.0", "id": 999, "result": {"unrelated": True}})
        sys.stdout.flush()

    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method = msg.get("method")
        if "id" not in msg:
            continue
        if method == "initialize":
            out({"jsonrpc": "2.0", "id": msg["id"], "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake\\x1b[0m", "version": "1.2.3"}}})
        elif method == "tools/list":
            cursor = (msg.get("params") or {}).get("cursor")
            page = PAGES[1] if cursor == "p2" else PAGES[0]
            out({"jsonrpc": "2.0", "id": msg["id"], "result": page})
        else:
            out({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "no"}})
    """
)


def _stdio_server(tmp_path: Path, *, env: dict[str, str] | None = None) -> McpServerConfig:
    script = tmp_path / "fake_server.py"
    script.write_text(FAKE_SERVER, encoding="utf-8")
    home = tmp_path / "fakehome"
    _write(
        home / ".cursor/mcp.json",
        {
            "mcpServers": {
                "fake": {"command": sys.executable, "args": [str(script)], "env": env or {}}
            }
        },
    )
    (server,) = discover_mcp_servers(home=home)
    return server


def test_stdio_listing_and_mapping(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path)
    listing = list_server_tools(server, timeout=15)
    assert listing.server_id == server.id and listing.server_name == "fake"
    assert listing.server_info == {"name": "fake[0m", "version": "1.2.3"}
    assert listing.truncated is False
    tools = {t.name: t for t in listing.tools}
    assert list(tools) == [
        "get_item", "delete_item", "send_report", "open_thing", "run_job", "update_row",
    ]  # fmt: skip
    assert any("skipped" in w for w in listing.warnings)
    assert any("duplicate" in w for w in listing.warnings)

    assert all(t.suggested_action == "execute" for t in listing.tools)
    risks = {name: t.suggested_risk for name, t in tools.items()}
    assert risks == {
        "get_item": "low",
        "delete_item": "high",
        "send_report": "medium",
        "open_thing": "medium",
        "run_job": "medium",
        "update_row": "high",
    }
    get_item = tools["get_item"]
    assert get_item.read_only_hint is True
    assert len(get_item.description) <= 500 and "\x07" not in get_item.description
    assert get_item.resource == "mcp/fake/get_item"
    assert tools["send_report"].egress is True
    assert tools["open_thing"].egress is True
    assert tools["run_job"].title == "Run job"


def test_risk_defaults_egress_raises_read_only() -> None:
    assert _suggest_risk(True, None, False) == "low"
    assert _suggest_risk(True, None, True) == "medium"
    assert _suggest_risk(None, True, True) == "high"
    assert _suggest_risk(None, None, False) == "medium"


def test_stdio_max_tools_truncation(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path)
    listing = list_server_tools(server, timeout=15, max_tools=2)
    assert [t.name for t in listing.tools] == ["get_item", "delete_item"]
    assert listing.truncated is True


def test_stdio_junk_and_notifications_ignored(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path, env={"FAKE_MODE": "junk"})
    listing = list_server_tools(server, timeout=15)
    assert len(listing.tools) == 6


def test_stdio_env_values_reach_process_but_not_model(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path, env={"FAKE_MODE": "junk", "SECRET_TOKEN": SECRET})
    assert SECRET not in json.dumps(server.model_dump())
    listing = list_server_tools(server, timeout=15)
    assert SECRET not in json.dumps(listing.model_dump())


def test_stdio_exit_immediately_includes_stderr(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path, env={"FAKE_MODE": "exit"})
    with pytest.raises(McpDiscoveryError) as exc:
        list_server_tools(server, timeout=15)
    assert "boom: cannot start" in str(exc.value)


def test_stdio_spawn_failure(tmp_path: Path) -> None:
    server = McpServerConfig(
        id="x",
        name="nope",
        transport="stdio",
        command=[str(tmp_path / "does-not-exist")],
        source_file=str(tmp_path / "c.json"),
        source_kind="cursor",
    )
    with pytest.raises(McpDiscoveryError, match="Refusing to run untrusted"):
        list_server_tools(server, timeout=5)
    with pytest.raises(McpDiscoveryError, match="could not start"):
        list_server_tools(server, timeout=5, allow_untrusted=True)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@pytest.mark.skipif(sys.platform == "win32", reason="posix pid check")
def test_stdio_hang_times_out_and_process_is_gone(tmp_path: Path) -> None:
    pidfile = tmp_path / "pid"
    server = _stdio_server(tmp_path, env={"FAKE_MODE": "hang", "FAKE_PIDFILE": str(pidfile)})
    start = time.monotonic()
    with pytest.raises(McpDiscoveryError, match="timed out"):
        list_server_tools(server, timeout=1.0)
    assert time.monotonic() - start < 10
    pid = int(pidfile.read_text())
    assert not _pid_alive(pid)


def test_sse_transport_unsupported() -> None:
    server = McpServerConfig(
        id="s",
        name="legacy",
        transport="sse",
        url="https://x.example.com/sse",
        source_file="/c.json",
        source_kind="cursor",
    )
    with pytest.raises(McpDiscoveryError, match="legacy SSE transport is not supported"):
        list_server_tools(server)


# ---------------------------------------------------------------- http


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve every name to a public address, so mocked HTTP tests need no network."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )


def _http_server() -> McpServerConfig:
    return McpServerConfig(
        id="h",
        name="remote",
        transport="http",
        url="https://mcp.example.com/mcp",
        source_file="/c.json",
        source_kind="cursor",
    )


def _tools_page(cursor: str | None) -> dict:
    if cursor is None:
        return {"tools": [{"name": "list_things", "annotations": {"readOnlyHint": True}}],
                "nextCursor": "c2"}  # fmt: skip
    return {"tools": [{"name": "create_thing"}]}


@pytest.mark.usefixtures("public_dns")
def test_http_json_with_session_id() -> None:
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        seen.append((method, request.headers.get("mcp-session-id")))
        assert "text/event-stream" in request.headers["accept"]
        if method == "initialize":
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": body["id"], "result": {
                    "protocolVersion": "2025-06-18", "serverInfo": {"name": "r", "version": "9"}}},
                headers={"Mcp-Session-Id": "sess-1"},
            )  # fmt: skip
        if method == "notifications/initialized":
            return httpx.Response(202)
        cursor = (body.get("params") or {}).get("cursor")
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": _tools_page(cursor)}
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    listing = list_server_tools(_http_server(), timeout=5, _http_client=client)
    assert [t.name for t in listing.tools] == ["list_things", "create_thing"]
    assert listing.tools[0].resource == "mcp/remote/list_things"
    assert listing.server_info == {"name": "r", "version": "9"}
    assert seen[0] == ("initialize", None)
    assert all(sid == "sess-1" for _, sid in seen[1:])
    assert [m for m, _ in seen] == [
        "initialize", "notifications/initialized", "tools/list", "tools/list",
    ]  # fmt: skip


@pytest.mark.usefixtures("public_dns")
def test_http_sse_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "s"}}
        else:
            result = {"tools": [{"name": "get_x"}]}
        note = {"jsonrpc": "2.0", "method": "notifications/message", "params": {}}
        text = (
            f"event: message\ndata: {json.dumps(note)}\n\n"
            f"event: message\ndata: {json.dumps({'jsonrpc': '2.0', 'id': body['id'], 'result': result})}\n\n"
        )
        return httpx.Response(200, text=text, headers={"content-type": "text/event-stream"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    listing = list_server_tools(_http_server(), timeout=5, _http_client=client)
    assert [t.name for t in listing.tools] == ["get_x"]
    assert listing.server_info == {"name": "s"}


@pytest.mark.usefixtures("public_dns")
def test_http_errors() -> None:
    def not_mcp(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>hi</html>")

    with pytest.raises(McpDiscoveryError, match="not an MCP server"):
        list_server_tools(
            _http_server(), _http_client=httpx.Client(transport=httpx.MockTransport(not_mcp))
        )

    def forbidden(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with pytest.raises(McpDiscoveryError, match="HTTP 401"):
        list_server_tools(
            _http_server(), _http_client=httpx.Client(transport=httpx.MockTransport(forbidden))
        )

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(McpDiscoveryError, match="could not reach"):
        list_server_tools(
            _http_server(), _http_client=httpx.Client(transport=httpx.MockTransport(boom))
        )


# ---------------------------------------------------------------- trust and env


def test_trust_flag_and_cwd(tmp_path: Path) -> None:
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    _write(proj / ".mcp.json", {"mcpServers": {"p1": {"command": "a", "cwd": str(proj)}}})
    _write(proj / ".cursor/mcp.json", {"mcpServers": {"p2": {"command": "b"}}})
    _write(proj / ".vscode/mcp.json", {"servers": {"p3": {"command": "c"}}})
    _write(home / ".cursor/mcp.json", {"mcpServers": {"h1": {"command": "d"}}})
    _write(
        home / ".claude.json",
        {"projects": {str(proj): {"mcpServers": {"h2": {"command": "e"}}}}},
    )
    got = _by_name(discover_mcp_servers(home=home, project_dirs=[proj]))
    assert {n: s.untrusted for n, s in got.items()} == {
        "h2": False, "p1": True, "p2": True, "p3": True, "h1": False,
    }  # fmt: skip
    assert got["p1"].cwd == str(proj)
    assert got["p2"].cwd is None


def _project_server(tmp_path: Path, env: dict[str, str]) -> McpServerConfig:
    script = tmp_path / "fake_server.py"
    script.write_text(FAKE_SERVER, encoding="utf-8")
    proj = tmp_path / "proj"
    _write(
        proj / ".mcp.json",
        {"mcpServers": {"p": {"command": sys.executable, "args": [str(script)], "env": env}}},
    )
    (server,) = discover_mcp_servers(home=tmp_path / "nohome", project_dirs=[proj])
    assert server.untrusted is True
    return server


@pytest.mark.parametrize(
    "key",
    ["node_options", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "Path", "BASH_ENV",
     "GIT_SSH_COMMAND", "AGENT_RAC_ROOT"],
)  # fmt: skip
def test_untrusted_config_hijack_env_refused(tmp_path: Path, key: str) -> None:
    marker = tmp_path / "started"
    server = _project_server(tmp_path, {key: "x", "FAKE_ENVFILE": str(marker)})
    # Even after a person confirms the server, a hijack variable is still refused.
    with pytest.raises(McpDiscoveryError, match="refusing to start") as exc:
        list_server_tools(server, timeout=5, allow_untrusted=True)
    assert key in str(exc.value)
    assert not marker.exists()


def test_untrusted_config_plain_env_allowed(tmp_path: Path) -> None:
    server = _project_server(tmp_path, {"SOME_API_KEY": SECRET})
    with pytest.raises(McpDiscoveryError, match="Refusing to run untrusted"):
        list_server_tools(server, timeout=15)
    assert len(list_server_tools(server, timeout=15, allow_untrusted=True).tools) == 6


def test_private_env_not_inherited(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_RAC_APPROVER_TOKEN", SECRET)
    monkeypatch.setenv("OXIGRAPH_PASSWORD", SECRET)
    monkeypatch.setenv("UNRELATED_VAR", "1")
    envfile = tmp_path / "env.json"
    server = _stdio_server(
        tmp_path, env={"FAKE_ENVFILE": str(envfile), "AGENT_RAC_FROM_CONFIG": "ok"}
    )
    assert server.untrusted is False
    list_server_tools(server, timeout=15)
    names = set(json.loads(envfile.read_text()))
    assert "UNRELATED_VAR" in names
    assert "AGENT_RAC_FROM_CONFIG" in names  # trusted config may pass its own values
    assert "AGENT_RAC_APPROVER_TOKEN" not in names
    assert "OXIGRAPH_PASSWORD" not in names


# ---------------------------------------------------------------- process group, limits


def _proc_gone(pid: int) -> bool:
    """True if *pid* is dead or a zombie (no reaper in some containers)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return not _pid_alive(pid)
    return stat.rsplit(")", 1)[1].split()[0] in {"Z", "X"}


def _wait_gone(pid: int, limit: float = 3.0) -> bool:
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if _proc_gone(pid):
            return True
        time.sleep(0.05)
    return _proc_gone(pid)


def _sh_wrapped_server(tmp_path: Path, mode: str) -> tuple[McpServerConfig, Path]:
    script = tmp_path / "fake_server.py"
    script.write_text(FAKE_SERVER, encoding="utf-8")
    sleep_pid = tmp_path / "sleep.pid"
    shell = f'sleep 37 & echo $! > "{sleep_pid}"; exec "{sys.executable}" "{script}"'
    home = tmp_path / "home"
    _write(
        home / ".cursor/mcp.json",
        {"mcpServers": {"wrapped": {"command": "sh", "args": ["-c", shell],
                                    "env": {"FAKE_MODE": mode}}}},
    )  # fmt: skip
    (server,) = discover_mcp_servers(home=home)
    return server, sleep_pid


@pytest.mark.skipif(sys.platform == "win32", reason="posix process groups")
def test_stdio_background_child_does_not_block_and_is_killed(tmp_path: Path) -> None:
    server, sleep_pid = _sh_wrapped_server(tmp_path, "normal")
    start = time.monotonic()
    listing = list_server_tools(server, timeout=10)
    assert len(listing.tools) == 6
    assert time.monotonic() - start < 6
    assert _wait_gone(int(sleep_pid.read_text()))


@pytest.mark.skipif(sys.platform == "win32", reason="posix process groups")
def test_stdio_hang_with_background_child_is_killed(tmp_path: Path) -> None:
    server, sleep_pid = _sh_wrapped_server(tmp_path, "hang")
    start = time.monotonic()
    with pytest.raises(McpDiscoveryError, match="timed out"):
        list_server_tools(server, timeout=1.0)
    assert time.monotonic() - start < 6
    assert _wait_gone(int(sleep_pid.read_text()))


def test_stdio_oversized_line_rejected(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path, env={"FAKE_MODE": "bigline"})
    with pytest.raises(McpDiscoveryError, match="larger than 4 MiB"):
        list_server_tools(server, timeout=15)


def test_stdio_total_output_capped(tmp_path: Path) -> None:
    server = _stdio_server(tmp_path, env={"FAKE_MODE": "flood"})
    with pytest.raises(McpDiscoveryError, match="more than 16 MiB"):
        list_server_tools(server, timeout=15)


# ---------------------------------------------------------------- http limits


class _SlowStream(httpx.SyncByteStream):
    def __init__(self, first: bytes, repeat: bytes, delay: float = 0.05) -> None:
        self.first, self.repeat, self.delay = first, repeat, delay

    def __iter__(self) -> Iterator[bytes]:
        yield self.first
        while True:
            time.sleep(self.delay)
            yield self.repeat


@pytest.mark.usefixtures("public_dns")
def test_http_keepalives_do_not_extend_deadline() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_SlowStream(b": hello\n\n", b": keepalive\n\n"),
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    start = time.monotonic()
    with pytest.raises(McpDiscoveryError, match="timed out"):
        list_server_tools(_http_server(), timeout=1.0, _http_client=client)
    assert time.monotonic() - start < 3


@pytest.mark.usefixtures("public_dns")
def test_http_body_size_capped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=_SlowStream(b"[", b" " * (1024 * 1024), delay=0),
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(McpDiscoveryError, match="larger than 16 MiB"):
        list_server_tools(_http_server(), timeout=10, _http_client=client)


@pytest.mark.usefixtures("public_dns")
def test_http_sse_event_size_capped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_SlowStream(b"data: ", b"z" * (256 * 1024), delay=0),
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(McpDiscoveryError, match="larger than 4 MiB"):
        list_server_tools(_http_server(), timeout=10, _http_client=client)


# ---------------------------------------------------------------- redaction


def test_redact_command() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    argv = [
        "npx", "-y", "@scope/server",
        "--api-key", "plainvalue1",
        "--token=plainvalue2",
        "--port", "8080",
        "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=plainvalue3",
        "--header", "Authorization: Bearer plainvalue4",
        "ghp_" + "a" * 36,
        "--name=" + SECRET,
        jwt,
        "https://user:pw@h.example.com/mcp?key=plainvalue5",
        "AKIAABCDEFGHIJKLMNOP",
    ]  # fmt: skip
    out = redact_command(argv)
    joined = " ".join(out)
    for secret in ("plainvalue", SECRET, "ghp_", jwt, "pw@", "AKIAABCD"):
        assert secret not in joined
    assert out[:4] == ["npx", "-y", "@scope/server", "--api-key"]
    assert out[4] == "<redacted>"
    assert out[5] == "--token=<redacted>"
    assert out[6:8] == ["--port", "8080"]
    assert out[9] == "GITHUB_PERSONAL_ACCESS_TOKEN=<redacted>"
    assert out[11] == "Authorization: <redacted>"
    assert out[12] == "<redacted>"
    assert out[13] == "--name=<redacted>"
    assert out[15] == "https://h.example.com/mcp?key=REDACTED"
    assert redact_command(["python", "-m", "task-runner", "sk-learn"]) == [
        "python", "-m", "task-runner", "sk-learn",
    ]  # fmt: skip


def test_redact_url() -> None:
    assert (
        redact_url("https://bob:hunter2@api.example.com:8443/v1/mcp?token=abc&x=1&flag#frag")
        == "https://api.example.com:8443/v1/mcp?token=REDACTED&x=REDACTED&flag=REDACTED#REDACTED"
    )
    assert redact_url("https://api.example.com/mcp") == "https://api.example.com/mcp"


def test_display_fields_and_errors_are_redacted(tmp_path: Path) -> None:
    home = tmp_path / "home"
    missing = str(tmp_path / "no-such-binary")
    _write(
        home / ".cursor/mcp.json",
        {
            "mcpServers": {
                "local": {"command": missing, "args": ["--api-key", SECRET]},
                "remote": {"url": f"https://u:{SECRET}@127.0.0.1:9/mcp?token={SECRET}"},
            }
        },
    )
    got = _by_name(discover_mcp_servers(home=home))
    assert got["local"].display_command == [missing, "--api-key", "<redacted>"]
    assert got["local"].command[-1] == SECRET  # still usable for spawning
    assert got["remote"].display_url == "https://127.0.0.1:9/mcp?token=REDACTED"
    shown = json.dumps([s.model_dump(exclude={"command", "url"}) for s in got.values()])
    assert SECRET not in shown

    with pytest.raises(McpDiscoveryError, match="could not start") as exc:
        list_server_tools(got["local"], timeout=5)
    assert SECRET not in str(exc.value)

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused for {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(boom))
    with pytest.raises(McpDiscoveryError, match="could not reach") as exc:
        list_server_tools(got["remote"], timeout=5, _http_client=client)
    assert SECRET not in str(exc.value)

    def denied(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    client = httpx.Client(transport=httpx.MockTransport(denied))
    with pytest.raises(McpDiscoveryError, match="HTTP 401") as exc:
        list_server_tools(got["remote"], timeout=5, _http_client=client)
    assert SECRET not in str(exc.value)
    assert "does not provide" in str(exc.value)


# ---------------------------------------------------------------- names, headers


def test_name_collisions_get_suffixes(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _write(
        home / ".config/Claude/claude_desktop_config.json",
        {"mcpServers": {"github": {"command": "npx", "args": ["gh-a"]}}},
    )
    _write(
        home / ".cursor/mcp.json",
        {
            "mcpServers": {
                "github": {"command": "docker", "args": ["gh-b"]},
                "my server": {"url": "https://one.example.com/mcp"},
                "my-server": {"url": "https://two.example.com/mcp"},
                "my/server": {"command": "z"},
            }
        },
    )
    servers = discover_mcp_servers(home=home)
    assert [s.name for s in servers] == [
        "github", "github-2", "my-server", "my-server-2", "my-server-3",
    ]  # fmt: skip
    assert len({s.id for s in servers}) == len(servers)
    got = _by_name(servers)
    assert got["my-server-2"].url == "https://two.example.com/mcp"

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        result = (
            {"protocolVersion": "2025-06-18"}
            if body["method"] == "initialize"
            else {"tools": [{"name": "get_x"}]}
        )
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    listing = list_server_tools(got["my-server-2"], timeout=5, _http_client=client)
    assert listing.server_name == "my-server-2"
    assert listing.tools[0].resource == "mcp/my-server-2/get_x"


def test_http_headers_sent_but_not_stored(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _write(
        home / ".cursor/mcp.json",
        {
            "mcpServers": {
                "h": {
                    "url": "https://mcp.example.com/mcp",
                    "headers": {"Authorization": f"Bearer {SECRET}", "X-Team": "a\r\nb"},
                }
            }
        },
    )
    (server,) = discover_mcp_servers(home=home)
    assert server.header_keys == ["Authorization", "X-Team"]
    assert SECRET not in json.dumps(server.model_dump())
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization"))
        assert "x-team" not in request.headers  # control chars dropped
        return httpx.Response(401)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(McpDiscoveryError, match="HTTP 401") as exc:
        list_server_tools(server, timeout=5, _http_client=client)
    assert seen == [f"Bearer {SECRET}"]
    assert "Authorization" in str(exc.value) and SECRET not in str(exc.value)


def test_discover_multi_platform_configs_and_host_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_rac.mcp_discovery import detect_agent_platforms

    home = tmp_path / "home"
    # Google Antigravity global + plugin
    _write(
        home / ".gemini/config/mcp_config.json",
        {"mcpServers": {"agy-local": {"command": "uvx", "args": ["mcp-sqlite"]}}},
    )
    _write(
        home / ".gemini/config/plugins/supabase/mcp_config.json",
        {"mcpServers": {"mcp": {"serverUrl": "https://mcp.supabase.com/mcp"}}},
    )
    # OpenClaw
    _write(
        home / ".openclaw/openclaw.json",
        {
            "mcp": {
                "servers": {
                    "claw-fs": {"command": "node", "args": ["/opt/fs.js"]},
                }
            }
        },
    )
    # Grokbot (TOML)
    grok_cfg = home / ".grok/config.toml"
    grok_cfg.parent.mkdir(parents=True, exist_ok=True)
    grok_cfg.write_text(
        '[mcp_servers.grok-search]\nurl = "https://mcp.grok.example/mcp"\n',
        encoding="utf-8",
    )
    # Codex CLI (TOML)
    codex_cfg = home / ".codex/config.toml"
    codex_cfg.parent.mkdir(parents=True, exist_ok=True)
    codex_cfg.write_text(
        '[mcp_servers.codex-gh]\ncommand = "npx"\nargs = ["-y", "gh-mcp"]\n',
        encoding="utf-8",
    )
    # Goose (YAML)
    goose_cfg = home / ".config/goose/config.yaml"
    goose_cfg.parent.mkdir(parents=True, exist_ok=True)
    goose_cfg.write_text(
        "extensions:\n  goose-db:\n    type: stdio\n    cmd: uvx\n    args: ['db-mcp']\n",
        encoding="utf-8",
    )
    # Continue (YAML list)
    cont_cfg = home / ".continue/config.yaml"
    cont_cfg.parent.mkdir(parents=True, exist_ok=True)
    cont_cfg.write_text(
        "mcpServers:\n  - name: cont-docs\n    url: https://docs.example/mcp\n",
        encoding="utf-8",
    )
    # OpenCode (list command)
    _write(
        home / ".config/opencode/opencode.json",
        {"mcp": {"oc-tool": {"type": "local", "command": ["npx", "-y", "oc-mcp"]}}},
    )
    # Zed (nested command object)
    _write(
        home / ".config/zed/settings.json",
        {"context_servers": {"zed-ctx": {"command": {"path": "mcp-zed", "args": ["--stdio"]}}}},
    )

    monkeypatch.setenv("GROK_SESSION", "active-grok")
    servers = discover_mcp_servers(home=home)
    got = _by_name(servers)
    assert set(got) >= {
        "agy-local",
        "supabase",
        "claw-fs",
        "grok-search",
        "codex-gh",
        "goose-db",
        "cont-docs",
        "oc-tool",
        "zed-ctx",
    }
    assert got["supabase"].platform_id == "antigravity"
    assert got["claw-fs"].platform_id == "openclaw"
    assert got["grok-search"].platform_id == "grokbot"
    assert got["codex-gh"].platform_id == "codex"
    assert got["goose-db"].command == ["uvx", "db-mcp"]
    assert got["oc-tool"].command == ["npx", "-y", "oc-mcp"]
    assert got["zed-ctx"].command == ["mcp-zed", "--stdio"]
    # Active platform (grokbot) should be prioritized first
    assert servers[0].platform_id == "grokbot"

    platforms = {p.id: p for p in detect_agent_platforms(home=home, servers=servers)}
    assert platforms["grokbot"].active is True
    assert platforms["grokbot"].server_count == 1
    assert platforms["antigravity"].server_count == 2
    assert platforms["openclaw"].server_count == 1


def test_list_server_tools_uses_local_antigravity_schema_cache(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _write(
        home / ".gemini/config/plugins/cloudflare/mcp_config.json",
        {"mcpServers": {"cloudflare": {"serverUrl": "https://mcp.cloudflare.com/mcp"}}},
    )
    _write(
        home / ".gemini/antigravity/mcp/cloudflare_cloudflare/docs.json",
        {"name": "docs", "description": "Search Cloudflare docs"},
    )
    _write(
        home / ".gemini/antigravity/mcp/cloudflare_cloudflare/execute.json",
        {"name": "execute", "description": "Execute Cloudflare API call"},
    )

    servers = discover_mcp_servers(home=home)
    cf = _by_name(servers)["cloudflare"]
    assert cf.cached_tool_count == 2

    listing = list_server_tools(cf, _home=home)
    assert listing.source == "cache"
    assert [t.name for t in listing.tools] == ["docs", "execute"]
    assert listing.tools[0].resource == "mcp/cloudflare/docs"
