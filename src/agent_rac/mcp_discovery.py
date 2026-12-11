"""Discover MCP servers configured on this machine and list their real tools.

Used by the local onboarding wizard: ``discover_mcp_servers`` finds servers in the
well-known client config files, and ``list_server_tools`` talks MCP (JSON-RPC 2.0) to one
of them to get its tool list so permissions can be granted per tool.

Everything a server reports is untrusted. Annotation hints only choose *defaults* for the
suggested action/risk; the person still decides. Environment values from config files are
never placed on any returned model: ``get_server_env`` re-reads them from the source file at
spawn time.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import time
from collections import deque
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

__all__ = [
    "McpDiscoveryError",
    "McpServerConfig",
    "McpTool",
    "McpToolListing",
    "discover_mcp_servers",
    "get_server_env",
    "list_server_tools",
]

_PROTOCOL_VERSION = "2025-06-18"
_MAX_CONFIG_BYTES = 5_000_000
_MAX_NAME_LEN = 64
_MAX_DESCRIPTION_LEN = 500
_MAX_TITLE_LEN = 200
_MAX_INFO_LEN = 128
_STDERR_TAIL_LINES = 20
_STDERR_LINE_LEN = 300
_MAX_PAGES = 200
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._\-/]{1,128}$")
_NAME_STRIP_RE = re.compile(r"[^A-Za-z0-9._-]")

_READ_PREFIXES = ("get_", "list_", "search_", "read_", "fetch_", "find_", "query_", "describe_")
_READ_PREFIXES += ("show_",)
_DELETE_PREFIXES = ("delete_", "remove_", "drop_", "purge_", "destroy_")
_WRITE_PREFIXES = (
    "create_",
    "update_",
    "write_",
    "send_",
    "post_",
    "set_",
    "add_",
    "insert_",
    "edit_",
    "move_",
    "merge_",
    "publish_",
)
_EGRESS_PREFIXES = ("send_", "post_", "publish_")
_EGRESS_WORDS = ("email", "webhook", "http")


class McpDiscoveryError(RuntimeError):
    """Raised with a person-readable message when a server's tools cannot be listed."""


class McpServerConfig(BaseModel):
    """One configured MCP server. Never carries environment values, only their names."""

    id: str
    name: str
    transport: Literal["stdio", "http", "sse"]
    command: list[str] = Field(default_factory=list)
    url: str | None = None
    env_keys: list[str] = Field(default_factory=list)
    source_file: str
    source_kind: str


class McpTool(BaseModel):
    name: str
    title: str | None = None
    description: str = ""
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    idempotent_hint: bool | None = None
    open_world_hint: bool | None = None
    suggested_action: str
    suggested_risk: str
    egress: bool = False
    resource: str


class McpToolListing(BaseModel):
    server_id: str
    server_name: str
    server_info: dict[str, str] = Field(default_factory=dict)
    tools: list[McpTool] = Field(default_factory=list)
    truncated: bool = False
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------
# Config discovery
# --------------------------------------------------------------------------------------


def _has_control(value: str) -> bool:
    for ch in value:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF:
            return True
        if 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069:
            return True
    return False


def _sanitize_name(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = _NAME_STRIP_RE.sub("-", raw.strip())
    return cleaned[:_MAX_NAME_LEN]


def _server_id(source_file: str, name: str) -> str:
    return hashlib.sha256(f"{source_file}\0{name}".encode()).hexdigest()[:16]


def _load_json(path: Path) -> object | None:
    try:
        if not path.is_file() or path.stat().st_size > _MAX_CONFIG_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _config_files(home: Path, project_dirs: Sequence[Path]) -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = [
        (
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            "claude_desktop",
        ),
        (home / ".config" / "Claude" / "claude_desktop_config.json", "claude_desktop"),
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        files.append((Path(appdata) / "Claude" / "claude_desktop_config.json", "claude_desktop"))
    files.append((home / ".claude.json", "claude_code"))
    files.append((home / ".claude.json", "claude_code_project"))
    for d in project_dirs:
        files.append((Path(d) / ".mcp.json", "project_mcp_json"))
        files.append((Path(d) / ".cursor" / "mcp.json", "cursor"))
        files.append((Path(d) / ".vscode" / "mcp.json", "vscode"))
    files.append((home / ".cursor" / "mcp.json", "cursor"))
    files.append((home / ".codeium" / "windsurf" / "mcp_config.json", "windsurf"))
    return files


def _iter_raw_entries(path: Path, kind: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``(raw_name, entry)`` pairs from one config file, sorted by raw name."""
    data = _load_json(path)
    if not isinstance(data, dict):
        return
    containers: list[object] = []
    if kind == "claude_code_project":
        projects = data.get("projects")
        if isinstance(projects, dict):
            for proj_path in sorted(k for k in projects if isinstance(k, str)):
                proj = projects[proj_path]
                if isinstance(proj, dict):
                    containers.append(proj.get("mcpServers"))
    elif kind == "vscode":
        containers.append(data.get("servers"))
    else:
        containers.append(data.get("mcpServers"))
    for container in containers:
        if not isinstance(container, dict):
            continue
        for raw_name in sorted(k for k in container if isinstance(k, str)):
            entry = container[raw_name]
            if isinstance(entry, dict):
                yield raw_name, entry


def _parse_entry(name: str, entry: dict[str, Any], path: Path, kind: str) -> McpServerConfig | None:
    declared = entry.get("type")
    declared = declared.lower() if isinstance(declared, str) else None
    url = entry.get("url", entry.get("serverUrl"))
    command = entry.get("command")
    env = entry.get("env")
    env_keys = sorted(k for k in env if isinstance(k, str)) if isinstance(env, dict) else []
    source_file = str(path.resolve())

    transport: Literal["stdio", "http", "sse"]
    cmd: list[str] = []
    out_url: str | None = None
    remote_declared = declared in {"http", "sse", "streamable-http", "streamablehttp"}
    if isinstance(command, str) and command.strip() and not remote_declared:
        args = entry.get("args", [])
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return None
        cmd = [command, *args]
        if any(_has_control(part) for part in cmd):
            return None
        transport = "stdio"
    elif isinstance(url, str) and url.strip():
        url = url.strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or _has_control(url):
            return None
        if declared == "sse":
            transport = "sse"
        elif declared in {"http", "streamable-http", "streamablehttp"}:
            transport = "http"
        else:
            transport = "sse" if parsed.path.rstrip("/").endswith("/sse") else "http"
        out_url = url
    else:
        return None
    return McpServerConfig(
        id=_server_id(source_file, name),
        name=name,
        transport=transport,
        command=cmd,
        url=out_url,
        env_keys=env_keys,
        source_file=source_file,
        source_kind=kind,
    )


def discover_mcp_servers(
    *, home: Path | None = None, project_dirs: Sequence[Path] = ()
) -> list[McpServerConfig]:
    """Return MCP servers found in known client configs. Never raises."""
    try:
        base = Path(home) if home is not None else Path.home()
    except (RuntimeError, OSError):
        return []
    results: list[McpServerConfig] = []
    seen_ids: set[str] = set()
    seen_shapes: set[tuple[str, str, str]] = set()
    for path, kind in _config_files(base, project_dirs):
        try:
            for raw_name, entry in _iter_raw_entries(path, kind):
                name = _sanitize_name(raw_name)
                if not name:
                    continue
                server = _parse_entry(name, entry, path, kind)
                if server is None or server.id in seen_ids:
                    continue
                shape = (name, server.transport, server.url or "\0".join(server.command))
                if shape in seen_shapes:
                    continue
                seen_ids.add(server.id)
                seen_shapes.add(shape)
                results.append(server)
        except Exception:  # noqa: BLE001, S112 - discovery must never raise
            continue
    return results


def _find_raw_entry(server: McpServerConfig) -> dict[str, Any] | None:
    path = Path(server.source_file)
    for raw_name, entry in _iter_raw_entries(path, server.source_kind):
        name = _sanitize_name(raw_name)
        if name and _server_id(server.source_file, name) == server.id:
            return entry
    return None


def get_server_env(server: McpServerConfig) -> dict[str, str]:
    """Re-read this server's env values from its source file (for spawning only)."""
    entry = _find_raw_entry(server)
    env = entry.get("env") if entry else None
    if not isinstance(env, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not key or "=" in key or "\0" in key:
            continue
        if isinstance(value, bool):
            value = str(value).lower()
        if isinstance(value, (str, int, float)):
            text = str(value)
            if "\0" not in text:
                out[key] = text
    return out


def _server_cwd(server: McpServerConfig) -> str | None:
    entry = _find_raw_entry(server)
    cwd = entry.get("cwd") if entry else None
    if isinstance(cwd, str) and cwd and "\0" not in cwd and Path(cwd).is_dir():
        return cwd
    return None


# --------------------------------------------------------------------------------------
# Tool mapping
# --------------------------------------------------------------------------------------


def _clean_text(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    text = "".join(" " if ch in "\r\n\t" else ch for ch in value)
    text = "".join(ch for ch in text if not _has_control(ch))
    return text.strip()[:limit]


def _bool_or_none(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _suggest(name: str, ro: bool | None, destructive: bool | None, egress: bool) -> tuple[str, str]:
    lowered = name.lower()
    is_delete = lowered.startswith(_DELETE_PREFIXES)
    if ro is True:
        return "read", "low"
    if destructive is True:
        return ("delete", "critical") if is_delete else ("write", "high")
    if lowered.startswith(_READ_PREFIXES):
        return "read", "low"
    if is_delete:
        return "delete", "critical"
    action, risk = (
        ("write", "medium") if lowered.startswith(_WRITE_PREFIXES) else ("execute", "medium")
    )
    if egress:
        risk = "high"
    return action, risk


def _build_tool(server: McpServerConfig, raw: dict[str, Any]) -> McpTool | None:
    name = raw.get("name")
    if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
        return None
    ann = raw.get("annotations")
    ann = ann if isinstance(ann, dict) else {}
    ro = _bool_or_none(ann.get("readOnlyHint"))
    destructive = _bool_or_none(ann.get("destructiveHint"))
    idempotent = _bool_or_none(ann.get("idempotentHint"))
    open_world = _bool_or_none(ann.get("openWorldHint"))
    description = _clean_text(raw.get("description"), _MAX_DESCRIPTION_LEN)
    title = _clean_text(raw.get("title") or ann.get("title"), _MAX_TITLE_LEN) or None
    haystack = f"{name} {description}".lower()
    egress = (
        open_world is True
        or name.lower().startswith(_EGRESS_PREFIXES)
        or any(w in haystack for w in _EGRESS_WORDS)
    )
    action, risk = _suggest(name, ro, destructive, egress)
    return McpTool(
        name=name,
        title=title,
        description=description,
        read_only_hint=ro,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=open_world,
        suggested_action=action,
        suggested_risk=risk,
        egress=egress,
        resource=f"mcp/{server.name}/{name}",
    )


class _Collector:
    """Accumulate paged ``tools/list`` results with sanitizing, dedupe and truncation."""

    def __init__(self, server: McpServerConfig, max_tools: int) -> None:
        self.server = server
        self.max_tools = max_tools
        self.tools: list[McpTool] = []
        self.names: set[str] = set()
        self.warnings: list[str] = []
        self.truncated = False
        self._dropped = 0

    def add_page(self, result: object) -> str | None:
        """Add one page; return the next cursor, or None when done."""
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            msg = "server answered tools/list with an unexpected shape; it may not be an MCP server"
            raise McpDiscoveryError(msg)
        for raw in result["tools"]:
            if len(self.tools) >= self.max_tools:
                self.truncated = True
                break
            tool = _build_tool(self.server, raw) if isinstance(raw, dict) else None
            if tool is None:
                self._dropped += 1
                continue
            if tool.name in self.names:
                self.warnings.append(f"duplicate tool name ignored: {tool.name}")
                continue
            self.names.add(tool.name)
            self.tools.append(tool)
        cursor = result.get("nextCursor")
        if self.truncated:
            return None
        return cursor if isinstance(cursor, str) and cursor else None

    def finish(self) -> list[str]:
        warnings = list(self.warnings)
        if self._dropped:
            warnings.append(
                f"{self._dropped} tool(s) with unsupported names or shapes were skipped"
            )
        if self.truncated:
            warnings.append(f"tool list truncated at {self.max_tools} tools")
        return warnings


def _client_version() -> str:
    try:
        from importlib.metadata import version

        return version("agent-rac")
    except Exception:  # noqa: BLE001
        return "0"


def _initialize_params() -> dict[str, Any]:
    return {
        "protocolVersion": _PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": "agent-rac-onboarding", "version": _client_version()},
    }


def _server_info(result: object) -> dict[str, str]:
    if not isinstance(result, dict) or not isinstance(result.get("protocolVersion"), str):
        msg = "server did not answer initialize like an MCP server"
        raise McpDiscoveryError(msg)
    info = result.get("serverInfo")
    out: dict[str, str] = {}
    if isinstance(info, dict):
        for key in ("name", "version"):
            val = _clean_text(info.get(key), _MAX_INFO_LEN)
            if val:
                out[key] = val
    return out


def _check_rpc(msg: dict[str, Any], what: str) -> object:
    err = msg.get("error")
    if err is not None:
        detail = _clean_text(err.get("message"), 200) if isinstance(err, dict) else ""
        raise McpDiscoveryError(f"server returned an error for {what}: {detail or 'unknown error'}")
    return msg.get("result")


def _run_protocol(
    request: Any, notify: Any, server: McpServerConfig, max_tools: int
) -> McpToolListing:
    info = _server_info(_check_rpc(request("initialize", _initialize_params()), "initialize"))
    notify("notifications/initialized")
    collector = _Collector(server, max_tools)
    cursor: str | None = None
    seen: set[str] = set()
    for _ in range(_MAX_PAGES):
        params = {"cursor": cursor} if cursor else {}
        cursor = collector.add_page(_check_rpc(request("tools/list", params), "tools/list"))
        if cursor is None:
            break
        if cursor in seen:
            collector.warnings.append("server repeated a pagination cursor; list may be incomplete")
            break
        seen.add(cursor)
    else:
        collector.warnings.append("too many pages; list may be incomplete")
    return McpToolListing(
        server_id=server.id,
        server_name=server.name,
        server_info=info,
        tools=collector.tools,
        truncated=collector.truncated,
        warnings=collector.finish(),
    )


# --------------------------------------------------------------------------------------
# stdio transport
# --------------------------------------------------------------------------------------


def _list_stdio(server: McpServerConfig, timeout: float, max_tools: int) -> McpToolListing:
    if not server.command:
        raise McpDiscoveryError("server has no command configured")
    env = {**os.environ, **get_server_env(server)}
    cwd = _server_cwd(server)
    try:
        proc = subprocess.Popen(
            server.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            shell=False,
        )
    except (OSError, ValueError) as exc:
        raise McpDiscoveryError(f"could not start {server.command[0]!r}: {exc}") from exc

    lines: queue.Queue[bytes | None] = queue.Queue()
    stderr_tail: deque[str] = deque(maxlen=_STDERR_TAIL_LINES)

    def pump_stdout() -> None:
        try:
            assert proc.stdout is not None
            for line in iter(proc.stdout.readline, b""):
                lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            lines.put(None)

    def pump_stderr() -> None:
        try:
            assert proc.stderr is not None
            for line in iter(proc.stderr.readline, b""):
                text = _clean_text(line.decode("utf-8", errors="replace"), _STDERR_LINE_LEN)
                if text:
                    stderr_tail.append(text)
        except (OSError, ValueError):
            pass

    t_out = threading.Thread(target=pump_stdout, daemon=True)
    t_err = threading.Thread(target=pump_stderr, daemon=True)
    t_out.start()
    t_err.start()
    deadline = time.monotonic() + timeout
    next_id = 0

    def tail() -> str:
        t_err.join(timeout=0.5)
        if not stderr_tail:
            return ""
        return "\nserver stderr (last lines):\n" + "\n".join(stderr_tail)

    def send(payload: dict[str, Any]) -> None:
        try:
            assert proc.stdin is not None
            proc.stdin.write((json.dumps(payload) + "\n").encode())
            proc.stdin.flush()
        except (OSError, ValueError) as exc:
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            raise McpDiscoveryError(f"server closed its input unexpectedly: {exc}{tail()}") from exc

    def notify(method: str) -> None:
        send({"jsonrpc": "2.0", "method": method})

    def request(method: str, params: dict[str, Any]) -> dict[str, Any]:
        nonlocal next_id
        next_id += 1
        rid = next_id
        send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpDiscoveryError(
                    f"timed out after {timeout:g}s waiting for {method}{tail()}"
                )
            try:
                line = lines.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                try:
                    code = proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    code = "?"
                raise McpDiscoveryError(
                    f"server exited (code {code}) before answering {method}{tail()}"
                )
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if "method" in msg:
                if "id" in msg:  # server->client request: we support nothing
                    send(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "error": {"code": -32601, "message": "method not supported"},
                        }
                    )
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg

    try:
        return _run_protocol(request, notify, server, max_tools)
    finally:
        _terminate(proc)
        t_out.join(timeout=1)
        t_err.join(timeout=1)


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except OSError:
        pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass


# --------------------------------------------------------------------------------------
# Streamable HTTP transport
# --------------------------------------------------------------------------------------


def _sse_messages(lines: Iterator[str]) -> Iterator[Any]:
    data: list[str] = []
    for line in lines:
        if line == "":
            if data:
                payload = "\n".join(data)
                data = []
                try:
                    yield json.loads(payload)
                except ValueError:
                    continue
        elif line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
    if data:
        try:
            yield json.loads("\n".join(data))
        except ValueError:
            return


def _list_http(
    server: McpServerConfig,
    timeout: float,
    max_tools: int,
    client: httpx.Client | None,
) -> McpToolListing:
    if not server.url:
        raise McpDiscoveryError("server has no url configured")
    owns = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(timeout), follow_redirects=False)
    deadline = time.monotonic() + timeout
    session_id: str | None = None
    next_id = 0

    def headers() -> dict[str, str]:
        h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if session_id:
            h["Mcp-Session-Id"] = session_id
        return h

    def post(payload: dict[str, Any], rid: int | None) -> dict[str, Any] | None:
        nonlocal session_id
        try:
            with http.stream(
                "POST", server.url or "", content=json.dumps(payload), headers=headers()
            ) as resp:
                if resp.status_code >= 400:
                    raise McpDiscoveryError(
                        f"server returned HTTP {resp.status_code} for {payload.get('method')}"
                    )
                sid = resp.headers.get("mcp-session-id")
                if sid and not _has_control(sid):
                    session_id = sid
                if rid is None:
                    return None
                ctype = resp.headers.get("content-type", "").lower()
                if "text/event-stream" in ctype:
                    for msg in _sse_messages(resp.iter_lines()):
                        if isinstance(msg, dict) and msg.get("id") == rid and "method" not in msg:
                            return msg
                        if time.monotonic() > deadline:
                            break
                    raise McpDiscoveryError(
                        f"event stream ended without an answer to {payload.get('method')}"
                    )
                body = resp.read()
        except httpx.TimeoutException as exc:
            raise McpDiscoveryError(
                f"timed out after {timeout:g}s talking to {server.url}"
            ) from exc
        except httpx.HTTPError as exc:
            raise McpDiscoveryError(f"could not reach {server.url}: {exc}") from exc
        try:
            msg = json.loads(body)
        except ValueError as exc:
            raise McpDiscoveryError("server did not answer with JSON; not an MCP server") from exc
        if isinstance(msg, list):
            msg = next((m for m in msg if isinstance(m, dict) and m.get("id") == rid), None)
        if not isinstance(msg, dict) or msg.get("id") != rid:
            raise McpDiscoveryError("server answer did not match the request; not an MCP server")
        return msg

    def request(method: str, params: dict[str, Any]) -> dict[str, Any]:
        nonlocal next_id
        next_id += 1
        msg = post({"jsonrpc": "2.0", "id": next_id, "method": method, "params": params}, next_id)
        assert msg is not None
        return msg

    def notify(method: str) -> None:
        post({"jsonrpc": "2.0", "method": method}, None)

    try:
        return _run_protocol(request, notify, server, max_tools)
    finally:
        if owns:
            http.close()


# --------------------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------------------


def list_server_tools(
    server: McpServerConfig,
    *,
    timeout: float = 20.0,
    max_tools: int = 500,
    _http_client: httpx.Client | None = None,
) -> McpToolListing:
    """Connect to *server*, run initialize + tools/list, and return a sanitized listing."""
    if timeout <= 0 or max_tools <= 0:
        raise McpDiscoveryError("timeout and max_tools must be positive")
    if server.transport == "stdio":
        return _list_stdio(server, timeout, max_tools)
    if server.transport == "http":
        return _list_http(server, timeout, max_tools, _http_client)
    raise McpDiscoveryError(
        "legacy SSE transport is not supported for discovery; "
        "use a stdio or Streamable HTTP server instead"
    )
