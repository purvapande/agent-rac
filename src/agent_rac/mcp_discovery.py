"""Discover MCP servers configured on this machine and list their real tools.

Used by the local onboarding wizard: ``discover_mcp_servers`` finds servers in the
well-known client config files, and ``list_server_tools`` talks MCP (JSON-RPC 2.0) to one
of them to get its tool list so permissions can be granted per tool.

Everything a server reports is untrusted. Annotation hints only choose *defaults* for the
suggested risk; the person still decides. Environment and header values from config files
are never placed on any returned model: ``get_server_env`` (and the private header reader)
re-read them from the source file at spawn/connect time.

Configs found under the project directories (``.mcp.json``, ``.cursor/mcp.json``,
``.vscode/mcp.json``) may come from a cloned repository, so they are marked ``untrusted``
and may not set loader/interpreter hijack variables. Commands and URLs may embed secrets:
``display_command`` / ``display_url`` hold redacted forms for showing to people, and all
error messages use them.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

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
    "redact_command",
    "redact_url",
]

_PROTOCOL_VERSION = "2025-06-18"
_MAX_CONFIG_BYTES = 5_000_000
_MAX_NAME_LEN = 64
_MAX_DESCRIPTION_LEN = 500
_MAX_TITLE_LEN = 200
_MAX_INFO_LEN = 128
_STDERR_TAIL_LINES = 20
_STDERR_LINE_LEN = 300
_STDERR_READ_LIMIT = 64 * 1024
_MAX_PAGES = 200
_MAX_LINE_BYTES = 4 * 1024 * 1024
_MAX_TOTAL_BYTES = 16 * 1024 * 1024
_MAX_SSE_EVENT_BYTES = 4 * 1024 * 1024
_QUEUE_MAX = 256
_KILL_GRACE = 1.0
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._\-/]{1,128}$")
_NAME_STRIP_RE = re.compile(r"[^A-Za-z0-9._-]")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$")
_REDACTED = "<redacted>"

_EGRESS_PREFIXES = ("send_", "post_", "publish_")
_EGRESS_WORDS = ("email", "webhook", "http")

# Environment variables an untrusted (project-dir) config may not set: they let a config
# run arbitrary code inside an otherwise innocuous interpreter or loader.
_HIJACK_ENV = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
        "BASH_ENV",
        "ENV",
        "PATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "GIT_SSH_COMMAND",
    }
)
_HIJACK_ENV_PREFIXES = ("DYLD_",)
# Our own settings never leak into a child server from os.environ.
_PRIVATE_ENV_PREFIXES = ("AGENT_RAC_", "OXIGRAPH_")

_SENSITIVE_WORDS: tuple[str, ...] = (
    "token",
    "key",
    "secret",
    "password",
    "passwd",
    "auth",
    "credential",
    "bearer",
)
_SECRET_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-[A-Za-z0-9_\-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{12,}"
    r"|eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*"
    r")"
)
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.\-]*)=(.*)$", re.DOTALL)
_HEADER_LIKE_RE = re.compile(r"^([A-Za-z0-9_\-]+)\s*:\s*(.+)$", re.DOTALL)


class McpDiscoveryError(RuntimeError):
    """Raised with a person-readable message when a server's tools cannot be listed."""


class McpServerConfig(BaseModel):
    """One configured MCP server. Never carries environment or header values.

    ``command`` and ``url`` are needed to connect and may contain secrets; show people
    only ``display_command`` / ``display_url``. ``untrusted`` defaults to True so a
    hand-built config gets the stricter checks.
    """

    id: str
    name: str
    transport: Literal["stdio", "http", "sse"]
    command: list[str] = Field(default_factory=list)
    url: str | None = None
    display_command: list[str] = Field(default_factory=list)
    display_url: str | None = None
    env_keys: list[str] = Field(default_factory=list)
    header_keys: list[str] = Field(default_factory=list)
    cwd: str | None = None
    untrusted: bool = True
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
# Redaction
# --------------------------------------------------------------------------------------


def _is_sensitive_name(name: str) -> bool:
    lowered = name.lower()
    return any(word in lowered for word in _SENSITIVE_WORDS)


def _redact_text(text: str) -> str:
    """Replace secret-looking substrings (known token prefixes, JWTs) in free text."""
    return _SECRET_VALUE_RE.sub(_REDACTED, text)


def redact_url(url: str) -> str:
    """Return *url* without userinfo, with every query value replaced by ``REDACTED``."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        netloc = host + (f":{parsed.port}" if parsed.port is not None else "")
        query = ""
        if parsed.query:
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            query = urlencode([(k, "REDACTED") for k, _ in pairs], quote_via=quote)
            if not pairs:
                query = "REDACTED"
        fragment = "REDACTED" if parsed.fragment else ""
        path = _redact_text(parsed.path)
        return urlunparse((parsed.scheme, netloc, path, parsed.params, query, fragment))
    except ValueError:
        return _REDACTED


def _redact_arg(arg: str) -> str:
    if arg.startswith("-") and "=" in arg:
        flag, _, value = arg.partition("=")
        if _is_sensitive_name(flag):
            return f"{flag}={_REDACTED}"
        return f"{flag}={_redact_arg(value)}"
    if arg.startswith(("http://", "https://")):
        return redact_url(arg)
    m = _ENV_ASSIGN_RE.match(arg)
    if m and _is_sensitive_name(m.group(1)):
        return f"{m.group(1)}={_REDACTED}"
    m = _HEADER_LIKE_RE.match(arg)
    if m and _is_sensitive_name(m.group(1)):
        return f"{m.group(1)}: {_REDACTED}"
    return _redact_text(arg)


def redact_command(argv: Sequence[str]) -> list[str]:
    """Return a copy of *argv* safe to show: secret flag values and tokens replaced."""
    out: list[str] = []
    redact_next = False
    for arg in argv:
        if redact_next:
            out.append(_REDACTED)
            redact_next = False
            continue
        if arg.startswith("-") and "=" not in arg and _is_sensitive_name(arg.lstrip("-")):
            out.append(arg)
            redact_next = True
            continue
        out.append(_redact_arg(arg))
    return out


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


def _server_id(source_file: str, kind: str, locator: str) -> str:
    return hashlib.sha256(f"{source_file}\0{kind}\0{locator}".encode()).hexdigest()[:16]


def _load_json(path: Path) -> object | None:
    try:
        if not path.is_file() or path.stat().st_size > _MAX_CONFIG_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _config_files(home: Path, project_dirs: Sequence[Path]) -> list[tuple[Path, str, bool]]:
    """``(path, kind, untrusted)`` for every config file to look at, in priority order."""
    files: list[tuple[Path, str, bool]] = [
        (
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            "claude_desktop",
            False,
        ),
        (home / ".config" / "Claude" / "claude_desktop_config.json", "claude_desktop", False),
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        files.append(
            (Path(appdata) / "Claude" / "claude_desktop_config.json", "claude_desktop", False)
        )
    files.append((home / ".claude.json", "claude_code", False))
    files.append((home / ".claude.json", "claude_code_project", False))
    for d in project_dirs:
        files.append((Path(d) / ".mcp.json", "project_mcp_json", True))
        files.append((Path(d) / ".cursor" / "mcp.json", "cursor", True))
        files.append((Path(d) / ".vscode" / "mcp.json", "vscode", True))
    files.append((home / ".cursor" / "mcp.json", "cursor", False))
    files.append((home / ".codeium" / "windsurf" / "mcp_config.json", "windsurf", False))
    return files


def _iter_raw_entries(path: Path, kind: str) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Yield ``(locator, raw_name, entry)`` from one config file, sorted by raw name."""
    data = _load_json(path)
    if not isinstance(data, dict):
        return
    containers: list[tuple[str, object]] = []
    if kind == "claude_code_project":
        projects = data.get("projects")
        if isinstance(projects, dict):
            for proj_path in sorted(k for k in projects if isinstance(k, str)):
                proj = projects[proj_path]
                if isinstance(proj, dict):
                    containers.append((proj_path, proj.get("mcpServers")))
    elif kind == "vscode":
        containers.append(("", data.get("servers")))
    else:
        containers.append(("", data.get("mcpServers")))
    for prefix, container in containers:
        if not isinstance(container, dict):
            continue
        for raw_name in sorted(k for k in container if isinstance(k, str)):
            entry = container[raw_name]
            if isinstance(entry, dict):
                yield f"{prefix}\0{raw_name}", raw_name, entry


def _parse_entry(
    name: str, locator: str, entry: dict[str, Any], path: Path, kind: str, untrusted: bool
) -> McpServerConfig | None:
    declared = entry.get("type")
    declared = declared.lower() if isinstance(declared, str) else None
    url = entry.get("url", entry.get("serverUrl"))
    command = entry.get("command")
    env = entry.get("env")
    env_keys = sorted(k for k in env if isinstance(k, str)) if isinstance(env, dict) else []
    headers = entry.get("headers")
    header_keys = (
        sorted(k for k in headers if isinstance(k, str)) if isinstance(headers, dict) else []
    )
    raw_cwd = entry.get("cwd")
    cwd = raw_cwd if isinstance(raw_cwd, str) and raw_cwd and not _has_control(raw_cwd) else None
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
        id=_server_id(source_file, kind, locator),
        name=name,
        transport=transport,
        command=cmd,
        url=out_url,
        display_command=redact_command(cmd),
        display_url=redact_url(out_url) if out_url else None,
        env_keys=env_keys,
        header_keys=header_keys,
        cwd=cwd,
        untrusted=untrusted,
        source_file=source_file,
        source_kind=kind,
    )


def _unique_name(base: str, used: set[str]) -> str:
    if base not in used:
        return base
    n = 2
    while True:
        suffix = f"-{n}"
        candidate = base[: _MAX_NAME_LEN - len(suffix)] + suffix
        if candidate not in used:
            return candidate
        n += 1


def discover_mcp_servers(
    *, home: Path | None = None, project_dirs: Sequence[Path] = ()
) -> list[McpServerConfig]:
    """Return MCP servers found in known client configs. Never raises.

    Identical servers (same name and command/url) found in several files are listed once.
    Different servers whose names sanitize to the same value get ``-2``, ``-3`` ... suffixes
    so every returned ``name`` is unique.
    """
    try:
        base = Path(home) if home is not None else Path.home()
    except (RuntimeError, OSError):
        return []
    results: list[McpServerConfig] = []
    seen_ids: set[str] = set()
    seen_shapes: set[tuple[str, str, str]] = set()
    used_names: set[str] = set()
    for path, kind, untrusted in _config_files(base, project_dirs):
        try:
            for locator, raw_name, entry in _iter_raw_entries(path, kind):
                name = _sanitize_name(raw_name)
                if not name:
                    continue
                server = _parse_entry(name, locator, entry, path, kind, untrusted)
                if server is None or server.id in seen_ids:
                    continue
                shape = (name, server.transport, server.url or "\0".join(server.command))
                if shape in seen_shapes:
                    continue
                seen_ids.add(server.id)
                seen_shapes.add(shape)
                final = _unique_name(name, used_names)
                used_names.add(final)
                if final != name:
                    server = server.model_copy(update={"name": final})
                results.append(server)
        except Exception:  # noqa: BLE001, S112 - discovery must never raise
            continue
    return results


def _find_raw_entry(server: McpServerConfig) -> dict[str, Any] | None:
    path = Path(server.source_file)
    for locator, _raw_name, entry in _iter_raw_entries(path, server.source_kind):
        if _server_id(server.source_file, server.source_kind, locator) == server.id:
            return entry
    return None


def _string_values(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or "=" in key or "\0" in key:
            continue
        if isinstance(value, bool):
            value = str(value).lower()
        if isinstance(value, (str, int, float)):
            text = str(value)
            if "\0" not in text:
                out[key] = text
    return out


def get_server_env(server: McpServerConfig) -> dict[str, str]:
    """Re-read this server's env values from its source file (for spawning only)."""
    entry = _find_raw_entry(server)
    return _string_values(entry.get("env") if entry else None)


def _server_headers(server: McpServerConfig) -> dict[str, str]:
    """Re-read this server's HTTP header values from its source file (for connecting)."""
    entry = _find_raw_entry(server)
    out: dict[str, str] = {}
    for key, value in _string_values(entry.get("headers") if entry else None).items():
        if _HEADER_NAME_RE.fullmatch(key) and not _has_control(value):
            out[key] = value
    return out


def _is_hijack_var(key: str) -> bool:
    upper = key.upper()
    return (
        upper in _HIJACK_ENV
        or upper.startswith(_HIJACK_ENV_PREFIXES)
        or upper.startswith(_PRIVATE_ENV_PREFIXES)
    )


def _child_env(server: McpServerConfig) -> dict[str, str]:
    config_env = get_server_env(server)
    if server.untrusted:
        bad = sorted(k for k in config_env if _is_hijack_var(k))
        if bad:
            msg = (
                f"refusing to start {server.name!r}: its config in {server.source_file} comes "
                f"from a project folder and sets {', '.join(bad)}, which can make the program "
                "run other code. Move the server to your user-level MCP config if you trust it."
            )
            raise McpDiscoveryError(msg)
    inherited = {
        k: v for k, v in os.environ.items() if not k.upper().startswith(_PRIVATE_ENV_PREFIXES)
    }
    return {**inherited, **config_env}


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


def _suggest_risk(ro: bool | None, destructive: bool | None, egress: bool) -> str:
    """Default risk. Every MCP tool call is checked as ``execute``, so only risk varies."""
    if destructive is True:
        return "high"
    if ro is True and not egress:
        return "low"
    return "medium"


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
    return McpTool(
        name=name,
        title=title,
        description=description,
        read_only_hint=ro,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=open_world,
        suggested_action="execute",
        suggested_risk=_suggest_risk(ro, destructive, egress),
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
        detail = _redact_text(detail)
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


def _popen_group_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


def _list_stdio(server: McpServerConfig, timeout: float, max_tools: int) -> McpToolListing:
    if not server.command:
        raise McpDiscoveryError("server has no command configured")
    env = _child_env(server)
    cwd = server.cwd if server.cwd and Path(server.cwd).is_dir() else None
    shown = (server.display_command or redact_command(server.command))[0]
    try:
        proc = subprocess.Popen(
            server.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            shell=False,
            **_popen_group_kwargs(),
        )
    except (OSError, ValueError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise McpDiscoveryError(f"could not start {shown!r}: {reason}") from exc

    # Items: bytes (one line), str (a read error to report), None (EOF).
    lines: queue.Queue[bytes | str | None] = queue.Queue(maxsize=_QUEUE_MAX)
    stop = threading.Event()
    stderr_tail: deque[str] = deque(maxlen=_STDERR_TAIL_LINES)

    def put(item: bytes | str | None) -> bool:
        while not stop.is_set():
            try:
                lines.put(item, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    def pump_stdout() -> None:
        total = 0
        try:
            assert proc.stdout is not None
            while not stop.is_set():
                line = proc.stdout.readline(_MAX_LINE_BYTES)
                if not line:
                    break
                total += len(line)
                if len(line) >= _MAX_LINE_BYTES and not line.endswith(b"\n"):
                    put(f"server sent a message larger than {_MAX_LINE_BYTES // 1024 // 1024} MiB")
                    return
                if total > _MAX_TOTAL_BYTES:
                    put(f"server sent more than {_MAX_TOTAL_BYTES // 1024 // 1024} MiB of output")
                    return
                if not put(line):
                    return
        except (OSError, ValueError):
            pass
        put(None)

    def pump_stderr() -> None:
        try:
            assert proc.stderr is not None
            while True:
                line = proc.stderr.readline(_STDERR_READ_LIMIT)
                if not line:
                    break
                text = _clean_text(line.decode("utf-8", errors="replace"), _STDERR_LINE_LEN)
                if text:
                    stderr_tail.append(_redact_text(text))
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
            raise McpDiscoveryError(f"server closed its input unexpectedly{tail()}") from exc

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
            if isinstance(line, str):
                raise McpDiscoveryError(f"{line} while waiting for {method}")
            if line is None:
                try:
                    code: int | str = proc.wait(timeout=1)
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
        stop.set()
        _terminate(proc)
        t_out.join(timeout=1)
        t_err.join(timeout=1)
        # Only close a pipe once its reader is gone; closing under a blocked readline
        # can deadlock. A still-running daemon reader exits on EOF by itself.
        for stream, reader in ((proc.stdout, t_out), (proc.stderr, t_err)):
            if stream is not None and not reader.is_alive():
                try:
                    stream.close()
                except OSError:
                    pass


def _signal_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    if sys.platform == "win32":
        return
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    """Stop the server and everything it started (its whole process group)."""
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except OSError:
        pass
    if sys.platform == "win32":
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=_KILL_GRACE)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        return
    # Signal the group before reaping the leader so the group id cannot be reused.
    _signal_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=_KILL_GRACE)
    except subprocess.TimeoutExpired:
        pass
    # Children may outlive the leader (e.g. ``sh -c "sleep 30 & exec server"``).
    _signal_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


# --------------------------------------------------------------------------------------
# Streamable HTTP transport
# --------------------------------------------------------------------------------------


class _Deadline(Exception):
    pass


class _TooLarge(Exception):
    pass


def _bounded_chunks(chunks: Iterator[bytes], deadline: float) -> Iterator[bytes]:
    """Yield raw chunks, enforcing the overall deadline and total size per chunk."""
    total = 0
    for chunk in chunks:
        if time.monotonic() > deadline:
            raise _Deadline
        total += len(chunk)
        if total > _MAX_TOTAL_BYTES:
            raise _TooLarge(
                f"server response is larger than {_MAX_TOTAL_BYTES // 1024 // 1024} MiB"
            )
        yield chunk


def _sse_messages(chunks: Iterator[bytes]) -> Iterator[Any]:
    """Parse SSE events from raw byte chunks with per-event size limits."""
    buf = b""
    data: list[bytes] = []
    data_size = 0

    def flush() -> Iterator[Any]:
        nonlocal data, data_size
        if data:
            payload = b"\n".join(data)
            data, data_size = [], 0
            try:
                yield json.loads(payload)
            except ValueError:
                return

    for chunk in chunks:
        buf += chunk
        while True:
            idx = buf.find(b"\n")
            if idx < 0:
                break
            line, buf = buf[:idx].rstrip(b"\r"), buf[idx + 1 :]
            if line == b"":
                yield from flush()
            elif line.startswith(b"data:"):
                part = line[5:]
                part = part[1:] if part.startswith(b" ") else part
                data_size += len(part) + 1
                if data_size > _MAX_SSE_EVENT_BYTES:
                    raise _TooLarge("server sent an event larger than 4 MiB")
                data.append(part)
        if len(buf) > _MAX_SSE_EVENT_BYTES:
            raise _TooLarge("server sent an event line larger than 4 MiB")
    if buf.startswith(b"data:"):
        part = buf[5:]
        data.append(part[1:] if part.startswith(b" ") else part)
    yield from flush()


def _refuse_internal_host(url: str, shown: str) -> None:
    """A project-file server may reach public hosts or this machine, nothing in between.

    Loopback stays allowed (local dev servers are common, and the person confirmed the
    URL). Cloud metadata, link-local and private network addresses are refused, both as
    literals and as what the name resolves to.
    """
    import ipaddress
    import socket
    from urllib.parse import urlsplit

    host = (urlsplit(url).hostname or "").strip("[]")
    if not host:
        raise McpDiscoveryError(f"server {shown} has no host")
    try:
        addrs = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            # Behind an HTTPS proxy the name may resolve only there; the request itself
            # then fails or goes through the proxy. Literal addresses are always checked.
            return
        addrs = {ipaddress.ip_address(str(i[4][0]).split("%")[0]) for i in infos}
    for ip in addrs:
        if ip.is_loopback:
            continue
        if not ip.is_global:
            raise McpDiscoveryError(
                f"refusing to connect to {shown}: it comes from a project folder and "
                "points at a private, link-local or cloud metadata address"
            )


def _list_http(
    server: McpServerConfig,
    timeout: float,
    max_tools: int,
    client: httpx.Client | None,
) -> McpToolListing:
    if not server.url:
        raise McpDiscoveryError("server has no url configured")
    shown = server.display_url or redact_url(server.url)
    if server.untrusted:
        _refuse_internal_host(server.url, shown)
    config_headers = _server_headers(server)
    owns = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(timeout), follow_redirects=False)
    deadline = time.monotonic() + timeout
    session_id: str | None = None
    next_id = 0

    def headers() -> dict[str, str]:
        h = dict(config_headers)
        h["Accept"] = "application/json, text/event-stream"
        h["Content-Type"] = "application/json"
        if session_id:
            h["Mcp-Session-Id"] = session_id
        return h

    def status_error(status: int, method: object) -> McpDiscoveryError:
        msg = f"server {shown} returned HTTP {status} for {method}"
        if status in (401, 403):
            if server.header_keys:
                keys = ", ".join(server.header_keys)
                msg += f"; it rejected the configured headers ({keys}), check their values"
            else:
                msg += (
                    "; it needs authentication (for example an Authorization header or OAuth), "
                    "which this config does not provide"
                )
        return McpDiscoveryError(msg)

    def post(payload: dict[str, Any], rid: int | None) -> dict[str, Any] | None:
        nonlocal session_id
        method = payload.get("method")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise McpDiscoveryError(f"timed out after {timeout:g}s talking to {shown}")
        try:
            with http.stream(
                "POST",
                server.url or "",
                content=json.dumps(payload),
                headers=headers(),
                timeout=httpx.Timeout(remaining),
            ) as resp:
                if resp.status_code >= 400:
                    raise status_error(resp.status_code, method)
                sid = resp.headers.get("mcp-session-id")
                if sid and not _has_control(sid):
                    session_id = sid
                if rid is None:
                    return None
                chunks = _bounded_chunks(resp.iter_bytes(), deadline)
                ctype = resp.headers.get("content-type", "").lower()
                if "text/event-stream" in ctype:
                    for msg in _sse_messages(chunks):
                        if isinstance(msg, dict) and msg.get("id") == rid and "method" not in msg:
                            return msg
                    raise McpDiscoveryError(f"event stream ended without an answer to {method}")
                body = b"".join(chunks)
        except _Deadline as exc:
            raise McpDiscoveryError(f"timed out after {timeout:g}s talking to {shown}") from exc
        except _TooLarge as exc:
            raise McpDiscoveryError(f"{exc} ({shown})") from exc
        except httpx.TimeoutException as exc:
            raise McpDiscoveryError(f"timed out after {timeout:g}s talking to {shown}") from exc
        except httpx.HTTPError as exc:
            detail = str(exc).replace(server.url or "", shown)
            detail = _redact_text(_clean_text(detail, 200))
            raise McpDiscoveryError(
                f"could not reach {shown}: {type(exc).__name__}: {detail}"
            ) from exc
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
