"""Drop-in MCP JSON-RPC 2.0 Policy Proxy for Agent RAC.

Wraps any upstream Model Context Protocol (MCP) server transport (stdio
subprocess, HTTP/SSE, or in-memory callable) and enforces Agent RAC
authorization grants on:

- ``tools/list``: hides tools the agent does not hold an active ``approved``
  grant for (or records would-be hidden tools in ``shadow`` mode).
- ``tools/call``: deterministically extracts ``(action, resource)`` pairs from
  ``params.name`` and ``params.arguments`` (including derived SQL, HTTP, and
  file resources or a custom ``tool_resource_mapper``), enforces
  ``graph.can_act(...)``, optionally verifies ``_meta.rac_token`` Scoped
  Capability Tokens, and blocks unauthorized calls with JSON-RPC error
  ``-32003`` before they ever reach the upstream server.
- ``resources/read``: maps ``params.uri`` to a canonical RAC resource
  (``code/...``, ``api/...``, or ``doc/...``) and enforces ``read`` access.
- Transparently passes through all other MCP methods (``initialize``, ``ping``,
  ``prompts/list``, notifications, etc.).
- Optional ``auto_propose=True`` stages deduplicated ``status="proposed"``
  Grant Nodes in Oxigraph whenever a call is denied or shadow-denied.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import posixpath
import re
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, Self, TextIO, runtime_checkable

import httpx
from pydantic import BaseModel, Field

from .guard import (
    extract_file_resource,
    extract_http_resource,
    looks_like_sql,
    parse_sql_resources,
)
from .netsafety import (
    NETWORK_SCHEMES,
    file_uri_to_path,
    is_unc_or_device_path,
    looks_like_network_uri,
    parse_http_url,
)
from .tokens import CapabilityTokenError, TokenReplayCache, verify_capability_token
from .vocabulary import normalize_action

logger = logging.getLogger(__name__)

ACCESS_DENIED_ERROR_CODE = -32003
APPROVAL_REQUIRED_ERROR_CODE = -32004
INVALID_REQUEST_ERROR_CODE = -32600
PARSE_ERROR_CODE = -32700

ProxyMode = Literal["enforce", "shadow"]
ProxyOutcome = Literal[
    "allow",
    "deny",
    "approval_required",
    "shadow_deny",
    "token_invalid",
    "tools_filtered",
    "shadow_tools_filtered",
]
ToolResourceMapper = Callable[..., tuple[str, str] | Sequence[tuple[str, str]]]
ResourceUriMapper = Callable[[str], str]


class McpProxyEvent(BaseModel):
    """Structured audit/observation record for an intercepted MCP JSON-RPC call."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    method: str
    agent_id: str
    server_name: str
    mode: ProxyMode
    outcome: ProxyOutcome
    allowed: bool
    action: str | None = None
    resource: str | None = None
    tool_name: str | None = None
    uri: str | None = None
    on_behalf_of: str | None = None
    proposed_grant_id: str | None = None
    hidden_tools: list[str] = Field(default_factory=list)
    reason: str | None = None


# ── Transports ─────────────────────────────────────────────────────────────


@runtime_checkable
class McpTransport(Protocol):
    """Protocol for upstream MCP JSON-RPC 2.0 transports."""

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Send a JSON-RPC message synchronously and return the response (or None for notifications)."""
        ...

    async def send_async(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Send a JSON-RPC message asynchronously and return the response (or None for notifications)."""
        ...

    def close(self) -> None:
        """Release any underlying resources."""
        ...


class InMemoryMcpTransport:
    """In-memory transport wrapping a sync or async callable for testing and embedding."""

    def __init__(self, handler: Callable[[dict[str, Any]], Any]) -> None:
        if not callable(handler):
            msg = "handler must be callable"
            raise TypeError(msg)
        self._handler = handler
        self.sent_messages: list[dict[str, Any]] = []

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        self.sent_messages.append(message)
        result = self._handler(message)
        if inspect.isawaitable(result):
            msg = "Async handler used with synchronous send(); call handle_message_async() instead"
            raise RuntimeError(msg)
        return result

    async def send_async(self, message: dict[str, Any]) -> dict[str, Any] | None:
        self.sent_messages.append(message)
        result = self._handler(message)
        if inspect.isawaitable(result):
            return await result
        return result

    def close(self) -> None:
        return None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        self.close()


class StdioMcpTransport:
    """Transport spawning an upstream MCP server over newline-delimited JSON-RPC stdio."""

    def __init__(
        self,
        command: Sequence[str] | str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = 30.0,
    ) -> None:
        if isinstance(command, str):
            self._command: list[str] = [command]
        else:
            self._command = list(command)
        if not self._command:
            msg = "command must not be empty"
            raise ValueError(msg)
        self._cwd = cwd
        self._env = dict(env) if env is not None else None
        self._timeout = timeout
        self._process: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._process is None or self._process.poll() is not None:
            self._process = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self._cwd,
                env=self._env,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        return self._process

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            proc = self._ensure_started()
            assert proc.stdin is not None and proc.stdout is not None
            payload = json.dumps(message, separators=(",", ":")) + "\n"
            proc.stdin.write(payload)
            proc.stdin.flush()

            # JSON-RPC 2.0 notifications omit "id" and expect no response.
            if "id" not in message:
                return None

            expected_id = message["id"]
            while True:
                line = proc.stdout.readline()
                if line == "":
                    stderr_text = ""
                    if proc.stderr is not None:
                        try:
                            stderr_text = proc.stderr.read().strip()
                        except OSError:
                            stderr_text = ""
                    msg = (
                        f"Upstream MCP stdio process exited before responding "
                        f"(returncode={proc.poll()}, stderr={stderr_text!r})"
                    )
                    raise RuntimeError(msg)
                stripped = line.strip()
                if not stripped:
                    continue
                parsed = json.loads(stripped)
                # Ignore unsolicited server notifications or mismatched IDs (B11)
                if not isinstance(parsed, dict) or "id" not in parsed:
                    continue
                if parsed.get("id") != expected_id:
                    logger.warning(
                        "Ignoring out-of-order MCP response id=%r (expected %r)",
                        parsed.get("id"),
                        expected_id,
                    )
                    continue
                return parsed

    async def send_async(self, message: dict[str, Any]) -> dict[str, Any] | None:
        return await asyncio.to_thread(self.send, message)

    def close(self) -> None:
        with self._lock:
            proc = self._process
            self._process = None
            if proc is None:
                return
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
            for stream in (proc.stdout, proc.stderr):
                try:
                    if stream and not stream.closed:
                        stream.close()
                except OSError:
                    pass

    def __enter__(self) -> Self:
        self._ensure_started()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        self._ensure_started()
        return self

    async def __aexit__(self, *args: object) -> None:
        self.close()


def _parse_sse_jsonrpc(body: str) -> dict[str, Any] | None:
    """Extract the last JSON-RPC object from a text/event-stream payload."""
    last_obj: dict[str, Any] | None = None
    data_lines: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            if data_lines:
                joined = "\n".join(data_lines)
                data_lines.clear()
                try:
                    parsed = json.loads(joined)
                    if isinstance(parsed, dict):
                        last_obj = parsed
                except json.JSONDecodeError:
                    pass
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].strip())
    if data_lines:
        joined = "\n".join(data_lines)
        try:
            parsed = json.loads(joined)
            if isinstance(parsed, dict):
                last_obj = parsed
        except json.JSONDecodeError:
            pass
    return last_obj


class HttpMcpTransport:
    """Transport forwarding JSON-RPC POST requests to an HTTP/SSE MCP server via httpx."""

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float = 30.0,
        client: httpx.Client | None = None,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not url or not url.strip():
            msg = "url must not be empty"
            raise ValueError(msg)
        self.url = url.strip()
        self._headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **(dict(headers) if headers else {}),
        }
        self._timeout = timeout
        self._client = client
        self._owns_client = client is None
        self._async_client = async_client
        self._owns_async_client = async_client is None

    def _get_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=self._timeout)
        return self._client

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(timeout=self._timeout)
        return self._async_client

    @staticmethod
    def _decode_response(response: httpx.Response) -> dict[str, Any] | None:
        response.raise_for_status()
        if response.status_code in (202, 204) or not response.content.strip():
            return None
        content_type = response.headers.get("content-type", "").lower()
        if "text/event-stream" in content_type:
            return _parse_sse_jsonrpc(response.text)
        return response.json()

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        resp = self._get_client().post(self.url, json=message, headers=self._headers)
        if "id" not in message and resp.status_code in (202, 204):
            return None
        return self._decode_response(resp)

    async def send_async(self, message: dict[str, Any]) -> dict[str, Any] | None:
        resp = await self._get_async_client().post(self.url, json=message, headers=self._headers)
        if "id" not in message and resp.status_code in (202, 204):
            return None
        return self._decode_response(resp)

    def close(self) -> None:
        if self._client is not None and self._owns_client:
            self._client.close()
            self._client = None

    async def aclose(self) -> None:
        self.close()
        if self._async_client is not None and self._owns_async_client:
            await self._async_client.aclose()
            self._async_client = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()


# ── Resource Derivation Helpers ────────────────────────────────────────────


_SQL_ARG_KEYS = ("query", "sql", "statement")
_URL_ARG_KEYS = ("url", "endpoint", "href")
_FILE_ARG_KEYS = ("path", "file_path", "filepath", "filename", "file")

_HTTP_METHOD_TO_ACTION: dict[str, str] = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "write",
    "PUT": "write",
    "PATCH": "write",
    "DELETE": "delete",
}


def map_resource_uri(uri: str) -> str:
    """Map an MCP ``resources/read`` URI to a canonical Agent RAC resource key.

    - ``file:///...`` (empty or ``localhost`` authority) -> ``code/<normalized_path>``
    - ``http(s)://host/...`` -> ``api/<host>`` (strict parse, public hosts only)
    - anything else -> ``doc/<uri>``

    Fails closed (``ValueError``) for ``file:`` URIs with a remote host, UNC / device
    paths, other network schemes (ftp, ws, ...), and unsafe or ambiguous http(s) URLs
    (backslashes, userinfo, obfuscated or internal hosts) (E13, F2, F4).
    """
    cleaned = (uri or "").strip()
    if not cleaned:
        msg = "Resource URI must not be empty"
        raise ValueError(msg)

    if is_unc_or_device_path(cleaned):
        msg = f"UNC / network-path resource URI not allowed (fail-closed): {uri!r}"
        raise ValueError(msg)

    scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", cleaned)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    if scheme == "file":
        raw_path = file_uri_to_path(cleaned)
        normalized = posixpath.normpath(raw_path.replace("\\", "/")).lstrip("/")
        if not normalized or normalized == ".":
            msg = f"Invalid file URI: {uri!r}"
            raise ValueError(msg)
        return f"code/{normalized}"

    if scheme in ("http", "https"):
        _scheme, host, _port = parse_http_url(cleaned, allow_scheme_less=False)
        return f"api/{host}"

    if scheme in NETWORK_SCHEMES:
        msg = f"Unsupported network URI scheme (fail-closed): {uri!r}"
        raise ValueError(msg)

    return f"doc/{cleaned}"


def _infer_file_action(tool_name: str, arguments: dict[str, Any]) -> str:
    lower_name = tool_name.lower()
    if any(tok in lower_name for tok in ("delete", "remove", "unlink", "rm", "purge")):
        return "delete"
    if any(
        tok in lower_name
        for tok in ("write", "edit", "create", "update", "save", "append", "patch", "put", "mkdir")
    ):
        return "write"
    mode_arg = str(arguments.get("mode", "")).lower()
    if any(ch in mode_arg for ch in ("w", "a", "+")):
        return "write"
    return "read"


def _infer_http_action(tool_name: str, arguments: dict[str, Any]) -> str:
    method = str(arguments.get("method", "")).strip().upper()
    if method in _HTTP_METHOD_TO_ACTION:
        return _HTTP_METHOD_TO_ACTION[method]
    lower_name = tool_name.lower()
    if any(tok in lower_name for tok in ("delete", "remove")):
        return "delete"
    if any(tok in lower_name for tok in ("post", "put", "patch", "write", "create", "update")):
        return "write"
    if any(tok in lower_name for tok in ("get", "fetch", "read", "list", "search")):
        return "read"
    return "execute"


_SQL_TOOL_HINTS = (
    "sql",
    "db",
    "database",
    "postgres",
    "postgresql",
    "sqlite",
    "mysql",
    "mariadb",
    "duckdb",
    "snowflake",
    "bigquery",
    "clickhouse",
    "query_db",
    "run_query",
    "execute_query",
)

_SAFE_PASSTHROUGH_METHODS = frozenset(
    {
        "initialize",
        "initialized",
        "notifications/initialized",
        "ping",
        "notifications/cancelled",
        "notifications/progress",
        "logging/setlevel",
    }
)
_CAMELCASE_ALLOWED_METHODS = frozenset({"logging/setLevel"})

_ALL_FILE_ARG_KEYS = frozenset(
    {
        "path",
        "paths",
        "file_path",
        "filepath",
        "filename",
        "file",
        "files",
        "source",
        "src",
        "dest",
        "destination",
        "target",
        "dir",
        "directory",
    }
)
_ALL_URI_ARG_KEYS = frozenset({"uri", "file_uri"})
_ALL_URL_ARG_KEYS = frozenset({"url", "urls", "endpoint", "href"})
_ALL_SQL_ARG_KEYS = frozenset({"query", "sql", "statement"})


def _is_sql_tool(tool_name: str) -> bool:
    low = (tool_name or "").strip().lower()
    return any(hint in low for hint in _SQL_TOOL_HINTS)


def _iter_arg_key_values(
    obj: Any,
    *,
    max_depth: int = 8,
    parent_key: str | None = None,
) -> list[tuple[str, Any]]:
    """Recursively yield ``(lowercased_key, leaf_value)`` pairs from nested dicts/lists (B6, D3).

    Fails closed (raises ``ValueError``) if nesting exceeds ``max_depth`` instead of
    silently dropping deeply nested arguments.
    """
    if max_depth <= 0:
        msg = "Tool arguments exceed maximum inspection depth (fail-closed)"
        raise ValueError(msg)
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for raw_k, val in obj.items():
            k = str(raw_k).strip().lower()
            if isinstance(val, (dict, list)):
                out.extend(_iter_arg_key_values(val, max_depth=max_depth - 1, parent_key=k))
            else:
                out.append((k, val))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                out.extend(
                    _iter_arg_key_values(item, max_depth=max_depth - 1, parent_key=parent_key)
                )
            elif parent_key is not None:
                out.append((parent_key, item))
    return out


def derive_argument_resources(
    tool_name: str,
    arguments: dict[str, Any],
) -> list[tuple[str, str]]:
    """Deterministically derive ALL ``(action, resource)`` checks from MCP tool arguments (B4, B6, B8).

    Walks nested dicts and lists recursively with case-insensitive keys and checks ALL
    recognized SQL, URL/URI, and file path arguments.
    """
    derived: list[tuple[str, str]] = []
    if not isinstance(arguments, dict):
        return derived

    sql_tool = _is_sql_tool(tool_name)
    file_action = _infer_file_action(tool_name, arguments)
    http_action = _infer_http_action(tool_name, arguments)

    for key, val in _iter_arg_key_values(arguments):
        if not isinstance(val, str):
            continue
        cleaned = val.lstrip("\ufeff\u200b\u200c\u200d\u2060").strip()
        if not cleaned:
            continue

        # 1. SQL queries -> all referenced (read|write|delete, table/<name>) pairs
        if key in _ALL_SQL_ARG_KEYS:
            strict_sql = key in ("sql", "statement") or sql_tool or looks_like_sql(cleaned)
            if strict_sql:
                derived.extend(parse_sql_resources(cleaned))
            continue

        # 2. URIs (file://, http(s)://, etc.)
        if key in _ALL_URI_ARG_KEYS:
            low_val = cleaned.lower()
            if low_val.startswith("file:"):
                derived.append((file_action, map_resource_uri(cleaned)))
            elif looks_like_network_uri(cleaned):
                # http(s), //host, UNC and other network schemes: strict parse, fail closed
                if is_unc_or_device_path(cleaned):
                    msg = f"UNC / network-path URI not allowed (fail-closed): {cleaned!r}"
                    raise ValueError(msg)
                derived.append(extract_http_resource("url", action=http_action)((), {"url": cleaned}))
            continue

        # 3. URLs (including scheme-less hosts like //evil.example or evil.example/x, B8)
        if key in _ALL_URL_ARG_KEYS:
            low_val = cleaned.lower()
            if low_val.startswith("file:"):
                derived.append((file_action, map_resource_uri(cleaned)))
            else:
                # Strict parse (E13): backslash, userinfo, bad schemes, internal hosts fail closed
                derived.append(extract_http_resource("url", action=http_action)((), {"url": cleaned}))
            continue

        # 4. File paths (including paths: [...], source, dest, nested options.path, B6)
        if key in _ALL_FILE_ARG_KEYS:
            if cleaned.lower().startswith("file:"):
                derived.append((file_action, map_resource_uri(cleaned)))
            else:
                derived.append(extract_file_resource("path", action=file_action)((), {"path": cleaned}))

    return derived


def _norm_action_str(action: str) -> str:
    try:
        return normalize_action(action).value
    except ValueError:
        return action.strip().lower()


def _normalize_subject(subject: str) -> str:
    s = subject.strip()
    return s if ":" in s else f"agent:{s}"


def _jsonrpc_error(
    request_id: Any,
    *,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": err}


# ── McpPolicyProxy ─────────────────────────────────────────────────────────


class McpPolicyProxy:
    """Drop-in MCP JSON-RPC 2.0 Policy Proxy backed by Agent RAC."""

    def __init__(
        self,
        graph: Any,
        transport: McpTransport | Callable[[dict[str, Any]], Any],
        agent_id: str,
        *,
        server_name: str = "default",
        mode: ProxyMode = "enforce",
        auto_propose: bool = False,
        on_behalf_of: str | None = None,
        secret: str | bytes | None = None,
        require_token: bool = False,
        check_derived_resources: bool = True,
        tool_resource_mapper: ToolResourceMapper | None = None,
        resource_uri_mapper: ResourceUriMapper | None = None,
        audit_hook: Callable[[McpProxyEvent], Any] | None = None,
        allowed_passthrough_methods: Sequence[str] | None = None,
        token_replay_cache: TokenReplayCache | None = None,
    ) -> None:
        if mode not in ("enforce", "shadow"):
            msg = f"Invalid proxy mode: {mode!r} (expected 'enforce' or 'shadow')"
            raise ValueError(msg)
        if not agent_id or not agent_id.strip():
            msg = "agent_id must not be empty"
            raise ValueError(msg)
        if not server_name or not server_name.strip():
            msg = "server_name must not be empty"
            raise ValueError(msg)

        self._graph = graph
        self._transport: McpTransport = (
            transport if isinstance(transport, McpTransport) else InMemoryMcpTransport(transport)
        )
        self.agent_id = agent_id.strip()
        self.server_name = server_name.strip()
        self.mode: ProxyMode = mode
        self.auto_propose = auto_propose
        self.on_behalf_of = on_behalf_of
        self._secret = secret
        self._require_token = require_token
        self._check_derived_resources = check_derived_resources
        self._tool_resource_mapper = tool_resource_mapper
        self._resource_uri_mapper = resource_uri_mapper or map_resource_uri
        self._audit_hook = audit_hook
        extra_pass = {m.strip().lower() for m in (allowed_passthrough_methods or ()) if m.strip()}
        self._passthrough_methods = _SAFE_PASSTHROUGH_METHODS | extra_pass
        self._token_replay_cache = token_replay_cache or TokenReplayCache()
        self._max_auto_proposals = 50
        self._auto_proposed_count = 0

        self.observed_calls: list[McpProxyEvent] = []
        self.shadow_denials: list[McpProxyEvent] = []

    # ── Internal Policy Helpers ────────────────────────────────────────────

    def _emit_event(self, event: McpProxyEvent) -> None:
        self.observed_calls.append(event)
        if event.mode == "shadow" and not event.allowed:
            self.shadow_denials.append(event)
        if self._audit_hook is not None:
            self._audit_hook(event)

    def _can_act(
        self,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
    ) -> bool:
        if hasattr(self._graph, "can_act"):
            return bool(
                self._graph.can_act(
                    self.agent_id,
                    action,
                    resource,
                    on_behalf_of=on_behalf_of,
                )
            )
        if hasattr(self._graph, "can"):
            return bool(self._graph.can(self.agent_id, action, resource))
        msg = "graph must implement can_act() or can()"
        raise TypeError(msg)

    def _evaluate_access(
        self,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
    ) -> str:
        if hasattr(self._graph, "evaluate_access"):
            return str(
                self._graph.evaluate_access(
                    self.agent_id,
                    action,
                    resource,
                    on_behalf_of=on_behalf_of,
                )
            )
        return "allow" if self._can_act(action, resource, on_behalf_of=on_behalf_of) else "deny"

    def _can_execute_tool(
        self,
        tool_name: str,
        *,
        on_behalf_of: str | None = None,
    ) -> bool:
        """Check whether the agent holds an active approved grant for an MCP tool.

        Matches ``mcp/{server_name}/{tool_name}`` (including ``mcp/{server_name}/*``
        and ``mcp/*`` via ``GrantStore`` wildcard matching) or ``mcp/{tool_name}``.
        """
        return self._evaluate_tool_access(tool_name, on_behalf_of=on_behalf_of) == "allow"

    def _evaluate_tool_access(
        self,
        tool_name: str,
        *,
        on_behalf_of: str | None = None,
    ) -> str:
        """Return ``'allow'``, ``'approval_required'``, or ``'deny'`` for an MCP tool."""
        server_res = f"mcp/{self.server_name}/{tool_name}"
        short_res = f"mcp/{tool_name}"
        d1 = self._evaluate_access("execute", server_res, on_behalf_of=on_behalf_of)
        if d1 == "allow":
            return "allow"
        d2 = self._evaluate_access("execute", short_res, on_behalf_of=on_behalf_of)
        if d2 == "allow":
            return "allow"
        if d1 == "approval_required" or d2 == "approval_required":
            return "approval_required"
        return "deny"

    @staticmethod
    def _sanitize_proposal_text(raw: str) -> str:
        """Strip control chars, newlines, and Unicode bidi overrides from auto-proposal text (B16)."""
        cleaned = "".join(
            ch
            for ch in raw
            if ord(ch) >= 32 and not (0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069)
        )
        return cleaned.strip()[:512]

    def _maybe_propose_grant(
        self,
        action: str,
        resource: str,
        *,
        evidence: str,
        reasoning: str,
        execution_mode: str = "standing",
        risk_level: str = "medium",
    ) -> str | None:
        """Stage a deduplicated ``status='proposed'`` Grant Node if ``auto_propose=True``."""
        if not self.auto_propose or not hasattr(self._graph, "propose_grant"):
            return None

        norm_resource = self._sanitize_proposal_text(resource)
        if not norm_resource or "*" in norm_resource:
            return None
        if self._auto_proposed_count >= self._max_auto_proposals:
            return None

        norm_action = _norm_action_str(action)
        norm_subject = _normalize_subject(self.agent_id)

        if hasattr(self._graph, "list_grants"):
            existing = self._graph.list_grants(status="proposed", subject=self.agent_id)
            for grant in existing:
                if (
                    grant.subject == norm_subject
                    and _norm_action_str(grant.action) == norm_action
                    and grant.resource.strip() == norm_resource
                ):
                    return grant.grant_id

        created = self._graph.propose_grant(
            self.agent_id,
            norm_action,
            norm_resource,
            proposed_by="mcp-proxy",
            risk_level=risk_level,
            execution_mode=execution_mode,
            evidence=self._sanitize_proposal_text(evidence),
            reasoning=self._sanitize_proposal_text(reasoning),
        )
        self._auto_proposed_count += 1
        return getattr(created, "grant_id", None)

    @staticmethod
    def _extract_meta(msg: dict[str, Any]) -> dict[str, Any]:
        params = msg.get("params")
        if isinstance(params, dict) and isinstance(params.get("_meta"), dict):
            return params["_meta"]
        if isinstance(msg.get("_meta"), dict):
            return msg["_meta"]
        return {}

    def _resolve_on_behalf_of(self, meta: dict[str, Any]) -> str | None:
        # Never allow untrusted _meta.on_behalf_of to override a configured proxy on_behalf_of (B10)
        if self.on_behalf_of is not None:
            return self.on_behalf_of
        obo = meta.get("on_behalf_of")
        if isinstance(obo, str) and obo.strip():
            return obo.strip()
        return None

    def _verify_token_if_needed(
        self,
        meta: dict[str, Any],
        *,
        action: str,
        expected_resource: str,
        kwargs: dict[str, Any],
        on_behalf_of: str | None,
    ) -> str | None:
        """Verify ``_meta.rac_token`` when supplied (or required). Returns error reason or None."""
        token = meta.get("rac_token")
        if token is None:
            if self._require_token:
                return "Missing required Scoped Capability Token (_meta.rac_token)"
            return None
        if not isinstance(token, str) or not token.strip():
            return "Malformed Scoped Capability Token (_meta.rac_token)"
        if self._secret is None:
            return "Capability token supplied but proxy has no verification secret configured"

        try:
            verify_capability_token(
                token,
                secret=self._secret,
                expected_agent_id=self.agent_id,
                expected_action=action,
                expected_resource=expected_resource,
                expected_on_behalf_of=on_behalf_of,
                kwargs=kwargs,
                replay_cache=self._token_replay_cache,
            )
            return None
        except CapabilityTokenError as exc:
            return str(exc)

    def _call_custom_mapper(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> list[tuple[str, str]]:
        assert self._tool_resource_mapper is not None
        sig = inspect.signature(self._tool_resource_mapper)
        if len(sig.parameters) >= 3:
            raw = self._tool_resource_mapper(tool_name, arguments, self.server_name)
        else:
            raw = self._tool_resource_mapper(tool_name, arguments)

        if (
            isinstance(raw, tuple)
            and len(raw) == 2
            and isinstance(raw[0], str)
            and isinstance(raw[1], str)
        ):
            return [(raw[0], raw[1])]
        return [(str(a), str(r)) for a, r in raw]

    # ── Method-Specific Evaluation ─────────────────────────────────────────

    def _filter_tools_list_response(
        self,
        response: dict[str, Any] | None,
        *,
        on_behalf_of: str | None,
    ) -> dict[str, Any] | None:
        if not isinstance(response, dict):
            return response
        result = response.get("result")
        if not isinstance(result, dict):
            return response
        tools = result.get("tools")
        if not isinstance(tools, list):
            return response

        allowed_tools: list[Any] = []
        hidden_names: list[str] = []
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"].strip():
                continue
            name = tool["name"]
            if self._can_execute_tool(name, on_behalf_of=on_behalf_of):
                allowed_tools.append(tool)
            else:
                hidden_names.append(name)

        if self.mode == "shadow":
            self._emit_event(
                McpProxyEvent(
                    method="tools/list",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode="shadow",
                    outcome="shadow_tools_filtered" if hidden_names else "allow",
                    allowed=not hidden_names,
                    action="execute",
                    resource=f"mcp/{self.server_name}/*",
                    on_behalf_of=on_behalf_of,
                    hidden_tools=hidden_names,
                    reason=(
                        f"Shadow mode: would hide {len(hidden_names)} unauthorized tool(s): "
                        + ", ".join(hidden_names)
                        if hidden_names
                        else None
                    ),
                )
            )
            return response

        self._emit_event(
            McpProxyEvent(
                method="tools/list",
                agent_id=self.agent_id,
                server_name=self.server_name,
                mode="enforce",
                outcome="tools_filtered" if hidden_names else "allow",
                allowed=True,
                action="execute",
                resource=f"mcp/{self.server_name}/*",
                on_behalf_of=on_behalf_of,
                hidden_tools=hidden_names,
                reason=(
                    f"Filtered {len(hidden_names)} unauthorized tool(s)" if hidden_names else None
                ),
            )
        )
        new_result = dict(result)
        new_result["tools"] = allowed_tools
        new_response = dict(response)
        new_response["result"] = new_result
        return new_response

    def _evaluate_tools_call(
        self,
        msg: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Evaluate ``tools/call`` policy. Returns JSON-RPC error dict to block, or None to forward."""
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name", "")).strip()
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        meta = self._extract_meta(msg)
        obo = self._resolve_on_behalf_of(meta)

        if not tool_name:
            return _jsonrpc_error(
                msg.get("id"),
                code=ACCESS_DENIED_ERROR_CODE,
                message="Access denied by Agent RAC",
                data={
                    "agent": self.agent_id,
                    "action": "execute",
                    "resource": f"mcp/{self.server_name}/",
                    "reason": "Missing tool name in tools/call params",
                },
            )

        primary_resource = f"mcp/{self.server_name}/{tool_name}"

        # Determine checks to run
        if self._tool_resource_mapper is not None:
            checks = self._call_custom_mapper(tool_name, arguments)
            primary_action, primary_res = checks[0] if checks else ("execute", primary_resource)
        else:
            primary_action = "execute"
            primary_res = primary_resource
            checks = []

        # 1. Optional Scoped Capability Token verification (single canonical resource + replay cache)
        token_error = self._verify_token_if_needed(
            meta,
            action=primary_action,
            expected_resource=primary_res,
            kwargs=arguments,
            on_behalf_of=obo,
        )
        if token_error is not None:
            event = McpProxyEvent(
                method="tools/call",
                agent_id=self.agent_id,
                server_name=self.server_name,
                mode=self.mode,
                outcome="token_invalid" if self.mode == "enforce" else "shadow_deny",
                allowed=False,
                action=primary_action,
                resource=primary_res,
                tool_name=tool_name,
                on_behalf_of=obo,
                reason=token_error,
            )
            self._emit_event(event)
            logger.warning("RAC MCP token check failed for %s: %s", self.agent_id, token_error)
            if self.mode == "enforce":
                return _jsonrpc_error(
                    msg.get("id"),
                    code=ACCESS_DENIED_ERROR_CODE,
                    message="Access denied by Agent RAC",
                    data={
                        "agent": self.agent_id,
                        "action": primary_action,
                        "resource": primary_res,
                        "reason": token_error,
                    },
                )
            return None

        # 2. Policy graph evaluation (fail closed on unparseable SQL/URL/path arguments)
        denied_pair: tuple[str, str] | None = None
        denied_decision: str = "deny"
        parse_error_reason: str | None = None
        if self._tool_resource_mapper is not None:
            for req_action, req_resource in checks:
                dec = self._evaluate_access(req_action, req_resource, on_behalf_of=obo)
                if dec != "allow":
                    denied_pair = (_norm_action_str(req_action), req_resource)
                    denied_decision = dec
                    break
        else:
            tool_dec = self._evaluate_tool_access(tool_name, on_behalf_of=obo)
            if tool_dec != "allow":
                denied_pair = ("execute", primary_resource)
                denied_decision = tool_dec
            elif self._check_derived_resources:
                try:
                    derived_pairs = derive_argument_resources(tool_name, arguments)
                except (ValueError, TypeError) as exc:
                    parse_error_reason = f"Failed to deterministically parse tool arguments (fail-closed): {exc}"
                    denied_pair = ("execute", primary_resource)
                else:
                    for req_action, req_resource in derived_pairs:
                        dec = self._evaluate_access(req_action, req_resource, on_behalf_of=obo)
                        if dec != "allow":
                            denied_pair = (_norm_action_str(req_action), req_resource)
                            denied_decision = dec
                            break

        if denied_pair is None:
            self._emit_event(
                McpProxyEvent(
                    method="tools/call",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode=self.mode,
                    outcome="allow",
                    allowed=True,
                    action=primary_action,
                    resource=primary_res,
                    tool_name=tool_name,
                    on_behalf_of=obo,
                )
            )
            return None

        denied_action, denied_resource = denied_pair
        is_approval_required = denied_decision == "approval_required" and parse_error_reason is None
        proposed_id = (
            None
            if parse_error_reason is not None
            else self._maybe_propose_grant(
                denied_action,
                denied_resource,
                evidence=f"mcp:{tool_name}",
                execution_mode=(
                    "require_human_approval" if is_approval_required else "standing"
                ),
                risk_level="high" if is_approval_required else "medium",
                reasoning=(
                    f"Per-call human approval required for tools/call '{tool_name}' "
                    f"on server '{self.server_name}'"
                    if is_approval_required
                    else f"Auto-proposed by MCP policy proxy for tools/call '{tool_name}' "
                    f"on server '{self.server_name}'"
                ),
            )
        )
        reason = parse_error_reason or (
            f"Agent {self.agent_id!r} requires per-call human approval for "
            f"{denied_action!r} on {denied_resource!r} (tool={tool_name!r})"
            if is_approval_required
            else f"Agent {self.agent_id!r} denied {denied_action!r} on {denied_resource!r} "
            f"(tool={tool_name!r})"
        )
        outcome: ProxyOutcome = (
            "shadow_deny"
            if self.mode == "shadow"
            else ("approval_required" if is_approval_required else "deny")
        )
        event = McpProxyEvent(
            method="tools/call",
            agent_id=self.agent_id,
            server_name=self.server_name,
            mode=self.mode,
            outcome=outcome,
            allowed=False,
            action=denied_action,
            resource=denied_resource,
            tool_name=tool_name,
            on_behalf_of=obo,
            proposed_grant_id=proposed_id,
            reason=reason,
        )
        self._emit_event(event)
        logger.warning("RAC MCP %s: %s", event.outcome, reason)

        if self.mode == "shadow":
            return None

        err_data: dict[str, Any] = {
            "agent": self.agent_id,
            "action": denied_action,
            "resource": denied_resource,
        }
        if is_approval_required:
            err_data["tool_name"] = tool_name
            err_data["arguments"] = arguments
            err_data["execution_mode"] = "require_human_approval"
        if parse_error_reason is not None:
            err_data["reason"] = parse_error_reason
        if proposed_id is not None:
            err_data["proposed_grant_id"] = proposed_id
        return _jsonrpc_error(
            msg.get("id"),
            code=APPROVAL_REQUIRED_ERROR_CODE if is_approval_required else ACCESS_DENIED_ERROR_CODE,
            message=(
                "Human approval required by Agent RAC"
                if is_approval_required
                else "Access denied by Agent RAC"
            ),
            data=err_data,
        )

    def _evaluate_resources_read(
        self,
        msg: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Evaluate ``resources/read`` policy. Returns JSON-RPC error dict to block, or None to forward."""
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        uri = str(params.get("uri", "")).strip()
        meta = self._extract_meta(msg)
        obo = self._resolve_on_behalf_of(meta)

        try:
            canonical_resource = self._resource_uri_mapper(uri)
        except ValueError as exc:
            return _jsonrpc_error(
                msg.get("id"),
                code=ACCESS_DENIED_ERROR_CODE,
                message="Access denied by Agent RAC",
                data={
                    "agent": self.agent_id,
                    "action": "read",
                    "resource": uri,
                    "reason": str(exc),
                },
            )

        # 1. Optional Scoped Capability Token verification
        token_error = self._verify_token_if_needed(
            meta,
            action="read",
            expected_resource=canonical_resource,
            kwargs={"uri": uri},
            on_behalf_of=obo,
        )
        if token_error is not None:
            event = McpProxyEvent(
                method="resources/read",
                agent_id=self.agent_id,
                server_name=self.server_name,
                mode=self.mode,
                outcome="token_invalid" if self.mode == "enforce" else "shadow_deny",
                allowed=False,
                action="read",
                resource=canonical_resource,
                uri=uri,
                on_behalf_of=obo,
                reason=token_error,
            )
            self._emit_event(event)
            if self.mode == "enforce":
                return _jsonrpc_error(
                    msg.get("id"),
                    code=ACCESS_DENIED_ERROR_CODE,
                    message="Access denied by Agent RAC",
                    data={
                        "agent": self.agent_id,
                        "action": "read",
                        "resource": canonical_resource,
                        "reason": token_error,
                    },
                )
            return None

        # 2. Policy graph evaluation
        if self._can_act("read", canonical_resource, on_behalf_of=obo):
            self._emit_event(
                McpProxyEvent(
                    method="resources/read",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode=self.mode,
                    outcome="allow",
                    allowed=True,
                    action="read",
                    resource=canonical_resource,
                    uri=uri,
                    on_behalf_of=obo,
                )
            )
            return None

        proposed_id = self._maybe_propose_grant(
            "read",
            canonical_resource,
            evidence=f"mcp:resources/read:{uri}",
            reasoning=(
                f"Auto-proposed by MCP policy proxy for resources/read '{uri}' "
                f"on server '{self.server_name}'"
            ),
        )
        reason = f"Agent {self.agent_id!r} denied 'read' on {canonical_resource!r} (uri={uri!r})"
        event = McpProxyEvent(
            method="resources/read",
            agent_id=self.agent_id,
            server_name=self.server_name,
            mode=self.mode,
            outcome="shadow_deny" if self.mode == "shadow" else "deny",
            allowed=False,
            action="read",
            resource=canonical_resource,
            uri=uri,
            on_behalf_of=obo,
            proposed_grant_id=proposed_id,
            reason=reason,
        )
        self._emit_event(event)
        logger.warning("RAC MCP %s: %s", event.outcome, reason)

        if self.mode == "shadow":
            return None

        err_data: dict[str, Any] = {
            "agent": self.agent_id,
            "action": "read",
            "resource": canonical_resource,
        }
        if proposed_id is not None:
            err_data["proposed_grant_id"] = proposed_id
        return _jsonrpc_error(
            msg.get("id"),
            code=ACCESS_DENIED_ERROR_CODE,
            message="Access denied by Agent RAC",
            data=err_data,
        )

    def _filter_resources_list_response(
        self,
        response: dict[str, Any] | None,
        *,
        on_behalf_of: str | None,
    ) -> dict[str, Any] | None:
        """Filter ``resources/list`` results to only resources the agent may ``read`` (A10)."""
        if not isinstance(response, dict):
            return response
        result = response.get("result")
        if not isinstance(result, dict):
            return response
        resources = result.get("resources")
        if not isinstance(resources, list):
            return response

        allowed: list[Any] = []
        hidden: list[str] = []
        for item in resources:
            if not isinstance(item, dict) or not isinstance(item.get("uri"), str):
                continue
            uri = item["uri"]
            try:
                canonical = self._resource_uri_mapper(uri)
            except ValueError:
                hidden.append(uri)
                continue
            if self._can_act("read", canonical, on_behalf_of=on_behalf_of):
                allowed.append(item)
            else:
                hidden.append(uri)

        if self.mode == "shadow":
            return response
        new_result = dict(result)
        new_result["resources"] = allowed
        new_response = dict(response)
        new_response["result"] = new_result
        return new_response

    def _can_read_prompt(self, prompt_name: str, *, on_behalf_of: str | None) -> bool:
        prompt_res = f"mcp/{self.server_name}/prompt/{prompt_name}"
        short_prompt = f"mcp/prompt/{prompt_name}"
        return self._can_act("read", prompt_res, on_behalf_of=on_behalf_of) or self._can_act(
            "read", short_prompt, on_behalf_of=on_behalf_of
        )

    def _filter_prompts_list_response(
        self,
        response: dict[str, Any] | None,
        *,
        on_behalf_of: str | None,
    ) -> dict[str, Any] | None:
        """Filter ``prompts/list`` results to only prompts the agent may ``read`` (A10)."""
        if not isinstance(response, dict):
            return response
        result = response.get("result")
        if not isinstance(result, dict):
            return response
        prompts = result.get("prompts")
        if not isinstance(prompts, list):
            return response

        allowed: list[Any] = []
        for item in prompts:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            if self._can_read_prompt(item["name"], on_behalf_of=on_behalf_of):
                allowed.append(item)

        if self.mode == "shadow":
            return response
        new_result = dict(result)
        new_result["prompts"] = allowed
        new_response = dict(response)
        new_response["result"] = new_result
        return new_response

    def _evaluate_prompts_get(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Evaluate ``prompts/get`` policy (A10)."""
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        prompt_name = str(params.get("name", "")).strip()
        meta = self._extract_meta(msg)
        obo = self._resolve_on_behalf_of(meta)
        prompt_res = f"mcp/{self.server_name}/prompt/{prompt_name}"

        if not prompt_name:
            return _jsonrpc_error(
                msg.get("id"),
                code=ACCESS_DENIED_ERROR_CODE,
                message="Access denied by Agent RAC",
                data={
                    "agent": self.agent_id,
                    "action": "read",
                    "resource": prompt_res,
                    "reason": "Missing prompt name in prompts/get params",
                },
            )

        if self._can_read_prompt(prompt_name, on_behalf_of=obo):
            self._emit_event(
                McpProxyEvent(
                    method="prompts/get",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode=self.mode,
                    outcome="allow",
                    allowed=True,
                    action="read",
                    resource=prompt_res,
                    on_behalf_of=obo,
                )
            )
            return None

        reason = f"Agent {self.agent_id!r} denied 'read' on {prompt_res!r}"
        self._emit_event(
            McpProxyEvent(
                method="prompts/get",
                agent_id=self.agent_id,
                server_name=self.server_name,
                mode=self.mode,
                outcome="shadow_deny" if self.mode == "shadow" else "deny",
                allowed=False,
                action="read",
                resource=prompt_res,
                on_behalf_of=obo,
                reason=reason,
            )
        )
        if self.mode == "shadow":
            return None
        return _jsonrpc_error(
            msg.get("id"),
            code=ACCESS_DENIED_ERROR_CODE,
            message="Access denied by Agent RAC",
            data={
                "agent": self.agent_id,
                "action": "read",
                "resource": prompt_res,
                "reason": reason,
            },
        )

    def _validate_method(self, msg: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
        """Validate canonical MCP JSON-RPC method name (A9)."""
        raw_method = msg.get("method")
        if not isinstance(raw_method, str) or not raw_method:
            return None, _jsonrpc_error(
                msg.get("id"),
                code=INVALID_REQUEST_ERROR_CODE,
                message="Invalid Request: missing or non-string method",
            )
        canonical = raw_method.strip().lower()
        if raw_method != canonical and raw_method not in _CAMELCASE_ALLOWED_METHODS:
            return None, _jsonrpc_error(
                msg.get("id"),
                code=ACCESS_DENIED_ERROR_CODE,
                message="Access denied by Agent RAC",
                data={
                    "agent": self.agent_id,
                    "reason": f"Non-canonical MCP method name rejected: {raw_method!r}",
                },
            )
        return canonical, None

    def _deny_unknown_method(self, msg: dict[str, Any], method: str) -> dict[str, Any] | None:
        reason = f"Unrecognized or disallowed MCP method {method!r} denied by default"
        self._emit_event(
            McpProxyEvent(
                method=method,
                agent_id=self.agent_id,
                server_name=self.server_name,
                mode=self.mode,
                outcome="shadow_deny" if self.mode == "shadow" else "deny",
                allowed=False,
                reason=reason,
            )
        )
        if self.mode == "shadow":
            return None
        return _jsonrpc_error(
            msg.get("id"),
            code=ACCESS_DENIED_ERROR_CODE,
            message="Access denied by Agent RAC",
            data={"agent": self.agent_id, "method": method, "reason": reason},
        )

    # ── Public JSON-RPC Interception API ───────────────────────────────────

    def handle_message(
        self, msg: dict[str, Any] | list[Any]
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Intercept and enforce policy on a single or batch MCP JSON-RPC 2.0 message synchronously."""
        if isinstance(msg, list):
            if not msg:
                return _jsonrpc_error(
                    None,
                    code=INVALID_REQUEST_ERROR_CODE,
                    message="Invalid Request: empty JSON-RPC batch",
                )
            responses: list[dict[str, Any]] = []
            for item in msg:
                res = self.handle_message(item)
                if isinstance(res, dict):
                    responses.append(res)
            return responses if responses else None

        if not isinstance(msg, dict):
            return _jsonrpc_error(
                None,
                code=INVALID_REQUEST_ERROR_CODE,
                message="Invalid Request: JSON-RPC message must be an object",
            )

        method, err = self._validate_method(msg)
        if err is not None:
            return err
        assert method is not None

        if method == "tools/list":
            obo = self._resolve_on_behalf_of(self._extract_meta(msg))
            upstream = self._transport.send(msg)
            return self._filter_tools_list_response(upstream, on_behalf_of=obo)

        if method == "tools/call":
            blocked = self._evaluate_tools_call(msg)
            if blocked is not None:
                return blocked
            return self._transport.send(msg)

        if method == "resources/read":
            blocked = self._evaluate_resources_read(msg)
            if blocked is not None:
                return blocked
            return self._transport.send(msg)

        if method == "resources/list":
            obo = self._resolve_on_behalf_of(self._extract_meta(msg))
            upstream = self._transport.send(msg)
            return self._filter_resources_list_response(upstream, on_behalf_of=obo)

        if method == "prompts/list":
            obo = self._resolve_on_behalf_of(self._extract_meta(msg))
            upstream = self._transport.send(msg)
            return self._filter_prompts_list_response(upstream, on_behalf_of=obo)

        if method == "prompts/get":
            blocked = self._evaluate_prompts_get(msg)
            if blocked is not None:
                return blocked
            return self._transport.send(msg)

        if method in self._passthrough_methods:
            return self._transport.send(msg)

        blocked = self._deny_unknown_method(msg, method)
        if blocked is not None:
            return blocked
        return self._transport.send(msg)

    async def handle_message_async(
        self, msg: dict[str, Any] | list[Any]
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Intercept and enforce policy on a single or batch MCP JSON-RPC 2.0 message asynchronously."""
        if isinstance(msg, list):
            if not msg:
                return _jsonrpc_error(
                    None,
                    code=INVALID_REQUEST_ERROR_CODE,
                    message="Invalid Request: empty JSON-RPC batch",
                )
            responses: list[dict[str, Any]] = []
            for item in msg:
                res = await self.handle_message_async(item)
                if isinstance(res, dict):
                    responses.append(res)
            return responses if responses else None

        if not isinstance(msg, dict):
            return _jsonrpc_error(
                None,
                code=INVALID_REQUEST_ERROR_CODE,
                message="Invalid Request: JSON-RPC message must be an object",
            )

        method, err = self._validate_method(msg)
        if err is not None:
            return err
        assert method is not None

        if method == "tools/list":
            obo = self._resolve_on_behalf_of(self._extract_meta(msg))
            upstream = await self._transport.send_async(msg)
            return self._filter_tools_list_response(upstream, on_behalf_of=obo)

        if method == "tools/call":
            blocked = self._evaluate_tools_call(msg)
            if blocked is not None:
                return blocked
            return await self._transport.send_async(msg)

        if method == "resources/read":
            blocked = self._evaluate_resources_read(msg)
            if blocked is not None:
                return blocked
            return await self._transport.send_async(msg)

        if method == "resources/list":
            obo = self._resolve_on_behalf_of(self._extract_meta(msg))
            upstream = await self._transport.send_async(msg)
            return self._filter_resources_list_response(upstream, on_behalf_of=obo)

        if method == "prompts/list":
            obo = self._resolve_on_behalf_of(self._extract_meta(msg))
            upstream = await self._transport.send_async(msg)
            return self._filter_prompts_list_response(upstream, on_behalf_of=obo)

        if method == "prompts/get":
            blocked = self._evaluate_prompts_get(msg)
            if blocked is not None:
                return blocked
            return await self._transport.send_async(msg)

        if method in self._passthrough_methods:
            return await self._transport.send_async(msg)

        blocked = self._deny_unknown_method(msg, method)
        if blocked is not None:
            return blocked
        return await self._transport.send_async(msg)

    def run_stdio(
        self,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Run a newline-delimited JSON-RPC 2.0 stdio proxy loop until EOF."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout

        for raw_line in in_stream:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err = _jsonrpc_error(
                    None,
                    code=PARSE_ERROR_CODE,
                    message=f"Parse error: {exc}",
                )
                out_stream.write(json.dumps(err, separators=(",", ":")) + "\n")
                out_stream.flush()
                continue

            response = self.handle_message(msg)
            if response is not None:
                out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
                out_stream.flush()

    def close(self) -> None:
        self._transport.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        if hasattr(self._transport, "aclose"):
            await self._transport.aclose()  # type: ignore[attr-defined]
        else:
            self.close()


__all__ = [
    "ACCESS_DENIED_ERROR_CODE",
    "APPROVAL_REQUIRED_ERROR_CODE",
    "HttpMcpTransport",
    "InMemoryMcpTransport",
    "McpPolicyProxy",
    "McpProxyEvent",
    "McpTransport",
    "ProxyMode",
    "ProxyOutcome",
    "ResourceUriMapper",
    "StdioMcpTransport",
    "ToolResourceMapper",
    "derive_argument_resources",
    "map_resource_uri",
]
