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
import contextvars
import inspect
import json
import logging
import queue
import re
import subprocess
import sys
import threading
import time
import unicodedata
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, Self, TextIO, runtime_checkable

import httpx
from pydantic import BaseModel, Field

from . import decision_log as _dl
from .decision_log import DecisionLogUnavailableError, ProposalRecord
from .grants import PROPOSAL_ONBOARDING_RUN_REQUIRED as ONBOARDING_RUN_REQUIRED
from .grants import ProposalRefusedError
from .guard import (
    extract_file_resource,
    extract_http_resource,
    parse_sql_resources,
)
from .netsafety import (
    NETWORK_SCHEMES,
    file_uri_to_path,
    is_unc_or_device_path,
    looks_like_network_uri,
    parse_http_url,
)
from .paths import OUTSIDE_PREFIX, canonical_code_path, workspace_root
from .tokens import CapabilityTokenError, TokenReplayCache, verify_capability_token
from .vocabulary import normalize_action

logger = logging.getLogger(__name__)

# Decision records seen while handling the current message: (decision, decision_id).
_DECISIONS: contextvars.ContextVar[list[tuple[str, str]] | None] = contextvars.ContextVar(
    "agent_rac_proxy_decisions", default=None
)

ACCESS_DENIED_ERROR_CODE = -32003
APPROVAL_REQUIRED_ERROR_CODE = -32004
INVALID_REQUEST_ERROR_CODE = -32600
INTERNAL_ERROR_CODE = -32603
PARSE_ERROR_CODE = -32700

# B21: maximum JSON nesting depth accepted from clients or upstream servers.
MAX_JSON_DEPTH = 64
# B21: maximum upstream HTTP response body size (bytes).
MAX_HTTP_RESPONSE_BYTES = 32 * 1024 * 1024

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
    decision_id: str | None = None


# ── Input hygiene helpers (E4, B21) ────────────────────────────────────────


def _has_unsafe_chars(value: str) -> bool:
    """Return True if *value* contains C0/C1 controls, DEL, lone surrogates, or bidi overrides."""
    for ch in value:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o <= 0x9F:
            return True
        if 0xD800 <= o <= 0xDFFF:
            return True
        if 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069:
            return True
    return False


def _json_value_exceeds_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Iteratively check whether a decoded JSON value nests deeper than *max_depth*."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            children: Any = cur.values()
        elif isinstance(cur, (list, tuple)):
            children = cur
        else:
            continue
        if depth > max_depth:
            return True
        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth + 1))
    return False


def _json_text_exceeds_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Scan raw JSON text (without parsing) and report nesting deeper than *max_depth*."""
    if text.count("[") + text.count("{") <= max_depth:
        return False
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "]}":
            depth -= 1
    return False


def _loads_bounded(text: str) -> Any:
    """``json.loads`` with a nesting-depth limit (raises ``ValueError`` when exceeded)."""
    if _json_text_exceeds_depth(text):
        msg = f"JSON nesting exceeds maximum depth ({MAX_JSON_DEPTH})"
        raise ValueError(msg)
    try:
        return json.loads(text)
    except RecursionError as exc:
        msg = f"JSON nesting exceeds maximum depth ({MAX_JSON_DEPTH})"
        raise ValueError(msg) from exc


def _combine_alternative_decisions(decisions: Sequence[str]) -> str:
    """Combine decisions for alternative names of the SAME target (E1).

    Most restrictive matching grant wins: any ``approval_required`` beats any ``allow``;
    ``deny`` here only means "no candidate grant matched", so it is the fallback.
    Unknown decision strings fail closed.
    """
    if any(d not in ("allow", "approval_required", "deny") for d in decisions):
        return "deny"
    if "approval_required" in decisions:
        return "approval_required"
    if "allow" in decisions:
        return "allow"
    return "deny"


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
        if timeout is not None and timeout <= 0:
            msg = "timeout must be positive or None"
            raise ValueError(msg)
        self._timeout = timeout
        self._process: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_tail: deque[str] = deque(maxlen=50)

    @staticmethod
    def _pump_stdout(stream: TextIO, out: queue.Queue[str | None]) -> None:
        try:
            for line in stream:
                out.put(line)
        except (OSError, ValueError):
            pass
        finally:
            out.put(None)

    @staticmethod
    def _pump_stderr(stream: TextIO, tail: deque[str]) -> None:
        # Drain stderr continuously so a chatty upstream can never block on a full pipe.
        try:
            for line in stream:
                tail.append(line[:2000])
        except (OSError, ValueError):
            pass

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
                errors="replace",
                bufsize=1,
            )
            self._lines = queue.Queue()
            self._stderr_tail = deque(maxlen=50)
            assert self._process.stdout is not None and self._process.stderr is not None
            threading.Thread(
                target=self._pump_stdout,
                args=(self._process.stdout, self._lines),
                daemon=True,
            ).start()
            threading.Thread(
                target=self._pump_stderr,
                args=(self._process.stderr, self._stderr_tail),
                daemon=True,
            ).start()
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
            lines = self._lines
            deadline = None if self._timeout is None else time.monotonic() + self._timeout
            while True:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    msg = f"Upstream MCP stdio server did not respond within {self._timeout}s"
                    raise TimeoutError(msg)
                try:
                    line = lines.get(timeout=remaining)
                except queue.Empty:
                    msg = f"Upstream MCP stdio server did not respond within {self._timeout}s"
                    raise TimeoutError(msg) from None
                if line is None:
                    lines.put(None)  # keep EOF visible to later callers
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
                    stderr_text = "".join(self._stderr_tail).strip()[-2000:]
                    msg = (
                        f"Upstream MCP stdio process exited before responding "
                        f"(returncode={proc.poll()}, stderr={stderr_text!r})"
                    )
                    raise RuntimeError(msg)
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed = _loads_bounded(stripped)
                except ValueError:
                    logger.warning("Ignoring unparseable or too deeply nested upstream MCP line")
                    continue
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
        # B21: reject non-ASCII / control characters in header names or values (e.g. a bearer
        # token) with a clear ValueError instead of a UnicodeEncodeError at request time.
        for h_name, h_val in self._headers.items():
            if (
                not isinstance(h_name, str)
                or not isinstance(h_val, str)
                or not h_name.isascii()
                or not h_val.isascii()
                or _has_unsafe_chars(h_name)
                or _has_unsafe_chars(h_val)
            ):
                msg = f"HTTP header {h_name!r} must be a printable ASCII string"
                raise ValueError(msg)
        if timeout is None or timeout <= 0:
            msg = "timeout must be a positive number of seconds"
            raise ValueError(msg)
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
    def _decode_body(response: httpx.Response, body: bytes) -> dict[str, Any] | None:
        response.raise_for_status()
        if response.status_code in (202, 204) or not body.strip():
            return None
        content_type = response.headers.get("content-type", "").lower()
        text = body.decode("utf-8", errors="replace")
        if "text/event-stream" in content_type:
            if _json_text_exceeds_depth(text):
                msg = f"Upstream response exceeds maximum JSON depth ({MAX_JSON_DEPTH})"
                raise ValueError(msg)
            return _parse_sse_jsonrpc(text)
        return _loads_bounded(text)

    def _timeout_error(self) -> TimeoutError:
        return TimeoutError(f"Upstream MCP HTTP server did not respond within {self._timeout}s")

    @staticmethod
    def _append_chunk(buf: bytearray, chunk: bytes) -> None:
        buf.extend(chunk)
        if len(buf) > MAX_HTTP_RESPONSE_BYTES:
            msg = f"Upstream response exceeds {MAX_HTTP_RESPONSE_BYTES} bytes"
            raise ValueError(msg)

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        # B21: the configured timeout bounds the WHOLE exchange (not only each socket read),
        # so a slow-drip upstream cannot hold the proxy indefinitely.
        deadline = time.monotonic() + self._timeout
        body = bytearray()
        try:
            with self._get_client().stream(
                "POST",
                self.url,
                json=message,
                headers=self._headers,
                timeout=self._timeout,
            ) as resp:
                for chunk in resp.iter_bytes():
                    self._append_chunk(body, chunk)
                    if time.monotonic() > deadline:
                        raise self._timeout_error()
        except httpx.TimeoutException as exc:
            raise self._timeout_error() from exc
        if time.monotonic() > deadline:
            raise self._timeout_error()
        if "id" not in message and resp.status_code in (202, 204):
            return None
        return self._decode_body(resp, bytes(body))

    async def _send_async_unbounded(self, message: dict[str, Any]) -> dict[str, Any] | None:
        body = bytearray()
        async with self._get_async_client().stream(
            "POST",
            self.url,
            json=message,
            headers=self._headers,
            timeout=self._timeout,
        ) as resp:
            async for chunk in resp.aiter_bytes():
                self._append_chunk(body, chunk)
        if "id" not in message and resp.status_code in (202, 204):
            return None
        return self._decode_body(resp, bytes(body))

    async def send_async(self, message: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return await asyncio.wait_for(
                self._send_async_unbounded(message), timeout=self._timeout
            )
        except (TimeoutError, httpx.TimeoutException) as exc:
            raise self._timeout_error() from exc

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
        try:
            normalized = canonical_code_path(raw_path)
        except ValueError:
            msg = f"Invalid file URI: {uri!r}"
            raise ValueError(msg) from None
        return f"code/{normalized}"

    if scheme in ("http", "https"):
        _scheme, host, _port = parse_http_url(cleaned, allow_scheme_less=False)
        return f"api/{host}"

    if scheme in NETWORK_SCHEMES:
        msg = f"Unsupported network URI scheme (fail-closed): {uri!r}"
        raise ValueError(msg)

    return f"doc/{cleaned}"


def _infer_file_action(tool_name: str, arguments: dict[str, Any]) -> str:
    from .argument_rules import infer_file_action

    return infer_file_action(tool_name, arguments)


def _collect_http_method_actions(obj: Any, *, depth: int = 0) -> list[str]:
    """Recursively find ``method`` / ``http_method`` values and map them to action tiers."""
    if depth > 6:
        return []
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in {"method", "http_method"} and isinstance(v, str):
                m = v.strip().upper()
                if m in _HTTP_METHOD_TO_ACTION:
                    out.append(_HTTP_METHOD_TO_ACTION[m])
                elif m:
                    out.append("write")  # unknown HTTP verb -> fail conservatively
            elif isinstance(v, (dict, list)):
                out.extend(_collect_http_method_actions(v, depth=depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                out.extend(_collect_http_method_actions(item, depth=depth + 1))
    return out


def _infer_http_action(tool_name: str, arguments: dict[str, Any]) -> str:
    """Infer required HTTP action monotonically (M-5: never downgrade a mutating tool name)."""
    lower_name = tool_name.lower()
    name_floor: str | None = None
    if any(tok in lower_name for tok in ("delete", "remove")):
        name_floor = "delete"
    elif any(tok in lower_name for tok in ("post", "put", "patch", "write", "create", "update")):
        name_floor = "write"
    elif any(tok in lower_name for tok in ("get", "fetch", "read", "list", "search")):
        name_floor = "read"

    from .argument_rules import has_request_body, mutating_http_actions

    explicit = _collect_http_method_actions(arguments)
    # A mutating verb counts under any argument name (``verb``, ``requestMethod``, a method
    # override header). A body with no stated method is sent as a write.
    arg_actions = explicit + mutating_http_actions(arguments)
    if not arg_actions and has_request_body(arguments):
        arg_actions = ["write"]
    arg_max: str | None = None
    if arg_actions:
        arg_max = max(arg_actions, key=lambda a: normalize_action(a).rank)

    # Mutating tool names impose a hard floor that untrusted arguments can only raise, never lower.
    if name_floor in ("write", "delete"):
        if arg_max is not None and normalize_action(arg_max).rank > normalize_action(name_floor).rank:
            return arg_max
        return name_floor
    if arg_max is not None:
        return arg_max
    return name_floor or "execute"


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


def derive_argument_resources(
    tool_name: str,
    arguments: dict[str, Any],
) -> list[tuple[str, str]]:
    """Deterministically derive ALL ``(action, resource)`` checks from MCP tool arguments (B4, B6, B8).

    Walks nested dicts and lists recursively with case-insensitive keys and checks ALL
    recognized SQL, URL/URI, and file path arguments.
    """
    from .argument_rules import classify_arguments

    derived: list[tuple[str, str]] = []
    if not isinstance(arguments, dict):
        return derived

    sql_tool = _is_sql_tool(tool_name)
    file_action = _infer_file_action(tool_name, arguments)
    http_action = _infer_http_action(tool_name, arguments)

    for kind, value in classify_arguments(arguments, sql_tool=sql_tool):
        if kind == "sql":
            derived.extend(parse_sql_resources(value))
        elif value.lower().startswith("file:"):
            derived.append((file_action, map_resource_uri(value)))
        elif kind == "file":
            derived.append(extract_file_resource("path", action=file_action)((), {"path": value}))
        elif kind == "url":
            # Strict parse (E13): backslash, userinfo, bad schemes, internal hosts fail closed
            derived.append(extract_http_resource("url", action=http_action)((), {"url": value}))
        elif looks_like_network_uri(value):
            # http(s), //host, UNC and other network schemes: strict parse, fail closed
            if is_unc_or_device_path(value):
                msg = f"UNC / network-path URI not allowed (fail-closed): {value!r}"
                raise ValueError(msg)
            derived.append(extract_http_resource("url", action=http_action)((), {"url": value}))

    return derived


def _sql_arguments(tool_name: str, arguments: dict[str, Any]) -> list[str]:
    """The SQL strings among *arguments*, found the same way as derive_argument_resources."""
    from .argument_rules import classify_arguments

    if not isinstance(arguments, dict):
        return []
    return [
        value
        for kind, value in classify_arguments(arguments, sql_tool=_is_sql_tool(tool_name))
        if kind == "sql"
    ]


def _norm_action_str(action: str) -> str:
    try:
        return normalize_action(action).value
    except ValueError:
        return action.strip().lower()


def _absolute_code_path(resource: str) -> str:
    """Absolute path of a ``code/`` resource, inside or outside the workspace."""
    rest = resource.removeprefix("code/")
    if rest.startswith(OUTSIDE_PREFIX):
        return "/" + rest.removeprefix(OUTSIDE_PREFIX)
    return f"{workspace_root().rstrip('/')}/{rest}"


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
        run_id: str | None = None,
        tool_result_allowlists: Mapping[str, Sequence[str]] | None = None,
        tool_result_extractors: Mapping[str, Callable[[Any], Mapping[str, Any]]] | None = None,
        tool_contracts: Mapping[str, Any] | None = None,
        require_tool_contracts: bool = False,
        require_on_behalf_of: bool = False,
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
        self._run_id = run_id
        from .tool_contracts import coerce_tool_contracts

        self._tool_contracts = coerce_tool_contracts(tool_contracts)
        self._require_tool_contracts = require_tool_contracts
        self._require_on_behalf_of = require_on_behalf_of
        self._tool_result_allowlists: dict[str, list[str]] = {
            k: list(v) for k, v in (tool_result_allowlists or {}).items()
        }
        self._tool_result_extractors: dict[str, Callable[[Any], Mapping[str, Any]]] = dict(
            tool_result_extractors or {}
        )
        self._max_auto_proposals = 50
        self._auto_proposed_count = 0

        self.observed_calls: list[McpProxyEvent] = []
        self.shadow_denials: list[McpProxyEvent] = []

    # ── Internal Policy Helpers ────────────────────────────────────────────

    def _active_run_id(self) -> str | None:
        from .activity import current_run_id

        return self._run_id if self._run_id is not None else current_run_id()

    def _record_run_step(
        self,
        *,
        action: str,
        resource: str,
        outcome: Literal["success", "error", "denied", "approval_required"],
        decision_id: str | None = None,
        result_fields: Mapping[str, str] | None = None,
        arguments: Mapping[str, Any] | None = None,
    ) -> None:
        run_id = self._active_run_id()
        if not run_id:
            return
        activity = getattr(self._graph, "activity", None)
        if activity is None or activity.get_run(run_id) is None:
            return
        from .activity import current_step_id

        activity.record_step(
            run_id,
            agent_id=_normalize_subject(self.agent_id),
            action=action,
            resource=resource,
            outcome=outcome,
            decision_id=decision_id,
            parent_step_id=current_step_id(),
            result_fields=result_fields,
            arguments=arguments,
        )
        if outcome == "approval_required":
            activity.set_run_status(run_id, "awaiting_approval")

    @staticmethod
    def _extract_mcp_result_payload(response: Any) -> Any:
        if not isinstance(response, dict):
            return response
        res = response.get("result")
        if not isinstance(res, dict):
            return res
        if isinstance(res.get("structuredContent"), Mapping):
            return res["structuredContent"]
        content = res.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                    try:
                        parsed = json.loads(block["text"])
                        if isinstance(parsed, Mapping):
                            return parsed
                    except ValueError:
                        pass
        return res

    def _record_tools_call_result(
        self,
        msg: dict[str, Any],
        response: Any,
        *,
        failed: bool = False,
    ) -> None:
        if not self._active_run_id():
            return
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        primary_resource = f"mcp/{self.server_name}/{tool_name}"

        is_err = failed or (
            isinstance(response, dict)
            and (
                "error" in response
                or (isinstance(response.get("result"), dict) and bool(response["result"].get("isError")))
            )
        )
        outcome: Literal["success", "error"] = "error" if is_err else "success"

        fields: dict[str, str] = {}
        if outcome == "success":
            allowlist = self._tool_result_allowlists.get(tool_name) or self._tool_result_allowlists.get(
                primary_resource
            )
            extractor = self._tool_result_extractors.get(tool_name) or self._tool_result_extractors.get(
                primary_resource
            )
            if allowlist or extractor:
                from .activity import extract_result_fields

                payload = self._extract_mcp_result_payload(response)
                fields = extract_result_fields(payload, allowlist=allowlist, extractor=extractor)

        decision_id = self._deciding_id("allow")
        self._record_run_step(
            action="execute",
            resource=primary_resource,
            outcome=outcome,
            decision_id=decision_id,
            result_fields=fields,
        )
        if self._check_derived_resources and self._tool_resource_mapper is None:
            try:
                derived_pairs = derive_argument_resources(tool_name, arguments)
            except (ValueError, TypeError, RecursionError):
                derived_pairs = []
            for req_action, req_resource in derived_pairs:
                self._record_run_step(
                    action=_norm_action_str(req_action),
                    resource=req_resource,
                    outcome=outcome,
                    decision_id=decision_id,
                    result_fields=fields,
                )

    def _emit_event(self, event: McpProxyEvent) -> None:
        self.observed_calls.append(event)
        if event.mode == "shadow" and not event.allowed:
            self.shadow_denials.append(event)
        if self._audit_hook is not None:
            self._audit_hook(event)

    @staticmethod
    def _unsafe_policy_input(*values: str | None) -> bool:
        """E4: any non-string, control-char, DEL, lone-surrogate or bidi input is denied."""
        for v in values:
            if v is None:
                continue
            if not isinstance(v, str) or _has_unsafe_chars(v):
                return True
        return False

    def _can_act(
        self,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> bool:
        return (
            self._evaluate_access(
                action, resource, on_behalf_of=on_behalf_of, arguments=arguments
            )
            == "allow"
        )

    def _raw_can_act(
        self,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        run_id: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> bool:
        if hasattr(self._graph, "can_act"):
            kw = self._filter_graph_kwargs(
                self._graph.can_act,
                {"on_behalf_of": on_behalf_of, "run_id": run_id, "arguments": arguments},
            )
            return bool(self._graph.can_act(self.agent_id, action, resource, **kw))
        if hasattr(self._graph, "can"):
            return bool(self._graph.can(self.agent_id, action, resource))
        msg = "graph must implement can_act() or can()"
        raise TypeError(msg)

    @staticmethod
    def _filter_graph_kwargs(fn: Any, kw: dict[str, Any]) -> dict[str, Any]:
        filtered = {k: v for k, v in kw.items() if k == "on_behalf_of" or v is not None}
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return filtered
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
            return filtered
        return {k: v for k, v in filtered.items() if k in sig.parameters}

    def _evaluate_access(
        self,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> str:
        """Return ``'allow'``, ``'approval_required'`` or ``'deny'`` (fail closed on any error)."""
        if not any(hasattr(self._graph, m) for m in ("evaluate_access", "can_act", "can")):
            msg = "graph must implement can_act() or can()"
            raise TypeError(msg)
        if self._unsafe_policy_input(action, resource, on_behalf_of):
            return "deny"
        eff_run_id = self._active_run_id()
        raw_kw = {
            "on_behalf_of": on_behalf_of,
            "run_id": eff_run_id,
            "arguments": arguments,
        }
        try:
            if hasattr(self._graph, "explain_access"):
                kw = self._filter_graph_kwargs(self._graph.explain_access, raw_kw)
                record = self._graph.explain_access(self.agent_id, action, resource, **kw)
                decision = str(record.decision)
                collected = _DECISIONS.get()
                if collected is not None and decision in ("allow", "approval_required", "deny"):
                    collected.append((decision, str(record.decision_id)))
            elif hasattr(self._graph, "evaluate_access"):
                kw = self._filter_graph_kwargs(self._graph.evaluate_access, raw_kw)
                decision = str(self._graph.evaluate_access(self.agent_id, action, resource, **kw))
            else:
                decision = (
                    "allow"
                    if self._raw_can_act(
                        action,
                        resource,
                        on_behalf_of=on_behalf_of,
                        run_id=eff_run_id,
                        arguments=arguments,
                    )
                    else "deny"
                )
        except DecisionLogUnavailableError:
            raise
        except Exception:
            logger.warning(
                "RAC MCP policy evaluation failed for %r on %r; denying (fail-closed)",
                action,
                resource,
                exc_info=True,
            )
            return "deny"
        if decision not in ("allow", "approval_required", "deny"):
            return "deny"
        return decision

    def _can_execute_tool(
        self,
        tool_name: str,
        *,
        on_behalf_of: str | None = None,
    ) -> bool:
        """Check whether the agent holds an active approved grant for an MCP tool.

        Matches ``mcp/{server_name}/{tool_name}`` (including ``mcp/{server_name}/*``
        and ``mcp/*`` via ``GrantStore`` wildcard matching), ``mcp/{tool_name}``, or
        any per-operation grant ``mcp/{server_name}/{tool_name}/{read|create|update|delete}``
        so operation-scoped tools remain visible in ``tools/list``.
        """
        decision = self._evaluate_tool_access(tool_name, on_behalf_of=on_behalf_of)
        if decision == "allow":
            return True
        if decision == "approval_required":
            # E1: a tool-level Review grant hides the tool. The per-operation lookup below
            # must not let a broader standing grant (``mcp/*``) make it visible again.
            return False
        from .mcp_operations import ALL_OPERATIONS

        if not isinstance(tool_name, str) or not tool_name.strip() or _has_unsafe_chars(tool_name):
            return False
        for op in ALL_OPERATIONS:
            res = f"mcp/{self.server_name}/{tool_name}/{op}"
            if self._evaluate_access("execute", res, on_behalf_of=on_behalf_of) in (
                "allow",
                "approval_required",
            ):
                return True
        return False

    def _evaluate_tool_operation_access(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        on_behalf_of: str | None = None,
    ) -> tuple[str, str]:
        """Evaluate per-operation grants ``mcp/{server}/{tool}/{op}`` (fail-closed).

        Returns ``(decision, checked_resource)``.
        """
        from .argument_rules import named_operations
        from .mcp_operations import extract_call_operations

        found, ambiguous = extract_call_operations(tool_name, arguments)
        if ambiguous or not found:
            return "deny", f"mcp/{self.server_name}/{tool_name}"
        # A second operation named deeper in the arguments needs its own permission too.
        ops = [*found, *sorted(named_operations(arguments) - set(found))]
        worst = "allow"
        worst_res = f"mcp/{self.server_name}/{tool_name}/{ops[0]}"
        for op in ops:
            res = f"mcp/{self.server_name}/{tool_name}/{op}"
            dec = self._evaluate_access(
                "execute", res, on_behalf_of=on_behalf_of, arguments=arguments
            )
            if dec == "deny":
                return "deny", res
            if dec == "approval_required":
                worst = "approval_required"
                worst_res = res
        return worst, worst_res

    def _review_grant_resources(self, on_behalf_of: str | None) -> list[str] | None:
        """Resources of active Review grants, or None when the graph cannot list them."""
        if not hasattr(self._graph, "list_grants"):
            return None
        subjects = [_normalize_subject(self.agent_id)]
        if on_behalf_of:
            subjects.append(on_behalf_of)
        out: list[str] = []
        for subject in subjects:
            for g in self._graph.list_grants(subject=subject, status="approved"):
                mode = getattr(g.execution_mode, "value", g.execution_mode)
                if mode == "require_human_approval":
                    out.append(str(g.resource).strip())
        return out

    def _operation_under_review(
        self, tool_name: str, arguments: dict[str, Any], *, on_behalf_of: str | None
    ) -> str | None:
        """Return the per-operation resource that needs approval for this call, if any.

        Called when a broader grant already allows the tool. If the operation cannot be
        determined, the call could be any operation, so every one of them is checked.
        """
        from .argument_rules import named_operations
        from .mcp_operations import ALL_OPERATIONS, extract_call_operations

        names = [tool_name, *self._restrictive_tool_aliases(tool_name)]
        prefixes = [p for n in names for p in (f"mcp/{self.server_name}/{n}", f"mcp/{n}")]
        review = self._review_grant_resources(on_behalf_of)
        if review is not None:
            bases = {r.removesuffix("/*").casefold() for r in review}
            prefixes = [
                p
                for p in prefixes
                if any(b == p.casefold() or b.startswith(p.casefold() + "/") for b in bases)
            ]
        found, ambiguous = extract_call_operations(tool_name, arguments)
        ops = set(ALL_OPERATIONS) if ambiguous or not found else {*found, *named_operations(arguments)}
        for prefix in prefixes:
            for op in ALL_OPERATIONS:
                if op not in ops:
                    continue
                res = f"{prefix}/{op}"
                if (
                    self._evaluate_access(
                        "execute", res, on_behalf_of=on_behalf_of, arguments=arguments
                    )
                    == "approval_required"
                ):
                    return res
        return None

    def _covers_reviewed_file(
        self,
        action: str,
        resource: str,
        arguments: dict[str, Any],
        *,
        on_behalf_of: str | None,
    ) -> bool:
        """True if a directory or glob argument reaches a file that is under Review."""
        if not resource.startswith("code/"):
            return False
        review = self._review_grant_resources(on_behalf_of) or []
        target = _absolute_code_path(resource)
        # Wildcards (``*``, ``?``, ``[a]``, ``{a,b}``, ``@(a|b)``): the fixed part before them.
        fixed = re.split(r"[*?\[{]|[!+@]\(", target, maxsplit=1)[0]
        if fixed == target:
            reach = target.rstrip("/") + "/"
        else:
            reach = fixed.rsplit("/", 1)[0] + "/"
        if not any(
            r != resource
            and r.startswith("code/")
            and _absolute_code_path(r).casefold().startswith(reach.casefold())
            for r in review
        ):
            return False
        run_id = self._active_run_id()
        activity = getattr(self._graph, "activity", None)
        if run_id is None or activity is None:
            return True
        return (
            activity.consume_one_time_approval(
                run_id,
                agent_id=_normalize_subject(self.agent_id),
                action=action,
                resource=resource,
                arguments=arguments,
            )
            is None
        )

    def _derive_call_resources(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> list[tuple[str, str]]:
        """Resources of a call: from the tool's declared contract, else from the shared rules."""
        contract = self._tool_contracts.get(tool_name)
        if contract is not None:
            return contract.derive(tool_name, arguments)
        if self._require_tool_contracts:
            msg = f"Tool {tool_name!r} has no declared contract"
            raise ValueError(msg)
        return derive_argument_resources(tool_name, arguments)

    def _check_param_constraints(
        self, checked_resource: str, arguments: dict[str, Any]
    ) -> tuple[bool, str]:
        """Enforce parameter constraints stored on matching approved Grant Nodes."""
        from .param_constraints import coerce_param_constraints, evaluate_param_constraints

        try:
            grants = self._graph.list_grants(subject=self.agent_id, status="approved")
        except Exception:  # noqa: BLE001 - fail closed if store read fails
            return False, "Could not load grants to verify parameter constraints (fail-closed)"

        matching = []
        for g in grants:
            res = g.resource or ""
            if res == checked_resource or (
                res.endswith("/*") and checked_resource.startswith(res[:-1])
            ):
                matching.append(g)

        constrained = [g for g in matching if getattr(g, "param_constraints", None)]
        if not constrained:
            return True, ""
        # If an unconstrained matching grant also exists, it allows without extra param limits.
        if len(constrained) < len(matching):
            return True, ""

        last_reason = "Parameter constraint failed"
        for g in constrained:
            pcs = coerce_param_constraints(g.param_constraints)
            ok, reason = evaluate_param_constraints(pcs, arguments)
            if ok:
                return True, ""
            if reason:
                last_reason = reason
        return False, last_reason

    def _evaluate_tool_access(
        self,
        tool_name: str,
        *,
        on_behalf_of: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> str:
        """Return ``'allow'``, ``'approval_required'``, or ``'deny'`` for an MCP tool."""
        if not isinstance(tool_name, str) or not tool_name.strip() or _has_unsafe_chars(tool_name):
            return "deny"
        server_res = f"mcp/{self.server_name}/{tool_name}"
        short_res = f"mcp/{tool_name}"
        # E1: evaluate EVERY candidate resource and combine (most restrictive wins), so a
        # standing grant on one alias (e.g. ``mcp/*``) can never override an
        # ``approval_required`` grant on another (e.g. ``mcp/github/merge_pull_request``).
        d1 = self._evaluate_access(
            "execute", server_res, on_behalf_of=on_behalf_of, arguments=arguments
        )
        d2 = self._evaluate_access(
            "execute", short_res, on_behalf_of=on_behalf_of, arguments=arguments
        )
        decision = _combine_alternative_decisions([d1, d2])
        if decision == "deny":
            return decision
        # Case / compatibility-normalised spellings of the tool name may only make the
        # decision MORE restrictive: an approval grant on ``merge_pull_request`` also covers a
        # call to ``MERGE_PULL_REQUEST`` but a standing grant on one spelling never allows another.
        for alias in self._restrictive_tool_aliases(tool_name):
            for res in (f"mcp/{self.server_name}/{alias}", f"mcp/{alias}"):
                if (
                    self._evaluate_access(
                        "execute", res, on_behalf_of=on_behalf_of, arguments=arguments
                    )
                    == "approval_required"
                ):
                    return "approval_required"
        return decision

    @staticmethod
    def _restrictive_tool_aliases(tool_name: str) -> list[str]:
        aliases: list[str] = []
        for cand in (
            tool_name.lower(),
            unicodedata.normalize("NFKC", tool_name),
            unicodedata.normalize("NFKC", tool_name).casefold(),
        ):
            if cand != tool_name and cand not in aliases and not _has_unsafe_chars(cand):
                aliases.append(cand)
        return aliases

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
        decision_id: str | None = None,
    ) -> str | None:
        """Stage a deduplicated ``status='proposed'`` Grant Node if ``auto_propose=True``.

        Every outcome, including each reason for skipping, is written to the decision log as
        a ``ProposalRecord`` linked by *decision_id*.
        """
        grant_id, status, code, detail = self._propose_grant_detail(
            action,
            resource,
            evidence=evidence,
            reasoning=reasoning,
            execution_mode=execution_mode,
            risk_level=risk_level,
            decision_id=decision_id,
        )
        self._log_proposal(
            ProposalRecord(
                decision_id=decision_id,
                agent_id=self.agent_id,
                action=action,
                resource=resource,
                status=status,  # type: ignore[arg-type]
                code=code,
                grant_id=grant_id,
                detail=detail,
            )
        )
        return grant_id

    def _log_proposal(self, record: ProposalRecord) -> None:
        log = getattr(self._graph, "decision_log", None)
        if log is not None and hasattr(log, "write"):
            log.write(record)

    def _propose_grant_detail(
        self,
        action: str,
        resource: str,
        *,
        evidence: str,
        reasoning: str,
        execution_mode: str,
        risk_level: str,
        decision_id: str | None,
    ) -> tuple[str | None, str, str, str | None]:
        """Return ``(grant_id, status, code, detail)`` for one proposal attempt."""
        if not self.auto_propose:
            return None, "skipped", _dl.PROPOSAL_AUTO_PROPOSE_OFF, None
        if not hasattr(self._graph, "propose_grant"):
            return None, "skipped", _dl.PROPOSAL_UNSUPPORTED, None

        norm_resource = self._sanitize_proposal_text(resource)
        if not norm_resource:
            return None, "skipped", _dl.PROPOSAL_INVALID_RESOURCE, None
        if "*" in norm_resource:
            return None, "skipped", _dl.PROPOSAL_WILDCARD, None
        if self._auto_proposed_count >= self._max_auto_proposals:
            return (
                None,
                "skipped",
                _dl.PROPOSAL_INSTANCE_CAP,
                f"{self._max_auto_proposals} proposals already made by this proxy",
            )

        norm_action = _norm_action_str(action)
        norm_subject = _normalize_subject(self.agent_id)

        if hasattr(self._graph, "list_grants"):
            try:
                existing = self._graph.list_grants(status="proposed", subject=self.agent_id)
            except ValueError as exc:
                return None, "skipped", _dl.PROPOSAL_LIST_FAILED, str(exc)[:500]
            for grant in existing:
                if (
                    grant.subject == norm_subject
                    and _norm_action_str(grant.action) == norm_action
                    and grant.resource.strip() == norm_resource
                ):
                    return grant.grant_id, "existing", _dl.PROPOSAL_EXISTING, None

        _runs_required = getattr(self._graph, "onboarding_runs_required", None)
        if callable(_runs_required) and _runs_required():
            # One onboarding flow: the proxy never files requests. The refusal is logged
            # with its decision ID; a person onboards the change with an onboarding run.
            return (
                None,
                "skipped",
                ONBOARDING_RUN_REQUIRED,
                "only an onboarding run started by a person may file requests",
            )
        if decision_id:
            evidence = f"{evidence} decision:{decision_id}"
        try:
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
        except ProposalRefusedError as exc:
            # Refused outright (permission system, or not the onboarding agent): no queue item.
            logger.info("RAC MCP auto-propose refused: %s", exc)
            return None, "skipped", exc.code, f"{type(exc).__name__}: {exc}"[:500]
        except ValueError as exc:
            # E11: pending-proposal limit reached (or invalid proposal). Logged, never silent.
            logger.info("RAC MCP auto-propose skipped: %s", exc)
            return (
                None,
                "skipped",
                _dl.PROPOSAL_STORE_REFUSED,
                f"{type(exc).__name__}: {exc}"[:500],
            )
        self._auto_proposed_count += 1
        return getattr(created, "grant_id", None), "created", _dl.PROPOSAL_CREATED, None

    @staticmethod
    def _deciding_id(final_decision: str) -> str | None:
        """The ``decision_id`` behind *final_decision* for the message being handled."""
        collected = _DECISIONS.get() or []
        for dec, did in collected:
            if dec == final_decision:
                return did
        return collected[-1][1] if collected else None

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
        # B21: tokens are base64url; anything non-ASCII or with control chars is malformed.
        if not token.isascii() or _has_unsafe_chars(token):
            return "Malformed Scoped Capability Token (_meta.rac_token): non-ASCII characters"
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
        except Exception as exc:  # noqa: BLE001 - fail closed on any error
            return f"Scoped Capability Token verification failed (fail-closed): {type(exc).__name__}"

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
        """Evaluate ``tools/call`` policy; use up one-time approvals only if the call goes ahead."""
        from .activity import approval_transaction

        with approval_transaction() as approvals:
            blocked = self._evaluate_tools_call_inner(msg)
            if blocked is None:
                approvals.commit()
            return blocked

    def _evaluate_tools_call_inner(
        self,
        msg: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Evaluate ``tools/call`` policy. Returns JSON-RPC error dict to block, or None to forward."""
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        raw_name = params.get("name", "")
        tool_name = raw_name.strip() if isinstance(raw_name, str) else ""
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        meta = self._extract_meta(msg)
        obo = self._resolve_on_behalf_of(meta)

        # Check the RAW name: str.strip() removes some controls (e.g. U+0085, U+001C) that the
        # upstream would still receive.
        if (isinstance(raw_name, str) and _has_unsafe_chars(raw_name)) or (
            tool_name and self._unsafe_policy_input(obo)
        ):
            reason = "Tool name or on_behalf_of contains control or invalid Unicode characters"
            self._emit_event(
                McpProxyEvent(
                    method="tools/call",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode=self.mode,
                    outcome="shadow_deny" if self.mode == "shadow" else "deny",
                    allowed=False,
                    action="execute",
                    resource=f"mcp/{self.server_name}/",
                    tool_name=str(raw_name).encode("unicode_escape").decode("ascii"),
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
                    "action": "execute",
                    "resource": f"mcp/{self.server_name}/",
                    "reason": reason,
                },
            )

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

        refused: str | None = None
        if params.get("arguments") is not None and not isinstance(params["arguments"], dict):
            refused = "Tool arguments must be an object"
        elif self._require_on_behalf_of and obo is None:
            refused = "This proxy requires on_behalf_of, and the call names no user"
        if refused is not None:
            self._emit_event(
                McpProxyEvent(
                    method="tools/call",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode=self.mode,
                    outcome="shadow_deny" if self.mode == "shadow" else "deny",
                    allowed=False,
                    action="execute",
                    resource=primary_resource,
                    tool_name=tool_name,
                    reason=refused,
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
                    "action": "execute",
                    "resource": primary_resource,
                    "reason": refused,
                },
            )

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
        # E1: every required (action, resource) pair is evaluated; the combined decision is the
        # most restrictive one (deny > approval_required > allow), never "first non-allow wins".
        approval_pair: tuple[str, str] | None = None

        def _consider(pair: tuple[str, str], dec: str) -> bool:
            """Record *dec* for *pair*; return True when a hard deny was found."""
            nonlocal denied_pair, denied_decision, approval_pair
            if dec == "allow":
                return False
            if dec == "approval_required":
                if approval_pair is None:
                    approval_pair = pair
                return False
            denied_pair = pair
            denied_decision = "deny"
            return True

        if self._tool_resource_mapper is not None:
            if not checks:
                denied_pair = ("execute", primary_resource)
            for req_action, req_resource in checks:
                dec = self._evaluate_access(
                    req_action, req_resource, on_behalf_of=obo, arguments=arguments
                )
                if _consider((_norm_action_str(req_action), req_resource), dec):
                    break
        else:
            tool_dec = self._evaluate_tool_access(
                tool_name, on_behalf_of=obo, arguments=arguments
            )
            checked_res = primary_resource
            if tool_dec == "deny":
                op_dec, op_res = self._evaluate_tool_operation_access(
                    tool_name, arguments, on_behalf_of=obo
                )
                if op_dec != "deny":
                    tool_dec = op_dec
                    checked_res = op_res
                elif op_res != primary_resource:
                    checked_res = op_res
            elif tool_dec == "allow":
                # H-7 / E1: Even when a broad standing grant (e.g. mcp/<server>/*) allows
                # the tool, a narrower per-operation Review grant still needs approval.
                reviewed = self._operation_under_review(tool_name, arguments, on_behalf_of=obo)
                if reviewed is not None:
                    tool_dec = "approval_required"
                    checked_res = reviewed
            hard_denied = _consider(("execute", checked_res), tool_dec)
            if not hard_denied and (
                self._check_derived_resources
                or self._require_tool_contracts
                or tool_name in self._tool_contracts
            ):
                try:
                    derived_pairs = self._derive_call_resources(tool_name, arguments)
                except (ValueError, TypeError, RecursionError) as exc:
                    parse_error_reason = f"Failed to deterministically parse tool arguments (fail-closed): {exc}"
                    denied_pair = ("execute", primary_resource)
                    denied_decision = "deny"
                else:
                    for req_action, req_resource in derived_pairs:
                        dec = self._evaluate_access(
                            req_action, req_resource, on_behalf_of=obo, arguments=arguments
                        )
                        if dec == "allow" and self._covers_reviewed_file(
                            _norm_action_str(req_action), req_resource, arguments, on_behalf_of=obo
                        ):
                            dec = "approval_required"
                        if _consider((_norm_action_str(req_action), req_resource), dec):
                            break
        if denied_pair is None and approval_pair is not None:
            denied_pair = approval_pair
            denied_decision = "approval_required"

        if denied_pair is None and self._tool_resource_mapper is None and self._check_derived_resources:
            scope_err = self._check_data_scope(msg, tool_name, arguments, obo)
            if scope_err is not None:
                return scope_err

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
        decision_id = (
            None
            if parse_error_reason is not None
            else self._deciding_id("approval_required" if is_approval_required else "deny")
        )
        if parse_error_reason is not None:
            self._log_proposal(
                ProposalRecord(
                    agent_id=self.agent_id,
                    action=denied_action,
                    resource=denied_resource,
                    status="skipped",
                    code=_dl.PROPOSAL_PARSE_ERROR,
                    detail=parse_error_reason[:500],
                )
            )
        proposed_id = (
            None
            if parse_error_reason is not None
            else self._maybe_propose_grant(
                denied_action,
                denied_resource,
                decision_id=decision_id,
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
            decision_id=decision_id,
        )
        self._emit_event(event)
        logger.warning("RAC MCP %s: %s", event.outcome, reason)

        if self.mode == "shadow":
            return None

        self._record_run_step(
            action=denied_action,
            resource=denied_resource,
            outcome="approval_required" if is_approval_required else "denied",
            decision_id=decision_id,
            # The approver sees, and approves, exactly these arguments.
            arguments=arguments if is_approval_required else None,
        )

        err_data: dict[str, Any] = {
            "agent": self.agent_id,
            "action": denied_action,
            "resource": denied_resource,
        }
        if decision_id is not None:
            err_data["decision_id"] = decision_id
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

    def _check_data_scope(
        self,
        msg: dict[str, Any],
        tool_name: str,
        arguments: dict[str, Any],
        obo: str | None,
    ) -> dict[str, Any] | None:
        """Column scope check for SQL arguments (after the table check allowed them)."""
        from .column_scope import check_scoped_request

        sqls = _sql_arguments(tool_name, arguments)
        if not sqls:
            return None
        for sql in sqls:
            dec = check_scoped_request(
                self._graph,
                self.agent_id,
                sql,
                table_check=self._check_derived_resources,
            )
            if dec.allowed:
                continue
            reason = dec.message or "Refused by column scope"
            event = McpProxyEvent(
                method="tools/call",
                agent_id=self.agent_id,
                server_name=self.server_name,
                mode=self.mode,
                outcome="shadow_deny" if self.mode == "shadow" else "deny",
                allowed=False,
                action="read",
                resource=f"mcp/{self.server_name}/{tool_name}",
                tool_name=tool_name,
                on_behalf_of=obo,
                reason=reason,
                decision_id=dec.decision_id,
            )
            self._emit_event(event)
            if self.mode == "shadow":
                return None
            return _jsonrpc_error(
                msg.get("id"),
                code=ACCESS_DENIED_ERROR_CODE,
                message="Access denied by Agent RAC",
                data={
                    "agent": self.agent_id,
                    "code": dec.code,
                    "decision_id": dec.decision_id,
                },
            )
        return None

    def _evaluate_resources_read(
        self,
        msg: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Evaluate ``resources/read`` policy. Returns JSON-RPC error dict to block, or None to forward."""
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        raw_uri = params.get("uri", "")
        uri = raw_uri.strip() if isinstance(raw_uri, str) else ""
        meta = self._extract_meta(msg)
        obo = self._resolve_on_behalf_of(meta)

        try:
            if isinstance(raw_uri, str) and _has_unsafe_chars(raw_uri):
                msg_text = "Resource URI contains control or invalid Unicode characters"
                raise ValueError(msg_text)
            canonical_resource = self._resource_uri_mapper(uri)
            if not isinstance(canonical_resource, str) or _has_unsafe_chars(canonical_resource):
                msg_text = "Resource URI mapped to an invalid resource"
                raise ValueError(msg_text)
        except Exception as exc:  # noqa: BLE001 - fail closed on any error
            return _jsonrpc_error(
                msg.get("id"),
                code=ACCESS_DENIED_ERROR_CODE,
                message="Access denied by Agent RAC",
                data={
                    "agent": self.agent_id,
                    "action": "read",
                    "resource": uri,
                    "reason": str(exc) if isinstance(exc, ValueError) else type(exc).__name__,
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

        decision_id = self._deciding_id("deny")
        proposed_id = self._maybe_propose_grant(
            "read",
            canonical_resource,
            decision_id=decision_id,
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
            decision_id=decision_id,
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
        if decision_id is not None:
            err_data["decision_id"] = decision_id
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
                if _has_unsafe_chars(uri):
                    hidden.append(uri)
                    continue
                canonical = self._resource_uri_mapper(uri)
            except Exception:  # noqa: BLE001 - fail closed on any error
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
        if not isinstance(prompt_name, str) or _has_unsafe_chars(prompt_name):
            return False
        prompt_res = f"mcp/{self.server_name}/prompt/{prompt_name}"
        short_prompt = f"mcp/prompt/{prompt_name}"
        # E1: combine both aliases (approval_required on either is NOT an allow).
        decisions = [
            self._evaluate_access("read", prompt_res, on_behalf_of=on_behalf_of),
            self._evaluate_access("read", short_prompt, on_behalf_of=on_behalf_of),
        ]
        return _combine_alternative_decisions(decisions) == "allow"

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
        raw_prompt = params.get("name", "")
        prompt_name = raw_prompt.strip() if isinstance(raw_prompt, str) else ""
        unsafe_prompt = isinstance(raw_prompt, str) and _has_unsafe_chars(raw_prompt)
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

        # M-5: Enforce capability token verification on prompts/get (parity with tools/call and resources/read).
        token_error = self._verify_token_if_needed(
            meta,
            action="read",
            expected_resource=prompt_res,
            kwargs=params.get("arguments") if isinstance(params.get("arguments"), dict) else {},
            on_behalf_of=obo,
        )
        if token_error is not None:
            self._emit_event(
                McpProxyEvent(
                    method="prompts/get",
                    agent_id=self.agent_id,
                    server_name=self.server_name,
                    mode=self.mode,
                    outcome="token_invalid" if self.mode == "enforce" else "shadow_deny",
                    allowed=False,
                    action="read",
                    resource=prompt_res,
                    on_behalf_of=obo,
                    reason=token_error,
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
                    "reason": token_error,
                },
            )

        if not unsafe_prompt and self._can_read_prompt(prompt_name, on_behalf_of=obo):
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
        decision_id = None if unsafe_prompt else self._deciding_id("deny")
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
                decision_id=decision_id,
            )
        )
        if self.mode == "shadow":
            return None
        data: dict[str, Any] = {
            "agent": self.agent_id,
            "action": "read",
            "resource": prompt_res,
            "reason": reason,
        }
        if decision_id is not None:
            data["decision_id"] = decision_id
        return _jsonrpc_error(
            msg.get("id"),
            code=ACCESS_DENIED_ERROR_CODE,
            message="Access denied by Agent RAC",
            data=data,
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

    @staticmethod
    def _request_id_of(msg: Any) -> tuple[bool, Any]:
        """Return ``(is_request, id)``; notifications (objects without ``id``) are not requests."""
        if isinstance(msg, dict):
            if "id" not in msg:
                return False, None
            rid = msg.get("id")
            if rid is None or isinstance(rid, (str, int, float)) and not isinstance(rid, bool):
                if isinstance(rid, str) and _has_unsafe_chars(rid):
                    return True, None
                return True, rid
            return True, None
        return True, None

    def _precheck_message(self, msg: Any) -> dict[str, Any] | None:
        """B21: reject over-deep messages before any recursive processing."""
        if isinstance(msg, (dict, list)) and _json_value_exceeds_depth(msg):
            _, rid = self._request_id_of(msg)
            return _jsonrpc_error(
                rid,
                code=INVALID_REQUEST_ERROR_CODE,
                message=f"Invalid Request: JSON nesting exceeds maximum depth ({MAX_JSON_DEPTH})",
            )
        return None

    def _internal_error(self, msg: Any, exc: BaseException) -> dict[str, Any] | None:
        """E4: convert an exception raised while handling ONE message into a JSON-RPC error."""
        is_request, rid = self._request_id_of(msg)
        logger.warning(
            "RAC MCP proxy failed to handle a message (%s); returning internal error",
            type(exc).__name__,
            exc_info=not isinstance(exc, (TimeoutError, RecursionError)),
        )
        if not is_request:
            return None
        reason = (
            "Upstream MCP server timed out"
            if isinstance(exc, TimeoutError)
            else f"{type(exc).__name__} while handling request (fail-closed)"
        )
        return _jsonrpc_error(
            rid,
            code=INTERNAL_ERROR_CODE,
            message="Internal error",
            data={"agent": self.agent_id, "reason": reason},
        )

    def handle_message(
        self, msg: dict[str, Any] | list[Any]
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Intercept and enforce policy on a single or batch MCP JSON-RPC 2.0 message synchronously.

        Never raises for message content: any error while handling one message is turned into a
        JSON-RPC error response for that message (or dropped for notifications).
        """
        pre = self._precheck_message(msg)
        if pre is not None:
            return pre
        token = _DECISIONS.set([])
        try:
            return self._handle_message_inner(msg)
        except DecisionLogUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed on any error
            return self._internal_error(msg, exc)
        finally:
            _DECISIONS.reset(token)

    def _handle_message_inner(
        self, msg: dict[str, Any] | list[Any]
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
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
            try:
                upstream = self._transport.send(msg)
            except Exception:
                self._record_tools_call_result(msg, None, failed=True)
                raise
            self._record_tools_call_result(msg, upstream)
            return upstream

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
        pre = self._precheck_message(msg)
        if pre is not None:
            return pre
        token = _DECISIONS.set([])
        try:
            return await self._handle_message_async_inner(msg)
        except DecisionLogUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed on any error
            return self._internal_error(msg, exc)
        finally:
            _DECISIONS.reset(token)

    async def _handle_message_async_inner(
        self, msg: dict[str, Any] | list[Any]
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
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
            try:
                upstream = await self._transport.send_async(msg)
            except Exception:
                self._record_tools_call_result(msg, None, failed=True)
                raise
            self._record_tools_call_result(msg, upstream)
            return upstream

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
        out_stream = stdout if stdout is not None else sys.stdout
        if stdin is not None:
            source: Any = stdin
        else:
            # Read raw bytes so an undecodable line yields a parse error instead of
            # killing the loop with UnicodeDecodeError.
            source = getattr(sys.stdin, "buffer", sys.stdin)

        def _write(obj: Any) -> None:
            out_stream.write(json.dumps(obj, separators=(",", ":")) + "\n")
            out_stream.flush()

        for raw_line in source:
            response: Any = None
            msg: Any = None
            try:
                if isinstance(raw_line, (bytes, bytearray)):
                    try:
                        line_text = bytes(raw_line).decode("utf-8")
                    except UnicodeDecodeError:
                        _write(
                            _jsonrpc_error(
                                None,
                                code=PARSE_ERROR_CODE,
                                message="Parse error: input is not valid UTF-8",
                            )
                        )
                        continue
                else:
                    line_text = raw_line
                stripped = line_text.strip()
                if not stripped:
                    continue
                try:
                    msg = _loads_bounded(stripped)
                except ValueError as exc:
                    _write(
                        _jsonrpc_error(
                            None,
                            code=PARSE_ERROR_CODE,
                            message=f"Parse error: {exc}",
                        )
                    )
                    continue
                response = self.handle_message(msg)
                if response is None:
                    continue
                payload = json.dumps(response, separators=(",", ":")) + "\n"
            except DecisionLogUnavailableError:
                raise
            except Exception as exc:  # noqa: BLE001 - fail closed on any error
                fallback = self._internal_error(msg, exc)
                if fallback is None:
                    continue
                payload = json.dumps(fallback, separators=(",", ":")) + "\n"
            out_stream.write(payload)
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
    "INTERNAL_ERROR_CODE",
    "MAX_JSON_DEPTH",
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
