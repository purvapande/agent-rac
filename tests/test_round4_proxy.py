"""Round 4 regression tests: MCP proxy decision combination (E1), crash resistance (E4, B21),
proposal growth limits (E11) and LangChain entry-point coverage (B20)."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import time
import unicodedata
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_rac import PermissionGraph
from agent_rac.grants import (
    DEFAULT_MAX_PENDING_PROPOSALS_PER_SUBJECT,
    GrantStore,
    ProposalLimitExceededError,
)
from agent_rac.guard import AccessDeniedError, RacGuard
from agent_rac.integrations.frameworks import guard_langchain_tool
from agent_rac.mcp_proxy import (
    ACCESS_DENIED_ERROR_CODE,
    APPROVAL_REQUIRED_ERROR_CODE,
    HttpMcpTransport,
    InMemoryMcpTransport,
    McpPolicyProxy,
    StdioMcpTransport,
)

INTERNAL_ERROR = -32603
INVALID_REQUEST = -32600
PARSE_ERROR = -32700


@pytest.fixture
def pg(oxigraph_tmp_path: Path) -> PermissionGraph:
    return PermissionGraph(store_path=oxigraph_tmp_path)


def _grant(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    mode: str = "standing",
) -> str:
    node = pg.propose_grant(subject, action, resource, proposed_by=pg.start_onboarding_session(subject, created_by="human:test").agent_id, execution_mode=mode)
    pg.approve_grant(node.grant_id, "human:alice", execution_mode=mode)
    return node.grant_id


class EchoServer:
    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []

    def __call__(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        self.received.append(msg)
        if "id" not in msg:
            return None
        method = msg.get("method")
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"tools": [{"name": "merge_pull_request"}, {"name": "list_issues"}]},
            }
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": msg["id"], "result": {"prompts": [{"name": "triage"}]}}
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": method}}


def _call(tool: str, rid: int = 1, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments or {}},
    }


def _proxy(pg: PermissionGraph, server: EchoServer, **kw: Any) -> McpPolicyProxy:
    return McpPolicyProxy(pg, InMemoryMcpTransport(server), agent_id="bot", server_name="github", **kw)


# ══════════════════════════════════════════════════════════════════════════════
# E1: most restrictive decision wins across candidate resources
# ══════════════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    ("approval_res", "standing_res"),
    [
        ("mcp/github/merge_pull_request", "mcp/*"),  # exact repro
        ("mcp/github/*", "mcp/*"),
        ("mcp/github", "mcp/*"),
        ("mcp/github", "mcp/github/merge_pull_request"),
        ("mcp/merge_pull_request", "mcp/github/merge_pull_request"),
        ("mcp/*", "mcp/github/merge_pull_request"),
        ("mcp/github/merge_pull_request", "mcp/merge_pull_request"),
    ],
)
@pytest.mark.parametrize("reverse_order", [False, True])
def test_e1_approval_grant_never_overridden_by_standing_alias(
    pg: PermissionGraph, approval_res: str, standing_res: str, reverse_order: bool
) -> None:
    if reverse_order:
        _grant(pg, "bot", "execute", standing_res)
        _grant(pg, "bot", "execute", approval_res, mode="require_human_approval")
    else:
        _grant(pg, "bot", "execute", approval_res, mode="require_human_approval")
        _grant(pg, "bot", "execute", standing_res)
    server = EchoServer()
    proxy = _proxy(pg, server)
    resp = proxy.handle_message(_call("merge_pull_request"))
    assert resp is not None
    assert resp["error"]["code"] == APPROVAL_REQUIRED_ERROR_CODE
    assert server.received == []
    assert proxy._evaluate_tool_access("merge_pull_request") == "approval_required"


@pytest.mark.parametrize(
    "spelling", ["MERGE_PULL_REQUEST", "Merge_Pull_Request", "ｍｅｒｇｅ_pull_request"]
)
def test_e1_case_and_width_variants_still_require_approval(
    pg: PermissionGraph, spelling: str
) -> None:
    _grant(pg, "bot", "execute", "mcp/github/merge_pull_request", mode="require_human_approval")
    _grant(pg, "bot", "execute", "mcp/*")
    server = EchoServer()
    resp = _proxy(pg, server).handle_message(_call(spelling))
    assert resp is not None
    # Must never run. A non-NFKC-stable (full-width) name is rejected outright by
    # resource-key validation (E12), which is stricter than approval_required.
    if unicodedata.normalize("NFKC", spelling) != spelling:
        assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    else:
        assert resp["error"]["code"] == APPROVAL_REQUIRED_ERROR_CODE
    assert server.received == []


def test_e1_standing_grant_on_one_spelling_does_not_allow_another(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/github/merge_pull_request")
    server = EchoServer()
    resp = _proxy(pg, server).handle_message(_call("MERGE_PULL_REQUEST"))
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE


def test_e1_plain_standing_grants_still_allow(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    server = EchoServer()
    resp = _proxy(pg, server).handle_message(_call("list_issues"))
    assert resp == {"jsonrpc": "2.0", "id": 1, "result": {"ok": "tools/call"}}
    _grant(pg, "bot", "execute", "mcp/short_only")
    assert _proxy(pg, EchoServer())._evaluate_tool_access("short_only") == "allow"


def test_e1_tools_list_shows_approval_tool(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/github/merge_pull_request", mode="require_human_approval")
    _grant(pg, "bot", "execute", "mcp/*")
    resp = _proxy(pg, EchoServer()).handle_message(
        {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}
    )
    assert resp is not None
    # Shown, or the agent could never ask for it. Every call still needs approval.
    assert [t["name"] for t in resp["result"]["tools"]] == ["merge_pull_request", "list_issues"]
    blocked = _proxy(pg, EchoServer()).handle_message(_call("merge_pull_request"))
    assert blocked is not None and blocked["error"]["code"] == APPROVAL_REQUIRED_ERROR_CODE


@pytest.mark.parametrize("standing_res", ["mcp/prompt/triage", "mcp/*"])
def test_e1_prompts_get_approval_alias_not_overridden(
    pg: PermissionGraph, standing_res: str
) -> None:
    _grant(pg, "bot", "read", "mcp/github/prompt/triage", mode="require_human_approval")
    _grant(pg, "bot", "read", standing_res)
    server = EchoServer()
    proxy = _proxy(pg, server)
    resp = proxy.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "triage"}}
    )
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    listed = proxy.handle_message({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"})
    assert listed is not None
    assert listed["result"]["prompts"] == []


def test_e1_derived_resources_deny_beats_approval(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/github/read_file", mode="require_human_approval")
    # code/secret.txt has no grant at all -> hard deny must win over approval_required
    resp = _proxy(pg, EchoServer()).handle_message(
        _call("read_file", arguments={"path": "secret.txt"})
    )
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE


@pytest.mark.parametrize("deny_first", [False, True])
def test_e1_custom_mapper_most_restrictive(pg: PermissionGraph, deny_first: bool) -> None:
    _grant(pg, "bot", "write", "table/orders", mode="require_human_approval")
    checks = [("write", "table/orders"), ("delete", "table/payroll")]
    if deny_first:
        checks.reverse()
    server = EchoServer()
    proxy = McpPolicyProxy(
        pg,
        InMemoryMcpTransport(server),
        agent_id="bot",
        server_name="github",
        tool_resource_mapper=lambda name, args: checks,
    )
    resp = proxy.handle_message(_call("anything"))
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert resp["error"]["data"]["resource"] == "table/payroll"
    assert server.received == []


def test_e1_custom_mapper_approval_when_no_deny(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "read", "table/orders")
    _grant(pg, "bot", "write", "table/orders", mode="require_human_approval")
    proxy = McpPolicyProxy(
        pg,
        InMemoryMcpTransport(EchoServer()),
        agent_id="bot",
        server_name="github",
        tool_resource_mapper=lambda name, args: [("read", "table/orders"), ("write", "table/orders")],
    )
    resp = proxy.handle_message(_call("anything"))
    assert resp is not None
    assert resp["error"]["code"] == APPROVAL_REQUIRED_ERROR_CODE


# ══════════════════════════════════════════════════════════════════════════════
# E4: one bad message never kills the proxy loop
# ══════════════════════════════════════════════════════════════════════════════


def _run(proxy: McpPolicyProxy, lines: list[str | bytes]) -> list[dict[str, Any]]:
    if any(isinstance(x, bytes) for x in lines):
        data = b"".join((x if isinstance(x, bytes) else x.encode()) + b"\n" for x in lines)
        stdin: Any = io.BytesIO(data)
    else:
        stdin = io.StringIO("".join(x + "\n" for x in lines))  # type: ignore[operator]
    out = io.StringIO()
    proxy.run_stdio(stdin=stdin, stdout=out)
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


@pytest.mark.parametrize(
    "bad_name_json",
    [r'"merge\u0000x"', r'"\ud800"', '"del\x7f"', r'"a\udfffb"', r'"x\u0085"', r'"x\u202ey"'],
)
def test_e4_bad_tool_name_denied_and_loop_continues(pg: PermissionGraph, bad_name_json: str) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    server = EchoServer()
    bad = (
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":'
        + bad_name_json
        + ',"arguments":{}}}'
    )
    good = json.dumps(_call("list_issues", rid=2))
    out = _run(_proxy(pg, server), [bad, good])
    assert len(out) == 2
    assert out[0]["id"] == 1
    assert out[0]["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert out[1] == {"jsonrpc": "2.0", "id": 2, "result": {"ok": "tools/call"}}
    assert len(server.received) == 1


@pytest.mark.parametrize(
    "bad_uri", ["file:///etc/pass\x00wd", "doc/\ud800", "file:///a\x7f", "file:///ok\x85"]
)
def test_e4_bad_resource_uri_denied(pg: PermissionGraph, bad_uri: str) -> None:
    _grant(pg, "bot", "read", "code/*")
    _grant(pg, "bot", "read", "doc/*")
    server = EchoServer()
    resp = _proxy(pg, server).handle_message(
        {"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": bad_uri}}
    )
    assert resp is not None
    assert resp["id"] == 7
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert server.received == []
    ok = _proxy(pg, server).handle_message(
        {"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": "file:///ok.txt"}}
    )
    assert ok == {"jsonrpc": "2.0", "id": 8, "result": {"ok": "resources/read"}}


def test_e4_bad_derived_argument_resource_denied(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    resp = _proxy(pg, EchoServer()).handle_message(
        _call("read_file", arguments={"path": "a\ud800b"})
    )
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE


def test_e4_exception_in_one_message_yields_internal_error(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/*")

    def flaky(msg: dict[str, Any]) -> dict[str, Any] | None:
        if msg.get("id") == 1 or (msg.get("method") == "ping" and "id" not in msg):
            raise RuntimeError("upstream exploded")
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {}}

    proxy = McpPolicyProxy(pg, flaky, agent_id="bot", server_name="github")
    out = _run(
        proxy,
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "method": "ping"}),  # failing notification: no reply
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ],
    )
    assert len(out) == 2
    assert out[0]["id"] == 1
    assert out[0]["error"]["code"] == INTERNAL_ERROR
    assert out[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


async def test_e4_async_exception_yields_internal_error(pg: PermissionGraph) -> None:
    async def boom(msg: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("nope")

    proxy = McpPolicyProxy(pg, boom, agent_id="bot", server_name="github")
    resp = await proxy.handle_message_async({"jsonrpc": "2.0", "id": "x", "method": "ping"})
    assert resp is not None
    assert resp["id"] == "x"
    assert resp["error"]["code"] == INTERNAL_ERROR


def test_e4_graph_exception_fails_closed(pg: PermissionGraph) -> None:
    class ExplodingGraph:
        def evaluate_access(self, *a: Any, **k: Any) -> str:
            raise UnicodeEncodeError("utf-8", "x", 0, 1, "bad")

        def can_act(self, *a: Any, **k: Any) -> bool:
            raise UnicodeEncodeError("utf-8", "x", 0, 1, "bad")

    server = EchoServer()
    proxy = McpPolicyProxy(ExplodingGraph(), InMemoryMcpTransport(server), agent_id="bot")
    resp = proxy.handle_message(_call("anything"))
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert server.received == []


def test_e4_undecodable_invalid_and_non_object_lines(pg: PermissionGraph) -> None:
    server = EchoServer()
    out = _run(
        _proxy(pg, server),
        [
            b"\xff\xfe\x80garbage",
            b"{not json",
            b"42",
            b'"just a string"',
            b"[]",
            b"null",
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"}).encode(),
        ],
    )
    codes = [o.get("error", {}).get("code") for o in out]
    assert codes[:6] == [
        PARSE_ERROR,
        PARSE_ERROR,
        INVALID_REQUEST,
        INVALID_REQUEST,
        INVALID_REQUEST,
        INVALID_REQUEST,
    ]
    assert out[6] == {"jsonrpc": "2.0", "id": 5, "result": {"ok": "ping"}}


def test_e4_undecodable_bytes_on_real_stdin(
    pg: PermissionGraph, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = b"\xc3\x28\n" + json.dumps({"jsonrpc": "2.0", "id": 6, "method": "ping"}).encode() + b"\n"
    fake_stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", fake_stdin)
    out_buf = io.StringIO()
    _proxy(pg, EchoServer()).run_stdio(stdout=out_buf)
    out = [json.loads(x) for x in out_buf.getvalue().splitlines()]
    assert out[0]["error"]["code"] == PARSE_ERROR
    assert out[1] == {"jsonrpc": "2.0", "id": 6, "result": {"ok": "ping"}}


# ══════════════════════════════════════════════════════════════════════════════
# B21: deep JSON, timeouts and non-ASCII tokens
# ══════════════════════════════════════════════════════════════════════════════


def _nested(depth: int) -> Any:
    obj: Any = "leaf"
    for i in range(depth):
        obj = {"k": obj} if i % 2 else [obj]
    return obj


@pytest.mark.parametrize("depth", [65, 2_000, 200_000])
def test_b21_deep_json_line_is_parse_error_and_loop_continues(
    pg: PermissionGraph, depth: int
) -> None:
    deep_args = "[" * depth + "]" * depth
    bad = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":' + deep_args + "}}}"
    good = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    out = _run(_proxy(pg, EchoServer()), [bad, "[" * depth, good])
    assert [o.get("error", {}).get("code") for o in out[:2]] == [PARSE_ERROR, PARSE_ERROR]
    assert out[2] == {"jsonrpc": "2.0", "id": 2, "result": {"ok": "ping"}}


def test_b21_brackets_inside_strings_are_not_depth(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    msg = _call("list_issues", rid=3, arguments={"text": "[[[[{{{{" * 100 + '\\"[[['})
    out = _run(_proxy(pg, EchoServer()), [json.dumps(msg)])
    assert out == [{"jsonrpc": "2.0", "id": 3, "result": {"ok": "tools/call"}}]


@pytest.mark.parametrize("depth", [65, 5_000, 100_000])
def test_b21_deep_python_message_does_not_crash(pg: PermissionGraph, depth: int) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    server = EchoServer()
    proxy = _proxy(pg, server)
    resp = proxy.handle_message(_call("list_issues", rid=8, arguments={"a": _nested(depth)}))
    assert resp is not None
    assert resp["id"] == 8
    assert resp["error"]["code"] == INVALID_REQUEST
    batch = proxy.handle_message([_nested(depth)])
    assert batch is not None
    assert server.received == []


def test_b21_deep_upstream_response_does_not_kill_loop(pg: PermissionGraph) -> None:
    def deep_upstream(msg: dict[str, Any]) -> dict[str, Any]:
        if msg["id"] == 1:
            return {"jsonrpc": "2.0", "id": 1, "result": _nested(50_000)}
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}

    proxy = McpPolicyProxy(pg, deep_upstream, agent_id="bot", server_name="github")
    out = _run(
        proxy,
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ],
    )
    assert out[0]["id"] == 1
    assert out[0]["error"]["code"] == INTERNAL_ERROR
    assert out[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


_SILENT_SERVER = "import sys, time\nfor _ in sys.stdin:\n    time.sleep(60)\n"


def test_b21_stdio_transport_timeout_is_enforced(pg: PermissionGraph) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    transport = StdioMcpTransport([sys.executable, "-u", "-c", _SILENT_SERVER], timeout=0.5)
    try:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert time.monotonic() - start < 5
        proxy = McpPolicyProxy(pg, transport, agent_id="bot", server_name="github")
        start = time.monotonic()
        resp = proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert time.monotonic() - start < 5
        assert resp is not None
        assert resp["id"] == 2
        assert resp["error"]["code"] == INTERNAL_ERROR
    finally:
        transport.close()


_LOGGING_SERVER = (
    "import json, sys\n"
    "sys.stderr.write('x' * 1_000_000)\n"
    "sys.stderr.flush()\n"
    "for line in sys.stdin:\n"
    "    msg = json.loads(line)\n"
    "    print('not json noise', flush=True)\n"
    "    print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {}}), flush=True)\n"
)


def test_b21_stdio_transport_survives_stderr_flood_and_noise() -> None:
    transport = StdioMcpTransport([sys.executable, "-u", "-c", _LOGGING_SERVER], timeout=10)
    try:
        assert transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {},
        }
    finally:
        transport.close()


class _SlowStream(httpx.SyncByteStream, httpx.AsyncByteStream):
    def __iter__(self) -> Iterator[bytes]:
        yield b'{"jsonrpc":"2.0",'
        for _ in range(100):
            time.sleep(0.05)
            yield b" "
        yield b'"id":1,"result":{}}'

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'{"jsonrpc":"2.0",'
        for _ in range(100):
            await asyncio.sleep(0.05)
            yield b" "
        yield b'"id":1,"result":{}}'


def _slow_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "application/json"}, stream=_SlowStream())


def test_b21_http_transport_total_timeout_sync() -> None:
    client = httpx.Client(transport=httpx.MockTransport(_slow_handler))
    transport = HttpMcpTransport("https://mcp.example/rpc", client=client, timeout=0.5)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert time.monotonic() - start < 3
    client.close()


async def test_b21_http_transport_total_timeout_async() -> None:
    client = httpx.AsyncClient(transport=httpx.MockTransport(_slow_handler))
    transport = HttpMcpTransport("https://mcp.example/rpc", async_client=client, timeout=0.5)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        await transport.send_async({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert time.monotonic() - start < 3
    await client.aclose()


def test_b21_http_transport_fast_response_still_works() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"a": 1}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    transport = HttpMcpTransport("https://mcp.example/rpc", client=client, timeout=2)
    assert transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"a": 1},
    }
    client.close()


@pytest.mark.parametrize(
    "header_value", ["Bearer été", "Bearer ☃", "Bearer ok\r\nX-Injected: 1", "Bearer \ud800"]
)
def test_b21_http_transport_rejects_non_ascii_bearer(header_value: str) -> None:
    with pytest.raises(ValueError, match="printable ASCII"):
        HttpMcpTransport("https://mcp.example/rpc", headers={"Authorization": header_value})


@pytest.mark.parametrize(
    "token",
    ["é.AAAA", "AAAA.é", "☃.☃", "\ud800.AAAA", "AA\x00AA.BBBB", "ＡＡ.BB"],
)
def test_b21_non_ascii_capability_token_denied_cleanly(pg: PermissionGraph, token: str) -> None:
    _grant(pg, "bot", "execute", "mcp/*")
    server = EchoServer()
    proxy = McpPolicyProxy(
        pg, InMemoryMcpTransport(server), agent_id="bot", server_name="github", secret="s3cret"
    )
    msg = _call("list_issues")
    msg["params"]["_meta"] = {"rac_token": token}
    resp = proxy.handle_message(msg)
    assert resp is not None
    assert resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert server.received == []


# ══════════════════════════════════════════════════════════════════════════════
# E11: bounded proposal growth and proposal-free evaluation path
# ══════════════════════════════════════════════════════════════════════════════


def test_e11_pending_proposal_limit_per_agent(pg: PermissionGraph) -> None:
    pg.max_pending_proposals_per_subject = 5  # type: ignore[attr-defined]
    ids = [
        pg.propose_grant("agent:a", "read", f"doc/{i}", proposed_by="t").grant_id
        for i in range(5)
    ]
    with pytest.raises(ProposalLimitExceededError, match="pending proposal"):
        pg.propose_grant("agent:a", "read", "doc/overflow", proposed_by="t")
    # Same subject spelled without the agent: prefix is the same subject.
    with pytest.raises(ProposalLimitExceededError):
        pg.propose_grant("a", "read", "doc/overflow2", proposed_by="t")
    # Another agent is unaffected.
    pg.propose_grant("agent:b", "read", "doc/1", proposed_by="t")
    # Resolving a proposal frees a slot.
    pg.approve_grant(ids[0], "human:alice", execution_mode="standing")
    pg.reject_grant(ids[1], "human:alice")
    pg.propose_grant("agent:a", "read", "doc/after1", proposed_by="t")
    pg.propose_grant("agent:a", "read", "doc/after2", proposed_by="t")
    with pytest.raises(ProposalLimitExceededError):
        pg.propose_grant("agent:a", "read", "doc/after3", proposed_by="t")
    assert pg.grant_store.count_pending_proposals("agent:a") == 5


def test_e11_default_limit_is_enforced(pg: PermissionGraph) -> None:
    assert DEFAULT_MAX_PENDING_PROPOSALS_PER_SUBJECT == 50
    for i in range(DEFAULT_MAX_PENDING_PROPOSALS_PER_SUBJECT):
        pg.propose_grant("agent:spam", "read", f"doc/{i}", proposed_by="t")
    with pytest.raises(ProposalLimitExceededError):
        pg.propose_grant("agent:spam", "read", "doc/x", proposed_by="t")


@pytest.mark.parametrize("field", ["evidence", "reasoning"])
def test_e11_proposal_text_is_capped(pg: PermissionGraph, field: str) -> None:
    pg.propose_grant("agent:a", "read", "doc/ok", proposed_by="t", **{field: "x" * 4096})
    with pytest.raises(ValueError, match="exceeds maximum"):
        pg.propose_grant("agent:a", "read", "doc/big", proposed_by="t", **{field: "x" * 100_000})
    pg.max_proposal_text_length = 10  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="exceeds maximum"):
        pg.propose_grant("agent:a", "read", "doc/big2", proposed_by="t", **{field: "x" * 11})


def test_e11_evaluate_access_never_hydrates_proposals(
    pg: PermissionGraph, monkeypatch: pytest.MonkeyPatch
) -> None:
    _grant(pg, "agent:a", "read", "doc/allowed")
    _grant(pg, "agent:a", "write", "doc/gated", mode="require_human_approval")
    pg.max_pending_proposals_per_subject = 40  # type: ignore[attr-defined]
    for i in range(40):
        pg.propose_grant("agent:a", "read", f"doc/p{i}", proposed_by="t", evidence="e" * 2000)
    for i in range(10):
        pg.propose_grant("agent:other", "read", f"doc/o{i}", proposed_by="t")

    hydrated: list[str] = []
    original = GrantStore._hydrate_grants

    def spy(self: GrantStore, grant_iris: list[str] | None = None) -> list[Any]:
        out = original(self, grant_iris)
        hydrated.extend(g.status.value for g in out)
        return out

    monkeypatch.setattr(GrantStore, "_hydrate_grants", spy)
    assert pg.evaluate_access("agent:a", "read", "doc/allowed") == "allow"
    assert pg.evaluate_access("agent:a", "write", "doc/gated") == "approval_required"
    assert pg.evaluate_access("agent:a", "read", "doc/p3") == "deny"
    assert pg.can_act("agent:a", "read", "doc/allowed") is True
    assert hydrated, "evaluation should hydrate the approved grants"
    assert set(hydrated) == {"approved"}
    assert len(hydrated) <= 8  # 2 approved grants x 4 calls, never the 50 proposals


def test_e11_revoked_grants_still_evaluated_historically(pg: PermissionGraph) -> None:
    from datetime import UTC, datetime, timedelta

    gid = _grant(pg, "agent:a", "read", "doc/hist")
    before = datetime.now(UTC) + timedelta(milliseconds=1)
    time.sleep(0.01)
    pg.revoke_grant(gid, "human:alice")
    assert pg.evaluate_access("agent:a", "read", "doc/hist") == "deny"
    assert pg.evaluate_access("agent:a", "read", "doc/hist", at=before) == "allow"


def test_e11_proxy_auto_propose_silently_skips_at_limit(pg: PermissionGraph) -> None:
    pg.max_pending_proposals_per_subject = 2  # type: ignore[attr-defined]
    server = EchoServer()
    proxy = McpPolicyProxy(
        pg, InMemoryMcpTransport(server), agent_id="bot", server_name="github", auto_propose=True
    )
    responses = [proxy.handle_message(_call(f"tool_{i}", rid=i)) for i in range(4)]
    for r in responses:
        assert r is not None
        assert r["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert "proposed_grant_id" in responses[0]["error"]["data"]  # type: ignore[index]
    assert "proposed_grant_id" in responses[1]["error"]["data"]  # type: ignore[index]
    assert "proposed_grant_id" not in responses[3]["error"]["data"]  # type: ignore[index]
    assert pg.grant_store.count_pending_proposals("bot") == 2


# ══════════════════════════════════════════════════════════════════════════════
# B20: every LangChain entry point is guarded
# ══════════════════════════════════════════════════════════════════════════════


class FakeStructuredTool:
    """Mimics langchain_core StructuredTool: func/coroutine plus Runnable entry points."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.description = "fake structured tool"
        self.args_schema = None
        self.executed: list[dict[str, Any]] = []
        self.func = self._impl
        self.coroutine = self._aimpl

    def _impl(self, **kwargs: Any) -> str:
        self.executed.append(kwargs)
        return f"ran:{kwargs}"

    async def _aimpl(self, **kwargs: Any) -> str:
        self.executed.append(kwargs)
        return f"aran:{kwargs}"

    @staticmethod
    def _parse(input: Any) -> dict[str, Any]:
        if isinstance(input, str):
            return json.loads(input)
        return dict(input)

    def _run(self, **kwargs: Any) -> str:
        return self.func(**kwargs)

    async def _arun(self, **kwargs: Any) -> str:
        return await self.coroutine(**kwargs)

    def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> str:
        return self._run(**self._parse(input))

    async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> str:
        return await self._arun(**self._parse(input))

    def batch(self, inputs: list[Any], config: Any = None, **kwargs: Any) -> list[str]:
        return [self.invoke(i) for i in inputs]

    async def abatch(self, inputs: list[Any], config: Any = None, **kwargs: Any) -> list[str]:
        return [await self.ainvoke(i) for i in inputs]

    def stream(self, input: Any, config: Any = None, **kwargs: Any) -> Iterator[str]:
        yield self.invoke(input)

    async def astream(self, input: Any, config: Any = None, **kwargs: Any) -> AsyncIterator[str]:
        yield await self.ainvoke(input)

    def transform(self, input: Iterator[Any], config: Any = None, **kwargs: Any) -> Iterator[str]:
        merged: dict[str, Any] = {}
        for chunk in input:
            merged.update(self._parse(chunk))
        yield self.invoke(merged)

    def with_config(self, **kwargs: Any) -> FakeStructuredTool:
        return self


GOOD = {"query": "SELECT * FROM orders"}
BAD = {"query": "DELETE FROM orders"}
BAD_VARIANTS = [
    {"query": "DELETE FROM orders"},
    {"QUERY": "delete from ORDERS"},
    {"sql": "SELECT * FROM payroll"},
    {"options": {"query": "DROP TABLE orders"}},
]


@pytest.fixture
def lc(pg: PermissionGraph) -> tuple[FakeStructuredTool, Any, RacGuard]:
    _grant(pg, "agent:lc", "read", "table/orders")
    _grant(pg, "agent:lc", "execute", "mcp/langchain/sql_query")
    rac = RacGuard(pg, agent_id="agent:lc")
    raw = FakeStructuredTool("sql_query")
    return raw, guard_langchain_tool(raw, rac), rac


@pytest.mark.parametrize("bad", BAD_VARIANTS)
def test_b20_func_and_raw_func_are_guarded(lc: Any, bad: dict[str, Any]) -> None:
    raw, wrapped, _ = lc
    with pytest.raises(AccessDeniedError):
        raw.func(**bad)
    with pytest.raises(AccessDeniedError):
        wrapped.func(**bad)
    assert raw.executed == []
    assert "ran" in wrapped.func(**GOOD)


@pytest.mark.parametrize("bad", BAD_VARIANTS)
async def test_b20_coroutine_is_guarded(lc: Any, bad: dict[str, Any]) -> None:
    raw, wrapped, _ = lc
    with pytest.raises(AccessDeniedError):
        await raw.coroutine(**bad)
    with pytest.raises(AccessDeniedError):
        await wrapped.coroutine(**bad)
    assert raw.executed == []
    assert "aran" in await wrapped.coroutine(**GOOD)


@pytest.mark.parametrize("bad", [*BAD_VARIANTS, json.dumps(BAD)])
def test_b20_batch_checks_every_input_before_running(lc: Any, bad: Any) -> None:
    raw, wrapped, _rac = lc
    with pytest.raises(AccessDeniedError):
        wrapped.batch([GOOD, bad])
    assert raw.executed == []
    with pytest.raises(AccessDeniedError):
        raw.batch([bad])
    assert raw.executed == []
    results = wrapped.batch([GOOD, bad], return_exceptions=True)
    assert "ran" in results[0]
    assert isinstance(results[1], AccessDeniedError)


def test_b20_batch_allowed_has_no_double_audit(lc: Any) -> None:
    raw, wrapped, rac = lc
    assert len(wrapped.batch([GOOD, GOOD])) == 2
    assert len(raw.executed) == 2
    assert len(rac.events) == 2
    assert "ran" in wrapped.invoke(GOOD)
    assert len(rac.events) == 3


async def test_b20_abatch_and_astream_guarded(lc: Any) -> None:
    raw, wrapped, _ = lc
    with pytest.raises(AccessDeniedError):
        await wrapped.abatch([GOOD, BAD])
    with pytest.raises(AccessDeniedError):
        await raw.abatch([BAD])
    with pytest.raises(AccessDeniedError):
        async for _ in wrapped.astream(BAD):
            pass
    with pytest.raises(AccessDeniedError):
        async for _ in raw.astream(BAD):
            pass
    assert raw.executed == []
    assert len(await wrapped.abatch([GOOD])) == 1
    chunks = [c async for c in wrapped.astream(GOOD)]
    assert len(chunks) == 1


def test_b20_stream_and_transform_guarded(lc: Any) -> None:
    raw, wrapped, _ = lc
    with pytest.raises(AccessDeniedError):
        list(wrapped.stream(BAD))
    with pytest.raises(AccessDeniedError):
        list(raw.stream(BAD))
    with pytest.raises(AccessDeniedError):
        list(wrapped.transform(iter([BAD])))
    # Split chunks: the dangerous argument only appears in a later chunk.
    with pytest.raises(AccessDeniedError):
        list(wrapped.transform(iter([GOOD, BAD])))
    with pytest.raises(AccessDeniedError):
        list(raw.transform(iter([GOOD, BAD])))
    with pytest.raises(AccessDeniedError):
        list(raw.with_config(tags=["x"]).stream(BAD))
    assert raw.executed == []
    assert len(list(wrapped.stream(GOOD))) == 1
    assert len(list(wrapped.transform(iter([GOOD])))) == 1


async def test_b20_atransform_guarded(lc: Any) -> None:
    raw, wrapped, _ = lc

    async def agen() -> AsyncIterator[Any]:
        yield GOOD
        yield BAD

    with pytest.raises(AccessDeniedError):
        async for _ in wrapped.atransform(agen()):
            pass
    assert raw.executed == []


def test_b20_wrapping_twice_does_not_double_wrap(pg: PermissionGraph) -> None:
    _grant(pg, "agent:lc", "read", "table/orders")
    _grant(pg, "agent:lc", "execute", "mcp/langchain/sql_query")
    rac = RacGuard(pg, agent_id="agent:lc")
    raw = FakeStructuredTool("sql_query")
    guard_langchain_tool(raw, rac)
    guard_langchain_tool(raw, rac)
    raw.func(**GOOD)
    assert len(rac.events) == 1
    with pytest.raises(AccessDeniedError):
        raw.func(**BAD)


def test_b20_other_tool_inside_authorized_call_still_checked(pg: PermissionGraph) -> None:
    _grant(pg, "agent:lc", "read", "table/orders")
    _grant(pg, "agent:lc", "execute", "mcp/langchain/sql_query")
    rac = RacGuard(pg, agent_id="agent:lc")
    inner_raw = FakeStructuredTool("inner_sql")
    inner = guard_langchain_tool(inner_raw, rac)
    outer_raw = FakeStructuredTool("outer_sql")

    def outer_impl(**kwargs: Any) -> str:
        return inner.invoke(BAD)

    outer_raw.func = outer_impl
    outer = guard_langchain_tool(outer_raw, rac)
    with pytest.raises(AccessDeniedError):
        outer.invoke(GOOD)
    assert inner_raw.executed == []
