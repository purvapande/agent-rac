"""Unit tests for zero-dependency agent framework tool adapters (INT-01)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.guard import (
    AccessDeniedError,
    GuardEvent,
    RacGuard,
    extract_sql_resource,
)
from agent_rac.integrations.frameworks import (
    GuardedCrewAITool,
    GuardedLangChainTool,
    GuardedOpenAITool,
    GuardrailDecision,
    LangGraphToolGuard,
    _derive_tool_action_resource,
    guard_crewai_tool,
    guard_langchain_tool,
    guard_langchain_tools,
    guard_openai_tool,
    guard_pydantic_ai_tool,
    guard_tools,
    make_adk_before_tool_callback,
    make_openai_tool_guardrail,
)


@pytest.fixture
def graph(oxigraph_tmp_path: Path) -> PermissionGraph:
    """Return an isolated PermissionGraph backed by a temporary Oxigraph store."""
    return PermissionGraph(store_path=oxigraph_tmp_path)


def _grant_approved(
    graph: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    approver: str = "human:secadmin",
) -> None:
    node = graph.propose_grant(
        subject,
        action,
        resource,
        proposed_by="scanner:test",
    )
    graph.approve_grant(node.grant_id, approver, execution_mode="standing")


# ── Lightweight duck-typed framework test doubles ──────────────────────────


class FakeLangChainTool:
    """Lightweight BaseTool double supporting invoke/ainvoke/_run/_arun/run."""

    def __init__(
        self,
        name: str,
        description: str = "A fake LangChain tool",
        args_schema: Any = None,
    ) -> None:
        self.name = name
        self.description = description
        self.args_schema = args_schema or {"type": "object"}
        self.return_direct = False
        self.calls: list[tuple[str, Any]] = []

    def _run(self, *args: Any, **kwargs: Any) -> str:
        self.calls.append(("_run", (args, kwargs)))
        return f"sync:{self.name}:{kwargs or args}"

    async def _arun(self, *args: Any, **kwargs: Any) -> str:
        self.calls.append(("_arun", (args, kwargs)))
        return f"async:{self.name}:{kwargs or args}"

    def run(self, tool_input: Any, *args: Any, **kwargs: Any) -> str:
        self.calls.append(("run", tool_input))
        if isinstance(tool_input, dict):
            return self._run(**tool_input, **kwargs)
        return self._run(tool_input, *args, **kwargs)

    def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> str:
        self.calls.append(("invoke", input))
        if isinstance(input, dict):
            return self._run(**input, **kwargs)
        return self._run(input, **kwargs)

    async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> str:
        self.calls.append(("ainvoke", input))
        if isinstance(input, dict):
            return await self._arun(**input, **kwargs)
        return await self._arun(input, **kwargs)


@dataclass
class FakeLangGraphToolCallRequest:
    tool_call: dict[str, Any]
    state: dict[str, Any] = field(default_factory=dict)


@dataclass
class FakeADKTool:
    name: str
    description: str = "Fake ADK tool"


@dataclass
class FakeADKToolContext:
    user_id: str | None = None
    state: dict[str, Any] = field(default_factory=dict)


class FakeOpenAIFunctionTool:
    """Lightweight OpenAI Agents SDK FunctionTool double."""

    def __init__(self, name: str, description: str = "Fake OpenAI tool") -> None:
        self.name = name
        self.description = description
        self.params_json_schema = {"type": "object", "properties": {}}
        self.invocations: list[str] = []

    async def on_invoke_tool(self, ctx: Any, args_json: str) -> str:
        self.invocations.append(args_json)
        return f"openai:{self.name}:{args_json}"


@dataclass
class FakeOpenAIRunContext:
    context: Any = None
    user_id: str | None = None


class FakeCrewAITool:
    """Lightweight CrewAI BaseTool double (has _run/run, no invoke/ainvoke)."""

    def __init__(self, name: str, description: str = "Fake CrewAI tool") -> None:
        self.name = name
        self.description = description
        self.args_schema = {"type": "object"}
        self.calls: list[Any] = []

    def _run(self, *args: Any, **kwargs: Any) -> str:
        self.calls.append(("_run", args, kwargs))
        return f"crew:{self.name}:{kwargs or args}"

    def run(self, *args: Any, **kwargs: Any) -> str:
        self.calls.append(("run", args, kwargs))
        return self._run(*args, **kwargs)


@dataclass
class FakePydanticDeps:
    user_id: str | None = None


@dataclass
class FakeRunContext:
    deps: FakePydanticDeps


# ══════════════════════════════════════════════════════════════════════════════
# 1. Default Resource Derivation
# ══════════════════════════════════════════════════════════════════════════════


class TestResourceDerivation:
    def test_extractor_takes_precedence(self) -> None:
        action, resource = _derive_tool_action_resource(
            "run_sql",
            kwargs={"query": "SELECT * FROM orders"},
            resource_map={"run_sql": "table/ignored"},
            extractor=lambda args, kw: ("admin", "table/custom"),
        )
        assert (action, resource) == ("admin", "table/custom")

    def test_resource_map_string_and_tuple(self) -> None:
        assert _derive_tool_action_resource(
            "fetch_orders",
            resource_map={"fetch_orders": "table/orders"},
            default_action="read",
        ) == ("read", "table/orders")
        assert _derive_tool_action_resource(
            "drop_orders",
            resource_map={"drop_orders": ("delete", "table/orders")},
            default_action="execute",
        ) == ("delete", "table/orders")

    def test_sql_http_file_and_mcp_fallback(self) -> None:
        assert _derive_tool_action_resource(
            "sql_tool", kwargs={"sql": "SELECT id FROM invoices"}
        ) == ("read", "table/invoices")
        assert _derive_tool_action_resource(
            "sql_tool", kwargs={"query": "DELETE FROM sessions WHERE id = 1"}
        ) == ("delete", "table/sessions")
        assert _derive_tool_action_resource(
            "http_fetch", kwargs={"url": "https://api.stripe.com/v1/charges"}
        ) == ("execute", "api/api.stripe.com")
        assert _derive_tool_action_resource(
            "read_file", kwargs={"path": "./src/sub/../app.py"}
        ) == ("read", "code/src/app.py")
        assert _derive_tool_action_resource(
            "write_file", kwargs={"path": "src/app.py"}
        ) == ("write", "code/src/app.py")
        # Non-SQL query string falls back to mcp/{server_name}/{tool_name}
        assert _derive_tool_action_resource(
            "web_search", kwargs={"query": "latest python release"}, server_name="tools"
        ) == ("execute", "mcp/tools/web_search")
        # Empty server_name falls back to mcp/{tool_name}
        assert _derive_tool_action_resource(
            "web_search", kwargs={"query": "weather"}, server_name=""
        ) == ("execute", "mcp/web_search")


# ══════════════════════════════════════════════════════════════════════════════
# 2. LangChain & LangGraph
# ══════════════════════════════════════════════════════════════════════════════


class TestLangChainAndLangGraph:
    def test_langchain_sync_invoke_run_and_metadata(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:lc", "read", "table/orders")
        _grant_approved(graph, "agent:lc", "execute", "mcp/langchain/sql_query")
        rac = RacGuard(graph, agent_id="agent:lc")
        raw = FakeLangChainTool("sql_query", description="Run SQL", args_schema={"type": "sql"})
        wrapped = guard_langchain_tool(raw, rac)

        assert isinstance(wrapped, GuardedLangChainTool)
        assert wrapped.name == "sql_query"
        assert wrapped.description == "Run SQL"
        assert wrapped.args_schema == {"type": "sql"}
        assert wrapped.return_direct is False

        # Allowed SELECT via invoke, _run, and run
        assert "sync:sql_query" in wrapped.invoke({"query": "SELECT * FROM orders"})
        assert "sync:sql_query" in wrapped._run(query="SELECT id FROM orders")
        assert "sync:sql_query" in wrapped.run({"query": "SELECT 1 FROM orders"})
        # Exactly 3 audit events (no double-authorization when invoke/run calls _run)
        assert len(rac.events) == 3
        assert all(e.outcome == "allow" for e in rac.events)

        # Denied DELETE via invoke and _run
        with pytest.raises(AccessDeniedError) as exc_info:
            wrapped.invoke({"query": "DELETE FROM orders"})
        assert exc_info.value.action == "delete"
        assert exc_info.value.resource == "table/orders"

        with pytest.raises(AccessDeniedError):
            wrapped._run(query="SELECT * FROM payroll")

    async def test_langchain_async_ainvoke_and_arun(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:lc-async", "execute", "api/api.github.com")
        _grant_approved(graph, "agent:lc-async", "execute", "mcp/langchain/http_get")
        rac = RacGuard(graph, agent_id="agent:lc-async")
        raw = FakeLangChainTool("http_get")
        wrapped = guard_langchain_tool(raw, rac)

        res1 = await wrapped.ainvoke({"url": "https://api.github.com/repos/org/repo"})
        res2 = await wrapped._arun(url="https://api.github.com/user")
        assert "async:http_get" in res1
        assert "async:http_get" in res2

        with pytest.raises(AccessDeniedError) as exc_info:
            await wrapped.ainvoke({"url": "https://evil.example.com/exfil"})
        assert exc_info.value.resource == "api/evil.example.com"

        with pytest.raises(AccessDeniedError):
            await wrapped._arun(url="https://evil.example.com/steal")

    def test_langchain_shadow_mode_and_list_wrapper(self, graph: PermissionGraph) -> None:
        rac = RacGuard(graph, agent_id="agent:shadow", mode="shadow")
        t1 = FakeLangChainTool("fetch_docs")
        t2 = FakeLangChainTool("delete_docs")
        wrapped_list = guard_langchain_tools(
            [t1, t2],
            rac,
            resource_map={
                "fetch_docs": ("read", "doc/wiki"),
                "delete_docs": ("delete", "doc/wiki"),
            },
        )
        assert len(wrapped_list) == 2

        # Shadow mode permits execution while recording shadow denials
        assert "sync:fetch_docs" in wrapped_list[0].invoke({"id": 1})
        assert "sync:delete_docs" in wrapped_list[1].invoke({"id": 1})
        assert len(rac.shadow_events) == 2
        assert [e.outcome for e in rac.shadow_events] == ["shadow_deny", "shadow_deny"]

    def test_langgraph_middleware_sync(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:lg", "read", "table/orders")
        _grant_approved(graph, "agent:lg", "execute", "mcp/langgraph/sql_query")
        _grant_approved(graph, "user:alice", "execute", "mcp/langgraph/sql_query")
        _grant_approved(graph, "user:alice", "read", "table/orders")
        rac = RacGuard(graph, agent_id="agent:lg")
        middleware = LangGraphToolGuard(rac)

        executed: list[Any] = []

        def execute_next(req: Any) -> str:
            executed.append(req)
            return "ok"

        allowed_req = FakeLangGraphToolCallRequest(
            tool_call={"name": "sql_query", "args": {"query": "SELECT * FROM orders"}},
            state={"user_id": "user:alice"},
        )
        assert middleware.wrap_tool_call(allowed_req, execute_next) == "ok"
        assert len(executed) == 1

        # Unauthorized user in state -> denied via delegation intersection
        bob_req = FakeLangGraphToolCallRequest(
            tool_call={"name": "sql_query", "args": {"query": "SELECT * FROM orders"}},
            state={"user_id": "user:bob"},
        )
        with pytest.raises(AccessDeniedError) as exc_info:
            middleware.wrap_tool_call(bob_req, execute_next)
        assert exc_info.value.on_behalf_of == "user:bob"
        assert len(executed) == 1

        # Dict-style tool call denied on ungranted table
        denied_dict = {"name": "sql_query", "args": {"query": "DROP TABLE orders"}}
        with pytest.raises(AccessDeniedError):
            middleware.wrap_tool_call(denied_dict, execute_next)

    async def test_langgraph_middleware_async(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:lg-async", "execute", "mcp/langgraph/search")
        rac = RacGuard(graph, agent_id="agent:lg-async")
        middleware = LangGraphToolGuard(rac)

        async def async_next(req: Any) -> str:
            return f"ran:{req['name']}"

        ok_req = {"name": "search", "args": {"q": "hello"}}
        assert await middleware.wrap_tool_call(ok_req, async_next) == "ran:search"
        assert await middleware.awrap_tool_call(ok_req, async_next) == "ran:search"

        bad_req = {"name": "shell_exec", "args": {"cmd": "rm -rf /"}}
        with pytest.raises(AccessDeniedError):
            await middleware.wrap_tool_call(bad_req, async_next)
        with pytest.raises(AccessDeniedError):
            await middleware.awrap_tool_call(bad_req, async_next)


# ══════════════════════════════════════════════════════════════════════════════
# 3. Google ADK
# ══════════════════════════════════════════════════════════════════════════════


class TestGoogleADK:
    def test_adk_before_tool_callback_allow_and_deny(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:adk", "read", "table/orders")
        _grant_approved(graph, "agent:adk", "execute", "mcp/adk/run_sql")
        rac = RacGuard(graph, agent_id="agent:adk")
        cb = make_adk_before_tool_callback(rac)

        tool = FakeADKTool(name="run_sql")

        # Allowed -> returns None per Google ADK contract
        result_ok = cb(tool, {"query": "SELECT * FROM orders"}, None)
        assert result_ok is None

        # Denied -> returns structured error dict
        result_deny = cb(tool, {"query": "DELETE FROM orders"}, None)
        assert isinstance(result_deny, dict)
        assert result_deny["error"] == "access_denied"
        assert result_deny["agent"] == "agent:adk"
        assert result_deny["action"] == "delete"
        assert result_deny["resource"] == "table/orders"
        assert "denied" in result_deny["message"].lower()

    def test_adk_before_tool_callback_delegation_and_shadow(
        self, graph: PermissionGraph
    ) -> None:
        _grant_approved(graph, "agent:adk-del", "execute", "mcp/adk/send_email")
        _grant_approved(graph, "user:alice", "execute", "mcp/adk/send_email")
        # user:bob has no grant

        rac = RacGuard(graph, agent_id="agent:adk-del")
        cb = make_adk_before_tool_callback(rac)
        tool = FakeADKTool(name="send_email")

        # tool_context.user_id delegation
        assert cb(tool, {"to": "a@example.com"}, FakeADKToolContext(user_id="user:alice")) is None
        deny_bob = cb(tool, {"to": "b@example.com"}, FakeADKToolContext(user_id="user:bob"))
        assert deny_bob is not None
        assert deny_bob["error"] == "access_denied"

        # tool_context.state["user_id"] delegation
        assert (
            cb(tool, {"to": "a@example.com"}, FakeADKToolContext(state={"user_id": "user:alice"}))
            is None
        )
        deny_state_bob = cb(
            tool, {"to": "b@example.com"}, FakeADKToolContext(state={"user_id": "user:bob"})
        )
        assert deny_state_bob is not None
        assert deny_state_bob["error"] == "access_denied"

        # Shadow mode returns None even on denial
        shadow_rac = RacGuard(graph, agent_id="agent:adk-shadow", mode="shadow")
        shadow_cb = make_adk_before_tool_callback(shadow_rac)
        assert shadow_cb(tool, {}, None) is None
        assert len(shadow_rac.shadow_events) == 1


# ══════════════════════════════════════════════════════════════════════════════
# 4. OpenAI Agents SDK
# ══════════════════════════════════════════════════════════════════════════════


class TestOpenAIAgentsSDK:
    async def test_guard_openai_function_tool(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:oai", "read", "table/orders")
        _grant_approved(graph, "agent:oai", "execute", "mcp/openai/query_orders")
        rac = RacGuard(graph, agent_id="agent:oai")
        raw = FakeOpenAIFunctionTool("query_orders")
        wrapped = guard_openai_tool(raw, rac)

        assert isinstance(wrapped, GuardedOpenAITool)
        assert wrapped.name == "query_orders"
        assert wrapped.description == "Fake OpenAI tool"
        assert wrapped.params_json_schema == {"type": "object", "properties": {}}

        ctx = FakeOpenAIRunContext()
        ok_json = json.dumps({"query": "SELECT * FROM orders"})
        res = await wrapped.on_invoke_tool(ctx, ok_json)
        assert res.startswith("openai:query_orders:")

        bad_json = json.dumps({"query": "DROP TABLE orders"})
        with pytest.raises(AccessDeniedError) as exc_info:
            await wrapped.on_invoke_tool(ctx, bad_json)
        assert exc_info.value.action == "delete"
        assert exc_info.value.resource == "table/orders"

    async def test_guard_openai_plain_sync_and_async_callables(
        self, graph: PermissionGraph
    ) -> None:
        _grant_approved(graph, "agent:oai-fn", "read", "code/src/*")
        _grant_approved(graph, "agent:oai-fn", "execute", "mcp/openai/*")
        rac = RacGuard(graph, agent_id="agent:oai-fn")

        def read_file(path: str) -> str:
            """Read a source file."""
            return f"read:{path}"

        async def async_read_file(path: str) -> str:
            return f"aread:{path}"

        g_sync = guard_openai_tool(read_file, rac)
        g_async = guard_openai_tool(async_read_file, rac)

        assert g_sync.__name__ == "read_file"
        assert g_sync.__doc__ == "Read a source file."
        assert g_sync("src/main.py") == "read:src/main.py"
        assert await g_async("src/util.py") == "aread:src/util.py"

        with pytest.raises(AccessDeniedError):
            g_sync("/etc/passwd")
        with pytest.raises(AccessDeniedError):
            await g_async("../secrets/prod.env")

    def test_openai_tool_guardrail_tripwire(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:oai-gr", "execute", "api/api.stripe.com")
        _grant_approved(graph, "agent:oai-gr", "execute", "mcp/openai/call_api")
        rac = RacGuard(graph, agent_id="agent:oai-gr")
        guardrail = make_openai_tool_guardrail(rac)

        ok_decision = guardrail(None, "call_api", {"url": "https://api.stripe.com/v1/charges"})
        assert isinstance(ok_decision, GuardrailDecision)
        assert ok_decision.allowed is True
        assert ok_decision.tripwire_triggered is False
        assert ok_decision.action == "execute"
        assert ok_decision.resource == "api/api.stripe.com"

        deny_decision = guardrail(None, "call_api", json.dumps({"url": "https://evil.io/x"}))
        assert deny_decision.allowed is False
        assert deny_decision.tripwire_triggered is True
        assert deny_decision.resource == "api/evil.io"
        assert "denied" in deny_decision.reason.lower()

        # Shadow mode: allowed=False but tripwire_triggered=False
        shadow_rac = RacGuard(graph, agent_id="agent:oai-shadow", mode="shadow")
        shadow_gr = make_openai_tool_guardrail(shadow_rac)
        shadow_decision = shadow_gr(None, "call_api", {"url": "https://evil.io/x"})
        assert shadow_decision.allowed is False
        assert shadow_decision.tripwire_triggered is False
        assert len(shadow_rac.shadow_events) == 1


# ══════════════════════════════════════════════════════════════════════════════
# 5. CrewAI, PydanticAI, and Universal guard_tools
# ══════════════════════════════════════════════════════════════════════════════


class TestCrewAIPydanticAIAndUniversal:
    def test_crewai_tool_wrapper(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:crew", "execute", "mcp/crewai/web_scraper")
        rac = RacGuard(graph, agent_id="agent:crew")
        raw = FakeCrewAITool("web_scraper")
        wrapped = guard_crewai_tool(raw, rac)

        assert isinstance(wrapped, GuardedCrewAITool)
        assert wrapped.name == "web_scraper"
        assert wrapped.description == "Fake CrewAI tool"
        assert "crew:web_scraper" in wrapped._run(topic="security")
        assert "crew:web_scraper" in wrapped.run(topic="ai")
        # No double-authorization when run() delegates to _run()
        assert len(rac.events) == 2

        denied_tool = guard_crewai_tool(FakeCrewAITool("deploy_prod"), rac)
        with pytest.raises(AccessDeniedError) as exc_info:
            denied_tool.run()
        assert exc_info.value.resource == "mcp/crewai/deploy_prod"

    async def test_pydantic_ai_tool_wrapper_with_run_context(
        self, graph: PermissionGraph
    ) -> None:
        _grant_approved(graph, "agent:pai", "read", "table/invoices")
        _grant_approved(graph, "agent:pai", "execute", "mcp/pydantic_ai/*")
        _grant_approved(graph, "user:alice", "execute", "mcp/pydantic_ai/*")
        _grant_approved(graph, "user:alice", "read", "table/invoices")
        rac = RacGuard(graph, agent_id="agent:pai")

        def fetch_invoice(ctx: FakeRunContext, query: str) -> str:
            """Fetch invoice rows."""
            return f"rows:{ctx.deps.user_id}:{query}"

        async def async_fetch_invoice(ctx: FakeRunContext, query: str) -> str:
            return f"arows:{ctx.deps.user_id}:{query}"

        guarded_sync = guard_pydantic_ai_tool(
            fetch_invoice,
            rac,
            extractor=extract_sql_resource("query"),
        )
        guarded_async = guard_pydantic_ai_tool(async_fetch_invoice, rac)

        assert guarded_sync.__name__ == "fetch_invoice"
        assert guarded_sync.__doc__ == "Fetch invoice rows."

        alice_ctx = FakeRunContext(deps=FakePydanticDeps(user_id="user:alice"))
        bob_ctx = FakeRunContext(deps=FakePydanticDeps(user_id="user:bob"))

        assert "rows:user:alice" in guarded_sync(alice_ctx, "SELECT * FROM invoices")
        assert "arows:user:alice" in await guarded_async(alice_ctx, "SELECT id FROM invoices")

        with pytest.raises(AccessDeniedError) as exc_info:
            guarded_sync(bob_ctx, "SELECT * FROM invoices")
        assert exc_info.value.on_behalf_of == "user:bob"

        with pytest.raises(AccessDeniedError):
            await guarded_async(alice_ctx, "DELETE FROM invoices")

    async def test_universal_guard_tools_auto_detection(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:uni", "read", "table/orders")
        _grant_approved(graph, "agent:uni", "execute", "mcp/*")
        _grant_approved(graph, "user:alice", "execute", "mcp/*")
        _grant_approved(graph, "agent:uni", "execute", "mcp/crewai/summarize")
        _grant_approved(graph, "agent:uni", "execute", "mcp/openai/ping")
        _grant_approved(graph, "user:alice", "read", "table/orders")

        events: list[GuardEvent] = []

        lc_tool = FakeLangChainTool("lc_sql")
        oai_tool = FakeOpenAIFunctionTool("oai_sql")
        crew_tool = FakeCrewAITool("summarize")

        def pai_tool(ctx: FakeRunContext, query: str) -> str:
            return f"pai:{query}"

        def plain_tool(msg: str) -> str:
            return f"pong:{msg}"

        plain_tool.__name__ = "ping"

        wrapped = guard_tools(
            [lc_tool, oai_tool, crew_tool, pai_tool, plain_tool],
            graph,
            agent_id="agent:uni",
            mode="enforce",
            framework="auto",
            audit_hook=events.append,
        )

        assert isinstance(wrapped[0], GuardedLangChainTool)
        assert isinstance(wrapped[1], GuardedOpenAITool)
        assert isinstance(wrapped[2], GuardedCrewAITool)
        assert callable(wrapped[3])
        assert callable(wrapped[4])

        assert "sync:lc_sql" in wrapped[0].invoke({"query": "SELECT * FROM orders"})
        assert "openai:oai_sql" in await wrapped[1].on_invoke_tool(
            None, json.dumps({"query": "SELECT * FROM orders"})
        )
        assert "crew:summarize" in wrapped[2].run(text="hello")
        alice_ctx = FakeRunContext(deps=FakePydanticDeps(user_id="user:alice"))
        assert wrapped[3](alice_ctx, "SELECT * FROM orders") == "pai:SELECT * FROM orders"
        assert wrapped[4]("hi") == "pong:hi"
        assert len(events) == 5
        assert all(e.allowed for e in events)

        with pytest.raises(ValueError, match="Unsupported framework"):
            guard_tools([plain_tool], graph, agent_id="agent:uni", framework="unknown_fw")
