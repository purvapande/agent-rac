"""Zero-dependency agent framework tool adapters for ``RacGuard``.

Provides duck-typed / protocol-based runtime authorization wrappers and
middleware for popular Python agent frameworks without requiring any
third-party framework package to be installed:

- **LangChain / LangGraph**: :func:`guard_langchain_tool`,
  :func:`guard_langchain_tools`, and :class:`LangGraphToolGuard`.
- **Google ADK**: :func:`make_adk_before_tool_callback`.
- **OpenAI Agents SDK**: :func:`guard_openai_tool` and
  :func:`make_openai_tool_guardrail`.
- **CrewAI**: :func:`guard_crewai_tool`.
- **PydanticAI**: :func:`guard_pydantic_ai_tool`.
- **Universal**: :func:`guard_tools` with ``framework="auto"`` detection.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
import json
import logging
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Mapping
from typing import Any

from pydantic import BaseModel

from ..guard import (
    AccessDeniedError,
    GuardEvent,
    GuardMode,
    OnBehalfOfResolver,
    RacGuard,
    ResourceExtractor,
    _build_extractor_kwargs,
    _norm_action,
    _resolve_on_behalf_of,
    extract_file_resource,
    extract_http_resource,
    looks_like_sql,
    parse_sql_resources,
)

logger = logging.getLogger(__name__)

ResourceMapping = Mapping[str, str | tuple[str, str]]


class GuardrailDecision(BaseModel):
    """Structured authorization decision returned by OpenAI tool guardrails."""

    allowed: bool
    tripwire_triggered: bool
    reason: str = ""
    action: str
    resource: str


# ── Resource derivation & authorization helpers ────────────────────────────


def _merge_call_kwargs(
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Flatten a single dict/mapping positional input with explicit kwargs."""
    merged: dict[str, Any] = {}
    if len(args) == 1 and isinstance(args[0], Mapping):
        merged.update(args[0])
    if kwargs:
        merged.update(kwargs)
    return merged


def _infer_file_action(
    tool_name: str, default_action: str, arguments: Mapping[str, Any] | None = None
) -> str:
    from ..argument_rules import infer_file_action

    norm_default = _norm_action(default_action)
    if norm_default != "execute":
        return norm_default
    return infer_file_action(tool_name, arguments)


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


def _iter_framework_arg_items(
    args: tuple[Any, ...],
    kw: Mapping[str, Any],
    *,
    max_depth: int = 8,
) -> tuple[list[tuple[str, Any]], list[str]]:
    """Recursively collect ``(key, value)`` pairs and bare positional strings (B4, B5)."""
    kv_items: list[tuple[str, Any]] = []
    bare_strings: list[str] = []

    def _walk(obj: Any, depth: int, parent_key: str | None = None) -> None:
        if depth <= 0 or obj is None:
            return
        if isinstance(obj, Mapping):
            # Unwrap LangChain ToolCall shape: {"name": ..., "args": {...}, "type": "tool_call"}
            if isinstance(obj.get("args"), Mapping) and "name" in obj:
                _walk(obj["args"], depth - 1)
            for raw_k, val in obj.items():
                k = str(raw_k).strip()
                if isinstance(val, Mapping):
                    _walk(val, depth - 1, k)
                elif isinstance(val, (list, tuple)):
                    for elem in val:
                        if isinstance(elem, Mapping):
                            _walk(elem, depth - 1, k)
                        else:
                            kv_items.append((k, elem))
                else:
                    kv_items.append((k, val))
        elif isinstance(obj, str):
            if parent_key is not None:
                kv_items.append((parent_key, obj))
            else:
                bare_strings.append(obj)

    for arg in args:
        _walk(arg, max_depth)
    _walk(kw, max_depth)
    return kv_items, bare_strings


def _derive_all_tool_action_resources(
    tool_name: str,
    args: tuple[Any, ...] = (),
    kwargs: Mapping[str, Any] | None = None,
    *,
    server_name: str = "tools",
    default_action: str = "execute",
    resource_map: ResourceMapping | None = None,
    extractor: ResourceExtractor | None = None,
) -> list[tuple[str, str]]:
    """Deterministically derive ALL ``(action, resource)`` pairs for a framework tool call (A7, B4, B5)."""
    from ..argument_rules import RESOURCE_KEYS, classify_items
    from ..mcp_proxy import map_resource_uri

    kw = _merge_call_kwargs(args, kwargs)
    norm_default = _norm_action(default_action)

    if extractor is not None:
        extract_all = getattr(extractor, "_extract_all", None)
        if callable(extract_all):
            return [(_norm_action(a), r.strip()) for a, r in extract_all(args, kw)]
        raw_action, raw_resource = extractor(args, kw)
        return [(_norm_action(raw_action), raw_resource.strip())]

    if resource_map and tool_name in resource_map:
        mapped = resource_map[tool_name]
        if isinstance(mapped, tuple):
            return [(_norm_action(mapped[0]), mapped[1].strip())]
        return [(norm_default, mapped.strip())]

    derived: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _push(act: str, res: str) -> None:
        pair = (_norm_action(act), res.strip())
        if pair not in seen:
            seen.add(pair)
            derived.append(pair)

    sql_tool = any(h in (tool_name or "").strip().lower() for h in _SQL_TOOL_HINTS)
    file_action = _infer_file_action(tool_name, norm_default, kw)
    kv_items, bare_strings = _iter_framework_arg_items(args, kw)

    # Check ALL recognized arguments, never short-circuit on the first match (B4)
    for kind, value in classify_items(kv_items, sql_tool=sql_tool):
        if kind == "sql":
            for a, r in parse_sql_resources(value):
                _push(a, r)
        elif value.lower().startswith("file:"):
            _push(file_action, map_resource_uri(value))
        elif kind == "file":
            _push(*extract_file_resource("path", action=file_action)((), {"path": value}))
        elif kind == "url" or value.lower().startswith(("http://", "https://", "//")):
            _push(*extract_http_resource("url", action=norm_default)((), {"url": value}))

    # Also inspect bare positional string arguments for SQL/URLs/file URIs (B5)
    for raw_s in bare_strings:
        cleaned = raw_s.lstrip("\ufeff\u200b\u200c\u200d\u2060").strip()
        if not cleaned:
            continue
        low_s = cleaned.lower()
        if sql_tool or looks_like_sql(cleaned):
            for a, r in parse_sql_resources(cleaned):
                _push(a, r)
        elif low_s.startswith(("http://", "https://", "//")):
            a, r = extract_http_resource("url", action=norm_default)((), {"url": cleaned})
            _push(a, r)
        elif low_s.startswith("file:"):
            _push(file_action, map_resource_uri(cleaned))

    # Resources named by the tool's own parameters (``path``, ``url``, ``query``) stand in for
    # the tool. Anything merely recognised in a value is checked in addition to the tool:
    # otherwise a URL in a memo field would replace the check on ``transfer_funds``.
    if derived and any(str(k).strip().lower() in RESOURCE_KEYS for k, _ in kv_items):
        return derived
    return [*derived, (norm_default, _tool_resource(tool_name, server_name))]


def _tool_resource(tool_name: str, server_name: str) -> str:
    name = tool_name.strip() or "unknown_tool"
    server = (server_name or "").strip()
    return f"mcp/{server}/{name}" if server else f"mcp/{name}"


def _derive_tool_action_resource(
    tool_name: str,
    args: tuple[Any, ...] = (),
    kwargs: Mapping[str, Any] | None = None,
    *,
    server_name: str = "tools",
    default_action: str = "execute",
    resource_map: ResourceMapping | None = None,
    extractor: ResourceExtractor | None = None,
) -> tuple[str, str]:
    """Deterministically derive ``(action, resource)`` for a framework tool call."""
    return _derive_all_tool_action_resources(
        tool_name,
        args,
        kwargs,
        server_name=server_name,
        default_action=default_action,
        resource_map=resource_map,
        extractor=extractor,
    )[0]


def _get_tool_name(tool: Any) -> str:
    if isinstance(tool, str):
        return tool
    for attr in ("name", "__name__"):
        val = getattr(tool, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return type(tool).__name__


def _extract_user_id_from_context(ctx: Any) -> str | None:
    """Best-effort extraction of ``user_id`` from framework context objects."""
    if ctx is None:
        return None
    if isinstance(ctx, Mapping):
        uid = ctx.get("user_id")
        return str(uid) if isinstance(uid, str) and uid.strip() else None

    uid = getattr(ctx, "user_id", None)
    if isinstance(uid, str) and uid.strip():
        return uid.strip()

    state = getattr(ctx, "state", None)
    if isinstance(state, Mapping):
        state_uid = state.get("user_id")
        if isinstance(state_uid, str) and state_uid.strip():
            return state_uid.strip()

    for nested_attr in ("deps", "context"):
        nested = getattr(ctx, nested_attr, None)
        if nested is not None and nested is not ctx:
            nested_uid = _extract_user_id_from_context(nested)
            if nested_uid:
                return nested_uid
    return None


def _parse_json_or_mapping(raw: Any) -> tuple[tuple[Any, ...], dict[str, Any]]:
    if raw is None:
        return (), {}
    if isinstance(raw, Mapping):
        return (), dict(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return (), parsed
            except json.JSONDecodeError:
                pass
        return (raw,), {}
    return (raw,), {}


def _evaluate_tool_call(
    guard: RacGuard,
    tool_name: str,
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any] | None,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    resource_map: ResourceMapping | None = None,
    server_name: str = "tools",
    on_behalf_of: OnBehalfOfResolver = None,
    context_user_id: str | None = None,
) -> tuple[bool, bool, str, str, str | None, str | None]:
    """Evaluate a tool call against ``guard`` and emit a ``GuardEvent``.

    Returns ``(allowed, should_block, derived_action, derived_resource, resolved_obo, reason)``.
    """
    merged_kwargs = _merge_call_kwargs(args, kwargs)
    if on_behalf_of is not None:
        resolved_obo = _resolve_on_behalf_of(on_behalf_of, args, merged_kwargs)
    elif context_user_id is not None:
        resolved_obo = context_user_id
    else:
        resolved_obo = _resolve_on_behalf_of(guard._default_on_behalf_of, args, merged_kwargs)

    parse_error_reason: str | None = None
    derived_pairs: list[tuple[str, str]]
    if resource is not None and extractor is None:
        derived_pairs = [(_norm_action(action), resource.strip())]
    else:
        try:
            derived_pairs = _derive_all_tool_action_resources(
                tool_name,
                args,
                merged_kwargs,
                server_name=server_name,
                default_action=action,
                resource_map=resource_map,
                extractor=extractor,
            )
        except (ValueError, TypeError) as exc:
            derived_pairs = [(_norm_action(action), _tool_resource(tool_name, server_name))]
            parse_error_reason = (
                f"Failed to deterministically parse tool arguments (fail-closed): {exc}"
            )

    from ..activity import approval_transaction, current_run_id

    denied_pair: tuple[str, str] | None = None
    review_pair: tuple[str, str] | None = None
    if parse_error_reason is not None:
        denied_pair = derived_pairs[0]
    else:
        # A Review grant on the tool itself holds even when its arguments name resources.
        tool_pair = ("execute", _tool_resource(tool_name, server_name))
        tool_only_review = resource is None and tool_pair not in derived_pairs
        with approval_transaction() as approvals:
            for pair in [*derived_pairs, *([tool_pair] if tool_only_review else [])]:
                decision, _ = guard._decide(
                    *pair, on_behalf_of=resolved_obo, arguments=merged_kwargs
                )
                if decision == "approval_required":
                    review_pair = review_pair or pair
                elif decision != "allow" and pair in derived_pairs:
                    denied_pair = pair
                    break
            if denied_pair is None:
                parse_error_reason = guard._column_refusal(derived_pairs, merged_kwargs)
                if parse_error_reason is not None:
                    denied_pair = derived_pairs[0]
            if denied_pair is None and review_pair is None:
                approvals.commit()
        if denied_pair is not None:
            review_pair = None
        elif review_pair is not None:
            denied_pair = review_pair
            if guard.mode == "enforce":
                guard._record_run_step(
                    current_run_id(),
                    action=review_pair[0],
                    resource=review_pair[1],
                    outcome="approval_required",
                    arguments=merged_kwargs,
                )

    if denied_pair is None:
        derived_action, derived_resource = derived_pairs[0]
        event = GuardEvent(
            agent_id=guard.agent_id,
            action=derived_action,
            resource=derived_resource,
            on_behalf_of=resolved_obo,
            mode=guard.mode,
            outcome="allow",
            allowed=True,
            function_name=tool_name,
        )
        guard._emit_event(event)
        return True, False, derived_action, derived_resource, resolved_obo, None

    derived_action, derived_resource = denied_pair
    reason = parse_error_reason or (
        f"Agent {guard.agent_id!r} denied {derived_action!r} on {derived_resource!r}"
        + (": human approval required" if review_pair is not None else "")
        + (f" (on_behalf_of={resolved_obo!r})" if resolved_obo else "")
    )
    if guard.mode == "shadow":
        event = GuardEvent(
            agent_id=guard.agent_id,
            action=derived_action,
            resource=derived_resource,
            on_behalf_of=resolved_obo,
            mode="shadow",
            outcome="shadow_deny",
            allowed=False,
            function_name=tool_name,
            reason=reason,
        )
        guard._emit_event(event)
        logger.warning("RAC shadow denial: %s", reason)
        return False, False, derived_action, derived_resource, resolved_obo, reason

    event = GuardEvent(
        agent_id=guard.agent_id,
        action=derived_action,
        resource=derived_resource,
        on_behalf_of=resolved_obo,
        mode="enforce",
        outcome="deny",
        allowed=False,
        function_name=tool_name,
        reason=reason,
    )
    guard._emit_event(event)
    logger.warning("RAC access denied: %s", reason)
    return False, True, derived_action, derived_resource, resolved_obo, reason


def _enforce_or_raise(
    guard: RacGuard,
    tool_name: str,
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any] | None,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    resource_map: ResourceMapping | None = None,
    server_name: str = "tools",
    on_behalf_of: OnBehalfOfResolver = None,
    context_user_id: str | None = None,
) -> None:
    _, should_block, derived_action, derived_resource, resolved_obo, reason = _evaluate_tool_call(
        guard,
        tool_name,
        args,
        kwargs,
        action=action,
        resource=resource,
        extractor=extractor,
        resource_map=resource_map,
        server_name=server_name,
        on_behalf_of=on_behalf_of,
        context_user_id=context_user_id,
    )
    if should_block:
        raise AccessDeniedError(
            reason or f"Access denied for {guard.agent_id!r}",
            agent_id=guard.agent_id,
            action=derived_action,
            resource=derived_resource,
            on_behalf_of=resolved_obo,
        )


# ── LangChain / LangGraph ──────────────────────────────────────────────────

# B20: ids of guarded LangChain tools whose current call was already authorized by an outer
# entry point (invoke/run/batch/...), so the inner guarded func/_run does not double-check.
_LC_AUTHORIZED: contextvars.ContextVar[frozenset[int]] = contextvars.ContextVar(
    "rac_lc_authorized", default=frozenset()
)
_LC_INNER_ENTRY_POINTS = ("func", "coroutine", "_run", "_arun")
_LC_GUARD_MARKER = "__rac_guarded_tool_id__"


def _lc_is_authorized(tool_id: int) -> bool:
    return tool_id in _LC_AUTHORIZED.get()


def _lc_mark_authorized(tool_id: int) -> contextvars.Token[frozenset[int]]:
    return _LC_AUTHORIZED.set(_LC_AUTHORIZED.get() | {tool_id})


class GuardedLangChainTool:
    """Proxy wrapping a LangChain ``BaseTool``-like object with ``RacGuard``."""

    def __init__(
        self,
        tool: Any,
        guard: RacGuard,
        *,
        action: str = "execute",
        resource: str | None = None,
        extractor: ResourceExtractor | None = None,
        on_behalf_of: OnBehalfOfResolver = None,
        server_name: str = "langchain",
        resource_map: ResourceMapping | None = None,
    ) -> None:
        self._tool = tool
        self._rac_guard = guard
        self._action = action
        self._resource = resource
        self._extractor = extractor
        self._on_behalf_of = on_behalf_of
        self._server_name = server_name
        self._resource_map = resource_map

        self.name: str = _get_tool_name(tool)
        self.description: str = getattr(tool, "description", "") or ""
        self.args_schema: Any = getattr(tool, "args_schema", None)
        self._install_inner_guards()

    def __getattr__(self, attr: str) -> Any:
        return getattr(self._tool, attr)

    # B20: guard the tool's own execution entry points (StructuredTool.func / .coroutine and
    # BaseTool._run / ._arun) so EVERY path (tool.func(...), batch/stream/transform on the raw
    # tool, with_config/bind/pipe, astream_events, ...) is checked per call.
    def _make_inner_guard(self, original: Callable[..., Any]) -> Callable[..., Any]:
        tool_id = id(self._tool)
        outer = self

        if inspect.iscoroutinefunction(original):

            @functools.wraps(original)
            async def async_guarded(*args: Any, **kwargs: Any) -> Any:
                if not _lc_is_authorized(tool_id):
                    outer._authorize(args, kwargs)
                token = _lc_mark_authorized(tool_id)
                try:
                    return await original(*args, **kwargs)
                finally:
                    _LC_AUTHORIZED.reset(token)

            setattr(async_guarded, _LC_GUARD_MARKER, tool_id)
            return async_guarded

        @functools.wraps(original)
        def sync_guarded(*args: Any, **kwargs: Any) -> Any:
            if not _lc_is_authorized(tool_id):
                outer._authorize(args, kwargs)
            token = _lc_mark_authorized(tool_id)
            try:
                return original(*args, **kwargs)
            finally:
                _LC_AUTHORIZED.reset(token)

        setattr(sync_guarded, _LC_GUARD_MARKER, tool_id)
        return sync_guarded

    def _install_inner_guards(self) -> None:
        self._inner_guards: dict[str, Callable[..., Any]] = {}
        for attr in _LC_INNER_ENTRY_POINTS:
            try:
                original = getattr(self._tool, attr, None)
            except Exception:  # noqa: BLE001, S112 - unreadable attribute: nothing to guard
                continue
            if original is None or not callable(original):
                continue
            if getattr(original, _LC_GUARD_MARKER, None) is not None:
                self._inner_guards[attr] = original
                continue
            guarded = self._make_inner_guard(original)
            self._inner_guards[attr] = guarded
            try:
                setattr(self._tool, attr, guarded)
            except Exception:  # noqa: BLE001
                try:
                    object.__setattr__(self._tool, attr, guarded)
                except Exception:  # noqa: BLE001
                    logger.warning(
                        "RAC could not install guard on %s.%s; direct calls on the raw tool "
                        "are not protected (use the guarded wrapper)",
                        type(self._tool).__name__,
                        attr,
                    )

    @property
    def func(self) -> Callable[..., Any] | None:
        return self._inner_guards.get("func")

    @property
    def coroutine(self) -> Callable[..., Any] | None:
        return self._inner_guards.get("coroutine")

    def _authorized_scope(self) -> contextvars.Token[frozenset[int]]:
        return _lc_mark_authorized(id(self._tool))

    def _authorize_input(self, input: Any, **kwargs: Any) -> None:
        auth_args, auth_kwargs = _parse_json_or_mapping(input)
        auth_kwargs.update(kwargs)
        self._authorize(auth_args, auth_kwargs)

    def _authorize(self, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> None:
        _enforce_or_raise(
            self._rac_guard,
            self.name,
            args,
            kwargs,
            action=self._action,
            resource=self._resource,
            extractor=self._extractor,
            resource_map=self._resource_map,
            server_name=self._server_name,
            on_behalf_of=self._on_behalf_of,
        )

    def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        self._authorize_input(input, **kwargs)
        token = self._authorized_scope()
        try:
            return self._invoke_unchecked(input, config, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    def _invoke_unchecked(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        if hasattr(self._tool, "invoke"):
            if config is not None:
                return self._tool.invoke(input, config, **kwargs)
            return self._tool.invoke(input, **kwargs)
        if hasattr(self._tool, "run"):
            return self._tool.run(input, **kwargs)
        if isinstance(input, Mapping):
            return self._tool._run(**input, **kwargs)
        return self._tool._run(input, **kwargs)

    async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        self._authorize_input(input, **kwargs)
        token = self._authorized_scope()
        try:
            return await self._ainvoke_unchecked(input, config, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    async def _ainvoke_unchecked(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        if hasattr(self._tool, "ainvoke"):
            if config is not None:
                return await self._tool.ainvoke(input, config, **kwargs)
            return await self._tool.ainvoke(input, **kwargs)
        if hasattr(self._tool, "_arun"):
            if isinstance(input, Mapping):
                return await self._tool._arun(**input, **kwargs)
            return await self._tool._arun(input, **kwargs)
        return self._invoke_unchecked(input, config, **kwargs)

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        token = self._authorized_scope()
        try:
            return self._tool._run(*args, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    async def _arun(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        token = self._authorized_scope()
        try:
            if hasattr(self._tool, "_arun"):
                return await self._tool._arun(*args, **kwargs)
            return self._tool._run(*args, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    def run(self, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
        auth_args, auth_kwargs = _parse_json_or_mapping(tool_input)
        auth_args = auth_args + args
        auth_kwargs.update(kwargs)
        self._authorize(auth_args, auth_kwargs)
        token = self._authorized_scope()
        try:
            if hasattr(self._tool, "run"):
                return self._tool.run(tool_input, *args, **kwargs)
            if isinstance(tool_input, Mapping):
                return self._tool._run(*args, **tool_input, **kwargs)
            return self._tool._run(tool_input, *args, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    async def arun(self, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
        auth_args, auth_kwargs = _parse_json_or_mapping(tool_input)
        auth_args = auth_args + args
        auth_kwargs.update(kwargs)
        self._authorize(auth_args, auth_kwargs)
        token = self._authorized_scope()
        try:
            if hasattr(self._tool, "arun"):
                return await self._tool.arun(tool_input, *args, **kwargs)
            if hasattr(self._tool, "_arun"):
                if isinstance(tool_input, Mapping):
                    return await self._tool._arun(*args, **tool_input, **kwargs)
                return await self._tool._arun(tool_input, *args, **kwargs)
            if hasattr(self._tool, "run"):
                return self._tool.run(tool_input, *args, **kwargs)
            if isinstance(tool_input, Mapping):
                return self._tool._run(*args, **tool_input, **kwargs)
            return self._tool._run(tool_input, *args, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        token = self._authorized_scope()
        try:
            if callable(self._tool):
                return self._tool(*args, **kwargs)
            if hasattr(self._tool, "invoke") and len(args) == 1 and not kwargs:
                return self._tool.invoke(args[0])
            return self._tool._run(*args, **kwargs)
        finally:
            _LC_AUTHORIZED.reset(token)

    # ── B20: Runnable batch / stream / transform entry points ─────────────

    @staticmethod
    def _batch_configs(config: Any, n: int) -> list[Any]:
        if isinstance(config, (list, tuple)):
            if len(config) != n:
                msg = "config list length must match inputs length"
                raise ValueError(msg)
            return list(config)
        return [config] * n

    def batch(
        self,
        inputs: Iterable[Any],
        config: Any = None,
        *,
        return_exceptions: bool = False,
        **kwargs: Any,
    ) -> list[Any]:
        """Authorize EVERY input before running any of them, then run each guarded."""
        items = list(inputs)
        configs = self._batch_configs(config, len(items))
        if not return_exceptions:
            for item in items:
                self._authorize_input(item, **kwargs)
            token = self._authorized_scope()
            try:
                return [
                    self._invoke_unchecked(item, cfg, **kwargs)
                    for item, cfg in zip(items, configs, strict=True)
                ]
            finally:
                _LC_AUTHORIZED.reset(token)
        out: list[Any] = []
        for item, cfg in zip(items, configs, strict=True):
            try:
                out.append(self.invoke(item, cfg, **kwargs))
            except Exception as exc:  # noqa: BLE001
                out.append(exc)
        return out

    async def abatch(
        self,
        inputs: Iterable[Any],
        config: Any = None,
        *,
        return_exceptions: bool = False,
        **kwargs: Any,
    ) -> list[Any]:
        items = list(inputs)
        configs = self._batch_configs(config, len(items))
        if not return_exceptions:
            for item in items:
                self._authorize_input(item, **kwargs)
            token = self._authorized_scope()
            try:
                return [
                    await self._ainvoke_unchecked(item, cfg, **kwargs)
                    for item, cfg in zip(items, configs, strict=True)
                ]
            finally:
                _LC_AUTHORIZED.reset(token)
        out: list[Any] = []
        for item, cfg in zip(items, configs, strict=True):
            try:
                out.append(await self.ainvoke(item, cfg, **kwargs))
            except Exception as exc:  # noqa: BLE001
                out.append(exc)
        return out

    def batch_as_completed(
        self,
        inputs: Iterable[Any],
        config: Any = None,
        *,
        return_exceptions: bool = False,
        **kwargs: Any,
    ) -> Iterator[tuple[int, Any]]:
        results = self.batch(inputs, config, return_exceptions=return_exceptions, **kwargs)
        yield from enumerate(results)

    async def abatch_as_completed(
        self,
        inputs: Iterable[Any],
        config: Any = None,
        *,
        return_exceptions: bool = False,
        **kwargs: Any,
    ) -> AsyncIterator[tuple[int, Any]]:
        results = await self.abatch(inputs, config, return_exceptions=return_exceptions, **kwargs)
        for i, r in enumerate(results):
            yield i, r

    def stream(self, input: Any, config: Any = None, **kwargs: Any) -> Iterator[Any]:
        yield self.invoke(input, config, **kwargs)

    async def astream(self, input: Any, config: Any = None, **kwargs: Any) -> AsyncIterator[Any]:
        yield await self.ainvoke(input, config, **kwargs)

    @staticmethod
    def _combine_chunks(chunks: list[Any]) -> Any:
        if len(chunks) == 1:
            return chunks[0]
        if chunks and all(isinstance(c, Mapping) for c in chunks):
            merged: dict[str, Any] = {}
            for c in chunks:
                merged.update(c)
            return merged
        if chunks and all(isinstance(c, str) for c in chunks):
            return "".join(chunks)
        msg = "Cannot combine streamed tool input chunks for authorization (fail-closed)"
        raise TypeError(msg)

    def transform(self, input: Iterable[Any], config: Any = None, **kwargs: Any) -> Iterator[Any]:
        """Collect all input chunks, authorize each chunk AND the combined input, then run."""
        chunks = list(input)
        if not chunks:
            return
        if len(chunks) > 1:
            for c in chunks:
                self._authorize_input(c, **kwargs)
        combined = self._combine_chunks(chunks)
        yield self.invoke(combined, config, **kwargs)

    async def atransform(
        self, input: Any, config: Any = None, **kwargs: Any
    ) -> AsyncIterator[Any]:
        chunks: list[Any] = []
        if hasattr(input, "__aiter__"):
            async for c in input:
                chunks.append(c)
        else:
            chunks.extend(input)
        if not chunks:
            return
        if len(chunks) > 1:
            for c in chunks:
                self._authorize_input(c, **kwargs)
        combined = self._combine_chunks(chunks)
        yield await self.ainvoke(combined, config, **kwargs)

    def astream_events(self, input: Any, *args: Any, **kwargs: Any) -> Any:
        self._authorize_input(input)
        return self._tool.astream_events(input, *args, **kwargs)

    def astream_log(self, input: Any, *args: Any, **kwargs: Any) -> Any:
        self._authorize_input(input)
        return self._tool.astream_log(input, *args, **kwargs)


def guard_langchain_tool(
    tool: Any,
    guard: RacGuard,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    server_name: str = "langchain",
    resource_map: ResourceMapping | None = None,
) -> GuardedLangChainTool:
    """Wrap a LangChain ``BaseTool``-like object with ``RacGuard`` enforcement."""
    return GuardedLangChainTool(
        tool,
        guard,
        action=action,
        resource=resource,
        extractor=extractor,
        on_behalf_of=on_behalf_of,
        server_name=server_name,
        resource_map=resource_map,
    )


def guard_langchain_tools(
    tools: Iterable[Any],
    guard: RacGuard,
    *,
    action: str = "execute",
    resource_map: ResourceMapping | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    server_name: str = "langchain",
) -> list[GuardedLangChainTool]:
    """Wrap an iterable of LangChain ``BaseTool``-like objects with ``RacGuard``."""
    return [
        guard_langchain_tool(
            t,
            guard,
            action=action,
            extractor=extractor,
            on_behalf_of=on_behalf_of,
            server_name=server_name,
            resource_map=resource_map,
        )
        for t in tools
    ]


def _parse_langgraph_request(request: Any) -> tuple[str, tuple[Any, ...], dict[str, Any], str | None]:
    """Extract ``(tool_name, args, kwargs, context_user_id)`` from a LangGraph request."""
    context_user_id = _extract_user_id_from_context(request)

    tool_call = getattr(request, "tool_call", None)
    if isinstance(tool_call, Mapping):
        tool_name = str(tool_call.get("name") or _get_tool_name(getattr(request, "tool", "tool")))
        raw_args = tool_call.get("args")
        if raw_args is None:
            raw_args = tool_call.get("arguments")
        args, kwargs = _parse_json_or_mapping(raw_args)
        return tool_name, args, kwargs, context_user_id

    if isinstance(request, Mapping):
        if "tool_call" in request and isinstance(request["tool_call"], Mapping):
            tc = request["tool_call"]
            tool_name = str(tc.get("name", "unknown_tool"))
            raw_args = tc.get("args", tc.get("arguments"))
            args, kwargs = _parse_json_or_mapping(raw_args)
            return tool_name, args, kwargs, context_user_id
        tool_name = str(request.get("name", "unknown_tool"))
        raw_args = request.get("args", request.get("arguments"))
        args, kwargs = _parse_json_or_mapping(raw_args)
        return tool_name, args, kwargs, context_user_id

    tool_name = _get_tool_name(request)
    raw_args = getattr(request, "args", getattr(request, "arguments", None))
    args, kwargs = _parse_json_or_mapping(raw_args)
    return tool_name, args, kwargs, context_user_id


class LangGraphToolGuard:
    """Middleware callable for LangGraph ``ToolNode`` / tool-call execution hooks."""

    def __init__(
        self,
        guard: RacGuard,
        *,
        action: str = "execute",
        resource_map: ResourceMapping | None = None,
        extractor: ResourceExtractor | None = None,
        on_behalf_of: OnBehalfOfResolver = None,
        server_name: str = "langgraph",
    ) -> None:
        self._rac_guard = guard
        self._action = action
        self._resource_map = resource_map
        self._extractor = extractor
        self._on_behalf_of = on_behalf_of
        self._server_name = server_name

    def _authorize_request(self, tool_call_request: Any) -> None:
        tool_name, args, kwargs, ctx_uid = _parse_langgraph_request(tool_call_request)
        _enforce_or_raise(
            self._rac_guard,
            tool_name,
            args,
            kwargs,
            action=self._action,
            extractor=self._extractor,
            resource_map=self._resource_map,
            server_name=self._server_name,
            on_behalf_of=self._on_behalf_of,
            context_user_id=ctx_uid,
        )

    def wrap_tool_call(
        self,
        tool_call_request: Any,
        execute_next: Callable[[Any], Any],
    ) -> Any:
        """Authorize a LangGraph tool call before invoking ``execute_next``.

        Supports both synchronous and asynchronous ``execute_next`` callables:
        when ``execute_next`` is async, returns the awaitable from ``execute_next``
        after authorization succeeds.
        """
        self._authorize_request(tool_call_request)
        return execute_next(tool_call_request)

    async def awrap_tool_call(
        self,
        tool_call_request: Any,
        execute_next: Callable[[Any], Any],
    ) -> Any:
        """Async variant of :meth:`wrap_tool_call`."""
        self._authorize_request(tool_call_request)
        result = execute_next(tool_call_request)
        if inspect.isawaitable(result):
            return await result
        return result

    def __call__(
        self,
        tool_call_request: Any,
        execute_next: Callable[[Any], Any],
    ) -> Any:
        return self.wrap_tool_call(tool_call_request, execute_next)


# ── Google ADK ─────────────────────────────────────────────────────────────


def make_adk_before_tool_callback(
    guard: RacGuard,
    *,
    resource_map: ResourceMapping | None = None,
    extractor: ResourceExtractor | None = None,
    server_name: str = "adk",
    default_action: str = "execute",
    on_behalf_of: OnBehalfOfResolver = None,
) -> Callable[[Any, dict[str, Any] | None, Any], dict[str, Any] | None]:
    """Return a Google ADK ``before_tool_callback`` enforcing ``guard``.

    Follows the Google ADK callback contract:
    - Returns ``None`` when the tool call is permitted (or in ``shadow`` mode).
    - Returns a structured error dict when denied in ``enforce`` mode so ADK
      short-circuits tool execution cleanly.
    - Extracts ``on_behalf_of`` from ``tool_context.user_id`` or
      ``tool_context.state.get("user_id")`` when present.
    """

    def before_tool_callback(
        tool: Any,
        args: dict[str, Any] | None,
        tool_context: Any = None,
    ) -> dict[str, Any] | None:
        tool_name = _get_tool_name(tool)
        call_args, call_kwargs = _parse_json_or_mapping(args)
        ctx_uid = _extract_user_id_from_context(tool_context)

        _, should_block, derived_action, derived_resource, _, reason = _evaluate_tool_call(
            guard,
            tool_name,
            call_args,
            call_kwargs,
            action=default_action,
            extractor=extractor,
            resource_map=resource_map,
            server_name=server_name,
            on_behalf_of=on_behalf_of,
            context_user_id=ctx_uid,
        )
        if not should_block:
            return None
        return {
            "error": "access_denied",
            "message": reason or f"Access denied for {guard.agent_id!r}",
            "agent": guard.agent_id,
            "action": derived_action,
            "resource": derived_resource,
        }

    return before_tool_callback


# ── OpenAI Agents SDK ──────────────────────────────────────────────────────


class GuardedOpenAITool:
    """Proxy wrapping an OpenAI Agents SDK ``FunctionTool``-like object."""

    def __init__(
        self,
        tool: Any,
        guard: RacGuard,
        *,
        action: str = "execute",
        resource: str | None = None,
        extractor: ResourceExtractor | None = None,
        on_behalf_of: OnBehalfOfResolver = None,
        server_name: str = "openai",
        resource_map: ResourceMapping | None = None,
    ) -> None:
        self._tool = tool
        self._rac_guard = guard
        self._action = action
        self._resource = resource
        self._extractor = extractor
        self._on_behalf_of = on_behalf_of
        self._server_name = server_name
        self._resource_map = resource_map

        self.name: str = _get_tool_name(tool)
        self.description: str = getattr(tool, "description", "") or ""
        self.params_json_schema: Any = getattr(tool, "params_json_schema", None)

    def __getattr__(self, attr: str) -> Any:
        return getattr(self._tool, attr)

    def on_invoke_tool(self, ctx: Any, args_input: Any, *extra: Any, **extra_kwargs: Any) -> Any:
        auth_args, auth_kwargs = _parse_json_or_mapping(args_input)
        auth_kwargs.update(extra_kwargs)
        ctx_uid = _extract_user_id_from_context(ctx)
        _enforce_or_raise(
            self._rac_guard,
            self.name,
            auth_args,
            auth_kwargs,
            action=self._action,
            resource=self._resource,
            extractor=self._extractor,
            resource_map=self._resource_map,
            server_name=self._server_name,
            on_behalf_of=self._on_behalf_of,
            context_user_id=ctx_uid,
        )
        return self._tool.on_invoke_tool(ctx, args_input, *extra, **extra_kwargs)


def _wrap_callable_tool(
    fn: Callable[..., Any],
    guard: RacGuard,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    server_name: str = "tools",
    resource_map: ResourceMapping | None = None,
    extract_run_context: bool = False,
) -> Callable[..., Any]:
    sig = inspect.signature(fn)
    tool_name = _get_tool_name(fn)

    def _authorize(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        merged_kwargs = _build_extractor_kwargs(sig, args, kwargs)
        ctx_uid: str | None = None
        if extract_run_context:
            if args and hasattr(args[0], "deps"):
                ctx_uid = _extract_user_id_from_context(args[0])
            elif "ctx" in kwargs and hasattr(kwargs["ctx"], "deps"):
                ctx_uid = _extract_user_id_from_context(kwargs["ctx"])
            elif "context" in kwargs and hasattr(kwargs["context"], "deps"):
                ctx_uid = _extract_user_id_from_context(kwargs["context"])
        _enforce_or_raise(
            guard,
            tool_name,
            args,
            merged_kwargs,
            action=action,
            resource=resource,
            extractor=extractor,
            resource_map=resource_map,
            server_name=server_name,
            on_behalf_of=on_behalf_of,
            context_user_id=ctx_uid,
        )

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            _authorize(args, kwargs)
            return await fn(*args, **kwargs)

        async_wrapper._rac_guard = guard  # type: ignore[attr-defined]
        return async_wrapper

    @functools.wraps(fn)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        _authorize(args, kwargs)
        return fn(*args, **kwargs)

    sync_wrapper._rac_guard = guard  # type: ignore[attr-defined]
    return sync_wrapper


def guard_openai_tool(
    func_or_tool: Any,
    guard: RacGuard,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    server_name: str = "openai",
    resource_map: ResourceMapping | None = None,
) -> Any:
    """Wrap an OpenAI Agents SDK ``@function_tool`` object or plain sync/async callable."""
    if hasattr(func_or_tool, "on_invoke_tool"):
        return GuardedOpenAITool(
            func_or_tool,
            guard,
            action=action,
            resource=resource,
            extractor=extractor,
            on_behalf_of=on_behalf_of,
            server_name=server_name,
            resource_map=resource_map,
        )
    if callable(func_or_tool):
        return _wrap_callable_tool(
            func_or_tool,
            guard,
            action=action,
            resource=resource,
            extractor=extractor,
            on_behalf_of=on_behalf_of,
            server_name=server_name,
            resource_map=resource_map,
        )
    msg = f"Expected an OpenAI FunctionTool-like object or callable, got {type(func_or_tool).__name__}"
    raise TypeError(msg)


def make_openai_tool_guardrail(
    guard: RacGuard,
    *,
    resource_map: ResourceMapping | None = None,
    extractor: ResourceExtractor | None = None,
    server_name: str = "openai",
    default_action: str = "execute",
    on_behalf_of: OnBehalfOfResolver = None,
) -> Callable[[Any, str, Any], GuardrailDecision]:
    """Return an OpenAI Agents SDK tool guardrail ``(ctx, tool_name, tool_args) -> GuardrailDecision``."""

    def guardrail(ctx: Any, tool_name: str, tool_args: Any) -> GuardrailDecision:
        call_args, call_kwargs = _parse_json_or_mapping(tool_args)
        ctx_uid = _extract_user_id_from_context(ctx)

        allowed, should_block, derived_action, derived_resource, _, reason = _evaluate_tool_call(
            guard,
            tool_name,
            call_args,
            call_kwargs,
            action=default_action,
            extractor=extractor,
            resource_map=resource_map,
            server_name=server_name,
            on_behalf_of=on_behalf_of,
            context_user_id=ctx_uid,
        )
        return GuardrailDecision(
            allowed=allowed,
            tripwire_triggered=should_block,
            reason=reason or "",
            action=derived_action,
            resource=derived_resource,
        )

    return guardrail


# ── CrewAI & PydanticAI ────────────────────────────────────────────────────


class GuardedCrewAITool:
    """Proxy wrapping a CrewAI ``BaseTool``-like object with ``RacGuard``."""

    def __init__(
        self,
        tool: Any,
        guard: RacGuard,
        *,
        action: str = "execute",
        resource: str | None = None,
        extractor: ResourceExtractor | None = None,
        on_behalf_of: OnBehalfOfResolver = None,
        server_name: str = "crewai",
        resource_map: ResourceMapping | None = None,
    ) -> None:
        self._tool = tool
        self._rac_guard = guard
        self._action = action
        self._resource = resource
        self._extractor = extractor
        self._on_behalf_of = on_behalf_of
        self._server_name = server_name
        self._resource_map = resource_map

        self.name: str = _get_tool_name(tool)
        self.description: str = getattr(tool, "description", "") or ""
        self.args_schema: Any = getattr(tool, "args_schema", None)

    def __getattr__(self, attr: str) -> Any:
        return getattr(self._tool, attr)

    def _authorize(self, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> None:
        _enforce_or_raise(
            self._rac_guard,
            self.name,
            args,
            kwargs,
            action=self._action,
            resource=self._resource,
            extractor=self._extractor,
            resource_map=self._resource_map,
            server_name=self._server_name,
            on_behalf_of=self._on_behalf_of,
        )

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        return self._tool._run(*args, **kwargs)

    async def _arun(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        if hasattr(self._tool, "_arun"):
            return await self._tool._arun(*args, **kwargs)
        return self._tool._run(*args, **kwargs)

    def run(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        if hasattr(self._tool, "run"):
            return self._tool.run(*args, **kwargs)
        return self._tool._run(*args, **kwargs)

    async def arun(self, *args: Any, **kwargs: Any) -> Any:
        self._authorize(args, kwargs)
        if hasattr(self._tool, "arun"):
            return await self._tool.arun(*args, **kwargs)
        if hasattr(self._tool, "_arun"):
            return await self._tool._arun(*args, **kwargs)
        return self.run(*args, **kwargs)


def guard_crewai_tool(
    tool: Any,
    guard: RacGuard,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    server_name: str = "crewai",
    resource_map: ResourceMapping | None = None,
) -> GuardedCrewAITool:
    """Wrap a CrewAI ``BaseTool``-like object (``_run`` / ``run``) with ``RacGuard``."""
    return GuardedCrewAITool(
        tool,
        guard,
        action=action,
        resource=resource,
        extractor=extractor,
        on_behalf_of=on_behalf_of,
        server_name=server_name,
        resource_map=resource_map,
    )


def guard_pydantic_ai_tool(
    fn: Callable[..., Any],
    guard: RacGuard,
    *,
    action: str = "execute",
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    server_name: str = "pydantic_ai",
    resource_map: ResourceMapping | None = None,
) -> Callable[..., Any]:
    """Wrap a PydanticAI tool function (sync or async) with ``RacGuard``.

    Automatically extracts ``on_behalf_of`` from a ``RunContext``-like first
    argument (``ctx.deps.user_id``) when present.
    """
    if not callable(fn):
        msg = f"Expected a callable PydanticAI tool function, got {type(fn).__name__}"
        raise TypeError(msg)
    return _wrap_callable_tool(
        fn,
        guard,
        action=action,
        resource=resource,
        extractor=extractor,
        on_behalf_of=on_behalf_of,
        server_name=server_name,
        resource_map=resource_map,
        extract_run_context=True,
    )


# ── Universal convenience helper ───────────────────────────────────────────


def _looks_like_pydantic_ai_fn(fn: Callable[..., Any]) -> bool:
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return False
    if not params:
        return False
    first = params[0]
    if first.name in ("ctx", "context"):
        return True
    ann = first.annotation
    return ann is not inspect.Parameter.empty and "RunContext" in str(ann)


def _detect_framework(tool: Any) -> str:
    if hasattr(tool, "on_invoke_tool"):
        return "openai"
    if hasattr(tool, "invoke") or hasattr(tool, "ainvoke"):
        return "langchain"
    if hasattr(tool, "_run") or (hasattr(tool, "run") and hasattr(tool, "name")):
        return "crewai"
    if callable(tool):
        return "pydantic_ai" if _looks_like_pydantic_ai_fn(tool) else "openai"
    msg = f"Could not auto-detect framework for tool of type {type(tool).__name__}"
    raise TypeError(msg)


def guard_tools(
    tools: Iterable[Any],
    graph: Any,
    *,
    agent_id: str,
    mode: GuardMode = "enforce",
    framework: str = "auto",
    action: str = "execute",
    resource_map: ResourceMapping | None = None,
    extractor: ResourceExtractor | None = None,
    on_behalf_of: OnBehalfOfResolver = None,
    audit_hook: Callable[[GuardEvent], Any] | None = None,
    server_name: str | None = None,
) -> list[Any]:
    """Auto-detect and wrap a collection of framework tools with ``RacGuard``."""
    rac_guard = (
        graph
        if isinstance(graph, RacGuard)
        else RacGuard(
            graph,
            agent_id=agent_id,
            mode=mode,
            on_behalf_of=on_behalf_of,
            audit_hook=audit_hook,
        )
    )

    norm_fw = framework.strip().lower().replace("-", "_")
    valid_frameworks = {"auto", "langchain", "langgraph", "openai", "crewai", "pydantic_ai", "pydanticai"}
    if norm_fw not in valid_frameworks:
        msg = f"Unsupported framework: {framework!r}"
        raise ValueError(msg)
    if norm_fw == "pydanticai":
        norm_fw = "pydantic_ai"

    wrapped: list[Any] = []
    for tool in tools:
        target_fw = _detect_framework(tool) if norm_fw == "auto" else norm_fw
        if target_fw in ("langchain", "langgraph"):
            wrapped.append(
                guard_langchain_tool(
                    tool,
                    rac_guard,
                    action=action,
                    extractor=extractor,
                    on_behalf_of=on_behalf_of,
                    server_name=server_name if server_name is not None else "langchain",
                    resource_map=resource_map,
                )
            )
        elif target_fw == "openai":
            wrapped.append(
                guard_openai_tool(
                    tool,
                    rac_guard,
                    action=action,
                    extractor=extractor,
                    on_behalf_of=on_behalf_of,
                    server_name=server_name if server_name is not None else "openai",
                    resource_map=resource_map,
                )
            )
        elif target_fw == "crewai":
            wrapped.append(
                guard_crewai_tool(
                    tool,
                    rac_guard,
                    action=action,
                    extractor=extractor,
                    on_behalf_of=on_behalf_of,
                    server_name=server_name if server_name is not None else "crewai",
                    resource_map=resource_map,
                )
            )
        elif target_fw == "pydantic_ai":
            wrapped.append(
                guard_pydantic_ai_tool(
                    tool,
                    rac_guard,
                    action=action,
                    extractor=extractor,
                    on_behalf_of=on_behalf_of,
                    server_name=server_name if server_name is not None else "pydantic_ai",
                    resource_map=resource_map,
                )
            )
    return wrapped


__all__ = [
    "GuardedCrewAITool",
    "GuardedLangChainTool",
    "GuardedOpenAITool",
    "GuardrailDecision",
    "LangGraphToolGuard",
    "ResourceMapping",
    "_derive_tool_action_resource",
    "guard_crewai_tool",
    "guard_langchain_tool",
    "guard_langchain_tools",
    "guard_openai_tool",
    "guard_pydantic_ai_tool",
    "guard_tools",
    "make_adk_before_tool_callback",
    "make_openai_tool_guardrail",
]
