"""Python ``@rac.guard`` enforcement SDK and deterministic resource extractors.

Provides runtime authorization enforcement for both synchronous (``def``) and
asynchronous (``async def``) Python tool functions, with:

- Static ``(action, resource)`` declarations or dynamic deterministic extractors
  for file paths, HTTP URLs, and SQL queries.
- Declared-intent cross-checking that raises ``IntentMismatchError`` whenever a
  caller's declared intent diverges from the deterministically derived
  ``(action, resource)`` pair.
- ``enforce`` mode (default, raises ``AccessDeniedError``) and ``shadow`` mode
  (logs and records would-be denials without blocking execution).
- Optional ``on_behalf_of`` delegation (static or callable) and ``audit_hook``
  callbacks for observability.
"""

from __future__ import annotations

import functools
import inspect
import logging
import os
import posixpath
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from .vocabulary import normalize_action

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])
GuardMode = Literal["enforce", "shadow"]
GuardOutcome = Literal["allow", "deny", "shadow_deny", "intent_mismatch"]
ResourceExtractor = Callable[[tuple[Any, ...], dict[str, Any]], tuple[str, str]]
OnBehalfOfResolver = str | Callable[..., str | None] | None


class AccessDeniedError(PermissionError):
    """Raised when an agent is not authorized to perform an action on a resource."""

    def __init__(
        self,
        message: str,
        *,
        agent_id: str | None = None,
        action: str | None = None,
        resource: str | None = None,
        on_behalf_of: str | None = None,
    ) -> None:
        super().__init__(message)
        self.agent_id = agent_id
        self.action = action
        self.resource = resource
        self.on_behalf_of = on_behalf_of


class IntentMismatchError(AccessDeniedError):
    """Raised when declared intent diverges from deterministically derived intent."""

    def __init__(
        self,
        message: str,
        *,
        agent_id: str | None = None,
        action: str | None = None,
        resource: str | None = None,
        declared_action: str | None = None,
        declared_resource: str | None = None,
        on_behalf_of: str | None = None,
    ) -> None:
        super().__init__(
            message,
            agent_id=agent_id,
            action=action,
            resource=resource,
            on_behalf_of=on_behalf_of,
        )
        self.declared_action = declared_action
        self.declared_resource = declared_resource


class GuardEvent(BaseModel):
    """Structured audit record emitted by ``RacGuard`` on every guarded call."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    agent_id: str
    action: str
    resource: str
    on_behalf_of: str | None = None
    mode: GuardMode
    outcome: GuardOutcome
    allowed: bool
    declared_action: str | None = None
    declared_resource: str | None = None
    function_name: str | None = None
    reason: str | None = None


# ── Helpers ────────────────────────────────────────────────────────────────


def _norm_action(action: str) -> str:
    try:
        return normalize_action(action).value
    except ValueError:
        cleaned = action.strip().lower()
        if not cleaned:
            msg = "action must not be empty"
            raise ValueError(msg) from None
        return cleaned


def _extract_arg(
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    arg_name: str,
    arg_index: int = 0,
) -> Any:
    if arg_name in kwargs:
        return kwargs[arg_name]
    if 0 <= arg_index < len(args):
        return args[arg_index]
    msg = f"Could not extract required argument {arg_name!r} from call arguments"
    raise ValueError(msg)


# ── Built-in deterministic resource extractors ─────────────────────────────


def extract_file_resource(
    arg_name: str = "path",
    action: str = "read",
    *,
    arg_index: int = 0,
) -> ResourceExtractor:
    """Return a deterministic extractor mapping a file path to ``(action, 'code/<norm>')``."""
    norm_action = _norm_action(action)

    def _extractor(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, str]:
        raw = _extract_arg(args, kwargs, arg_name, arg_index)
        if not isinstance(raw, (str, os.PathLike)):
            msg = f"Expected path-like value for {arg_name!r}, got {type(raw).__name__}"
            raise TypeError(msg)
        path_str = os.fspath(raw).strip().replace("\\", "/")
        if not path_str:
            msg = f"Empty path for {arg_name!r}"
            raise ValueError(msg)
        normalized = posixpath.normpath(path_str).lstrip("/")
        if not normalized or normalized == ".":
            msg = f"Invalid normalized path for {arg_name!r}: {raw!r}"
            raise ValueError(msg)
        return norm_action, f"code/{normalized}"

    return _extractor


def extract_http_resource(
    arg_name: str = "url",
    action: str = "execute",
    *,
    arg_index: int = 0,
) -> ResourceExtractor:
    """Return a deterministic extractor mapping an HTTP URL to ``(action, 'api/<host>')``."""
    norm_action = _norm_action(action)

    def _extractor(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, str]:
        raw = _extract_arg(args, kwargs, arg_name, arg_index)
        if not isinstance(raw, str) or not raw.strip():
            msg = f"Expected non-empty URL string for {arg_name!r}"
            raise ValueError(msg)
        cleaned = raw.strip()
        parsed = urlparse(cleaned)
        host = parsed.hostname
        if not host and "://" not in cleaned:
            host = urlparse(f"https://{cleaned}").hostname
        if not host:
            msg = f"Could not extract host from URL: {raw!r}"
            raise ValueError(msg)
        return norm_action, f"api/{host.lower()}"

    return _extractor


_SQL_LEADING_COMMENT_RE = re.compile(r"^(?:\s|--[^\n]*\n|/\*.*?\*/)+", re.DOTALL)
_IDENT_PART = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[a-zA-Z_][a-zA-Z0-9_$]*)'
_TABLE_IDENT = rf"({_IDENT_PART}(?:\s*\.\s*{_IDENT_PART})*)"

_SQL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(rf"^SELECT\b.*?\bFROM\s+{_TABLE_IDENT}", re.IGNORECASE | re.DOTALL), "read"),
    (re.compile(rf"^INSERT\s+(?:INTO\s+)?{_TABLE_IDENT}", re.IGNORECASE), "write"),
    (re.compile(rf"^UPDATE\s+{_TABLE_IDENT}", re.IGNORECASE), "write"),
    (re.compile(rf"^DELETE\s+(?:FROM\s+)?{_TABLE_IDENT}", re.IGNORECASE), "delete"),
    (
        re.compile(
            rf"^DROP\s+(?:TABLE|VIEW|INDEX|MATERIALIZED\s+VIEW|DATABASE)\s+(?:IF\s+EXISTS\s+)?{_TABLE_IDENT}",
            re.IGNORECASE,
        ),
        "delete",
    ),
    (re.compile(rf"^TRUNCATE\s+(?:TABLE\s+)?{_TABLE_IDENT}", re.IGNORECASE), "delete"),
    (re.compile(rf"^ALTER\s+TABLE\s+{_TABLE_IDENT}", re.IGNORECASE), "write"),
    (
        re.compile(rf"^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_TABLE_IDENT}", re.IGNORECASE),
        "write",
    ),
)


def _clean_sql_identifier(raw_ident: str) -> str:
    parts = [p.strip().strip('"`[]') for p in raw_ident.split(".")]
    return ".".join(p.lower() for p in parts if p)


def extract_sql_resource(
    arg_name: str = "query",
    *,
    arg_index: int = 0,
) -> ResourceExtractor:
    """Return a deterministic extractor parsing SQL into ``(action, 'table/<name>')``.

    Supports ``SELECT`` (``read``), ``INSERT`` / ``UPDATE`` (``write``), and
    ``DELETE`` / ``DROP`` (``delete``) statements (plus ``TRUNCATE`` / ``ALTER`` / ``CREATE``).
    """

    def _extractor(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, str]:
        raw = _extract_arg(args, kwargs, arg_name, arg_index)
        if not isinstance(raw, str) or not raw.strip():
            msg = f"Expected non-empty SQL string for {arg_name!r}"
            raise ValueError(msg)
        cleaned = _SQL_LEADING_COMMENT_RE.sub("", raw).strip()
        for pattern, action in _SQL_PATTERNS:
            match = pattern.search(cleaned)
            if match:
                table = _clean_sql_identifier(match.group(1))
                if table:
                    return action, f"table/{table}"
        msg = f"Could not extract SQL action and table from query: {raw!r}"
        raise ValueError(msg)

    return _extractor


# ── RacGuard & @guard decorator ───────────────────────────────────────────


def _build_extractor_kwargs(
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Combine positional arguments bound to parameter names with explicit kwargs."""
    merged: dict[str, Any] = {}
    try:
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        for name, val in bound.arguments.items():
            param = sig.parameters.get(name)
            if param is not None and param.kind == inspect.Parameter.VAR_KEYWORD and isinstance(
                val, dict
            ):
                merged.update(val)
            else:
                merged[name] = val
    except TypeError:
        pass
    merged.update(kwargs)
    return merged


def _resolve_on_behalf_of(
    resolver: OnBehalfOfResolver,
    args: tuple[Any, ...],
    merged_kwargs: dict[str, Any],
) -> str | None:
    if resolver is None or isinstance(resolver, str):
        return resolver
    sig = inspect.signature(resolver)
    if len(sig.parameters) == 0:
        return resolver()
    return resolver(args, merged_kwargs)


def _accepts_kwarg(sig: inspect.Signature, name: str) -> bool:
    if name in sig.parameters:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


class RacGuard:
    """Enforcement SDK binding an authorization graph and agent identity to ``@rac.guard``."""

    def __init__(
        self,
        graph: Any,
        agent_id: str,
        *,
        mode: GuardMode = "enforce",
        on_behalf_of: OnBehalfOfResolver = None,
        audit_hook: Callable[[GuardEvent], Any] | None = None,
    ) -> None:
        if mode not in ("enforce", "shadow"):
            msg = f"Invalid guard mode: {mode!r} (expected 'enforce' or 'shadow')"
            raise ValueError(msg)
        if not agent_id or not agent_id.strip():
            msg = "agent_id must not be empty"
            raise ValueError(msg)
        self._graph = graph
        self.agent_id = agent_id.strip()
        self.mode: GuardMode = mode
        self._default_on_behalf_of = on_behalf_of
        self._audit_hook = audit_hook
        self.events: list[GuardEvent] = []
        self.shadow_events: list[GuardEvent] = []

    def _emit_event(
        self,
        event: GuardEvent,
        *,
        hook_override: Callable[[GuardEvent], Any] | None = None,
    ) -> None:
        self.events.append(event)
        if event.mode == "shadow" and not event.allowed:
            self.shadow_events.append(event)
        hook = hook_override if hook_override is not None else self._audit_hook
        if hook is not None:
            hook(event)

    def _check_graph(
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

    def guard(
        self,
        action: str | None = None,
        resource: str | None = None,
        *,
        extractor: ResourceExtractor | None = None,
        mode: GuardMode | None = None,
        on_behalf_of: OnBehalfOfResolver = None,
        declared_action: str | None = None,
        declared_resource: str | None = None,
        audit_hook: Callable[[GuardEvent], Any] | None = None,
    ) -> Callable[[F], F]:
        """Decorate a sync or async function with RAC permission enforcement."""
        effective_mode: GuardMode = mode if mode is not None else self.mode
        if effective_mode not in ("enforce", "shadow"):
            msg = f"Invalid guard mode: {effective_mode!r} (expected 'enforce' or 'shadow')"
            raise ValueError(msg)

        if extractor is None:
            if not action or not resource:
                msg = "Provide either (action, resource) or extractor"
                raise ValueError(msg)
            static_action = _norm_action(action)
            static_resource = resource.strip()
        else:
            static_action = None
            static_resource = None

        obo_resolver = on_behalf_of if on_behalf_of is not None else self._default_on_behalf_of

        def decorator(fn: F) -> F:
            sig = inspect.signature(fn)
            fn_accepts_declared_action = _accepts_kwarg(sig, "declared_action")
            fn_accepts_declared_resource = _accepts_kwarg(sig, "declared_resource")

            def _authorize(
                args: tuple[Any, ...],
                kwargs: dict[str, Any],
            ) -> dict[str, Any]:
                call_kwargs = dict(kwargs)
                kw_declared_action = (
                    call_kwargs.get("declared_action")
                    if fn_accepts_declared_action
                    else call_kwargs.pop("declared_action", None)
                )
                kw_declared_resource = (
                    call_kwargs.get("declared_resource")
                    if fn_accepts_declared_resource
                    else call_kwargs.pop("declared_resource", None)
                )

                eff_declared_action = (
                    kw_declared_action if kw_declared_action is not None else declared_action
                )
                eff_declared_resource = (
                    kw_declared_resource if kw_declared_resource is not None else declared_resource
                )

                merged_kwargs = _build_extractor_kwargs(sig, args, call_kwargs)
                if extractor is not None:
                    raw_action, raw_resource = extractor(args, merged_kwargs)
                    derived_action = _norm_action(raw_action)
                    derived_resource = raw_resource.strip()
                else:
                    assert static_action is not None and static_resource is not None
                    derived_action = static_action
                    derived_resource = static_resource

                resolved_obo = _resolve_on_behalf_of(obo_resolver, args, merged_kwargs)

                # 1. Declared-intent cross-check (always runs before allow check)
                norm_decl_action = (
                    _norm_action(eff_declared_action) if eff_declared_action is not None else None
                )
                norm_decl_resource = (
                    eff_declared_resource.strip() if eff_declared_resource is not None else None
                )
                action_diverges = (
                    norm_decl_action is not None and norm_decl_action != derived_action
                )
                resource_diverges = (
                    norm_decl_resource is not None and norm_decl_resource != derived_resource
                )
                if action_diverges or resource_diverges:
                    reason = (
                        f"Declared intent ({norm_decl_action or derived_action}, "
                        f"{norm_decl_resource or derived_resource}) diverges from derived "
                        f"({derived_action}, {derived_resource})"
                    )
                    event = GuardEvent(
                        agent_id=self.agent_id,
                        action=derived_action,
                        resource=derived_resource,
                        on_behalf_of=resolved_obo,
                        mode=effective_mode,
                        outcome="intent_mismatch",
                        allowed=False,
                        declared_action=norm_decl_action,
                        declared_resource=norm_decl_resource,
                        function_name=fn.__name__,
                        reason=reason,
                    )
                    self._emit_event(event, hook_override=audit_hook)
                    logger.warning("RAC intent mismatch for %s: %s", self.agent_id, reason)
                    if effective_mode == "enforce":
                        raise IntentMismatchError(
                            reason,
                            agent_id=self.agent_id,
                            action=derived_action,
                            resource=derived_resource,
                            declared_action=norm_decl_action,
                            declared_resource=norm_decl_resource,
                            on_behalf_of=resolved_obo,
                        )
                    return call_kwargs

                # 2. Graph authorization evaluation
                allowed = self._check_graph(
                    derived_action,
                    derived_resource,
                    on_behalf_of=resolved_obo,
                )
                if allowed:
                    event = GuardEvent(
                        agent_id=self.agent_id,
                        action=derived_action,
                        resource=derived_resource,
                        on_behalf_of=resolved_obo,
                        mode=effective_mode,
                        outcome="allow",
                        allowed=True,
                        declared_action=norm_decl_action,
                        declared_resource=norm_decl_resource,
                        function_name=fn.__name__,
                    )
                    self._emit_event(event, hook_override=audit_hook)
                    return call_kwargs

                reason = (
                    f"Agent {self.agent_id!r} denied {derived_action!r} on {derived_resource!r}"
                    + (f" (on_behalf_of={resolved_obo!r})" if resolved_obo else "")
                )
                if effective_mode == "shadow":
                    event = GuardEvent(
                        agent_id=self.agent_id,
                        action=derived_action,
                        resource=derived_resource,
                        on_behalf_of=resolved_obo,
                        mode="shadow",
                        outcome="shadow_deny",
                        allowed=False,
                        declared_action=norm_decl_action,
                        declared_resource=norm_decl_resource,
                        function_name=fn.__name__,
                        reason=reason,
                    )
                    self._emit_event(event, hook_override=audit_hook)
                    logger.warning("RAC shadow denial: %s", reason)
                    return call_kwargs

                event = GuardEvent(
                    agent_id=self.agent_id,
                    action=derived_action,
                    resource=derived_resource,
                    on_behalf_of=resolved_obo,
                    mode="enforce",
                    outcome="deny",
                    allowed=False,
                    declared_action=norm_decl_action,
                    declared_resource=norm_decl_resource,
                    function_name=fn.__name__,
                    reason=reason,
                )
                self._emit_event(event, hook_override=audit_hook)
                logger.warning("RAC access denied: %s", reason)
                raise AccessDeniedError(
                    reason,
                    agent_id=self.agent_id,
                    action=derived_action,
                    resource=derived_resource,
                    on_behalf_of=resolved_obo,
                )

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    call_kwargs = _authorize(args, kwargs)
                    return await fn(*args, **call_kwargs)

                async_wrapper._rac_guard = self  # type: ignore[attr-defined]
                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                call_kwargs = _authorize(args, kwargs)
                return fn(*args, **call_kwargs)

            sync_wrapper._rac_guard = self  # type: ignore[attr-defined]
            return sync_wrapper  # type: ignore[return-value]

        return decorator


def guard(
    *,
    graph: Any,
    agent_id: str,
    action: str | None = None,
    resource: str | None = None,
    extractor: ResourceExtractor | None = None,
    mode: GuardMode = "enforce",
    on_behalf_of: OnBehalfOfResolver = None,
    declared_action: str | None = None,
    declared_resource: str | None = None,
    audit_hook: Callable[[GuardEvent], Any] | None = None,
) -> Callable[[F], F]:
    """Standalone decorator for guarding a sync or async function with RAC."""
    instance = RacGuard(
        graph,
        agent_id=agent_id,
        mode=mode,
        on_behalf_of=on_behalf_of,
        audit_hook=audit_hook,
    )
    return instance.guard(
        action=action,
        resource=resource,
        extractor=extractor,
        mode=mode,
        on_behalf_of=on_behalf_of,
        declared_action=declared_action,
        declared_resource=declared_resource,
        audit_hook=audit_hook,
    )


__all__ = [
    "AccessDeniedError",
    "GuardEvent",
    "GuardMode",
    "GuardOutcome",
    "IntentMismatchError",
    "OnBehalfOfResolver",
    "RacGuard",
    "ResourceExtractor",
    "extract_file_resource",
    "extract_http_resource",
    "extract_sql_resource",
    "guard",
]
