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

from pydantic import BaseModel, Field

from .netsafety import (
    UnsafeHostError,
    check_host,
    file_uri_to_path,
    is_unc_or_device_path,
    parse_http_url,
)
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
        path_str = os.fspath(raw).strip()
        # D6: Reject NUL bytes in paths
        if "\x00" in path_str:
            msg = f"NUL byte not allowed in path for {arg_name!r}"
            raise ValueError(msg)
        # D6 / F4: Handle file:// URIs directly; remote hosts and UNC forms fail closed
        if path_str.lower().startswith("file:"):
            path_str = file_uri_to_path(path_str)
        # F4: UNC (\\server\share, //server/share) and device paths (\\?\, \\.\) fail closed
        if is_unc_or_device_path(path_str):
            msg = f"UNC / device path not allowed for {arg_name!r} (fail-closed): {raw!r}"
            raise ValueError(msg)
        # D6: Expand ~ home directory prefixes before normalization
        if path_str.startswith("~"):
            path_str = os.path.expanduser(path_str)
        path_str = path_str.replace("\\", "/")
        if not path_str:
            msg = f"Empty path for {arg_name!r}"
            raise ValueError(msg)
        # Resolve symlinks when the target exists on disk (B18)
        try:
            if os.path.islink(path_str) or os.path.exists(path_str):
                path_str = os.path.realpath(path_str).replace("\\", "/")
        except OSError:
            pass
        normalized = posixpath.normpath(path_str).lstrip("/")
        if not normalized or normalized == ".":
            msg = f"Invalid normalized path for {arg_name!r}: {raw!r}"
            raise ValueError(msg)
        return norm_action, f"code/{normalized}"

    return _extractor


def _validate_extracted_host(host: str, raw: str, *, allow_internal: bool = False) -> str:
    """Canonicalise *host* or raise ``ValueError`` (D5, E9/F2).

    Rejects non-ASCII homoglyphs, every alternative IPv4/IPv6 encoding (inet_aton short
    forms, octal, hex, integer, mapped/translated IPv6), wildcard DNS services and, unless
    *allow_internal* is set, non-global IPs and internal-only DNS suffixes.
    """
    try:
        return check_host(host, allow_internal=allow_internal)
    except UnsafeHostError as exc:
        msg = f"Unsafe or obfuscated host in URL (fail-closed): {raw!r}: {exc}"
        raise ValueError(msg) from None


def extract_http_resource(
    arg_name: str = "url",
    action: str = "execute",
    *,
    arg_index: int = 0,
    allow_internal_hosts: bool = False,
) -> ResourceExtractor:
    """Return a deterministic extractor mapping an HTTP URL to ``(action, 'api/<host>')``.

    URLs are parsed strictly (E13): backslashes, userinfo, whitespace or control
    characters, percent-encoded hosts, non-http(s) schemes and invalid ports fail closed.
    Hosts that are private, loopback, link-local or otherwise non-global, internal DNS
    suffixes (``.local``, ``.svc``, ...) and wildcard DNS services (``nip.io``, ...) fail
    closed unless ``allow_internal_hosts=True`` (wildcard DNS services are always denied).
    """
    norm_action = _norm_action(action)

    def _extractor(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, str]:
        raw = _extract_arg(args, kwargs, arg_name, arg_index)
        if not isinstance(raw, str) or not raw.strip():
            msg = f"Expected non-empty URL string for {arg_name!r}"
            raise ValueError(msg)
        try:
            _scheme, safe_host, _port = parse_http_url(
                raw, allow_scheme_less=True, allow_internal=allow_internal_hosts
            )
        except ValueError as exc:
            msg = f"Could not safely extract host from URL (fail-closed): {raw!r}: {exc}"
            raise ValueError(msg) from None
        return norm_action, f"api/{safe_host}"

    return _extractor


_INVISIBLE_LEADING = "\ufeff\u200b\u200c\u200d\u2060\u00a0"
_SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
_SQL_STRING_LIT_RE = re.compile(r"'(?:''|[^'])*'")
_IDENT_PART = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[a-zA-Z_][a-zA-Z0-9_$]*)'
_TABLE_IDENT = rf"({_IDENT_PART}(?:\s*\.\s*{_IDENT_PART})*)"

_SQL_FORBIDDEN_LEADING_RE = re.compile(
    r"^(?:EXPLAIN|MERGE|CALL|EXEC|EXECUTE|DO|COPY|ATTACH|DETACH|PRAGMA|LOAD|GRANT|REVOKE|SET|VACUUM|REINDEX|PREPARE|DEALLOCATE)\b",
    re.IGNORECASE,
)
_SQL_ALLOWED_TOP_RE = re.compile(
    r"^(?:\(\s*SELECT|WITH|SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|TABLE|VALUES)\b",
    re.IGNORECASE,
)
_SQL_CTE_NAME_RE = re.compile(
    r"(?:\bWITH(?:\s+RECURSIVE)?|,)\s*(" + _IDENT_PART + r")\s*(?:\([^)]*\))?\s+AS\s*\(",
    re.IGNORECASE,
)

# Mutation patterns scanned across the entire statement (including data-modifying CTEs and SELECT INTO)
_SQL_MUTATION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(rf"\bINSERT\s+(?:INTO\s+)?{_TABLE_IDENT}", re.IGNORECASE), "write"),
    (re.compile(rf"\bUPDATE\s+{_TABLE_IDENT}", re.IGNORECASE), "write"),
    (re.compile(rf"\bDELETE\s+(?:FROM\s+)?{_TABLE_IDENT}", re.IGNORECASE), "delete"),
    (re.compile(rf"\bTRUNCATE\s+(?:TABLE\s+)?{_TABLE_IDENT}", re.IGNORECASE), "delete"),
    (re.compile(rf"\bALTER\s+TABLE\s+{_TABLE_IDENT}", re.IGNORECASE), "write"),
    (
        re.compile(rf"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_TABLE_IDENT}", re.IGNORECASE),
        "write",
    ),
    # D2: SELECT ... INTO [TEMP|UNLOGGED] [TABLE] target_table creates a table (write)
    (
        re.compile(
            rf"\bSELECT\b.+?\bINTO\s+(?:TEMPORARY\s+|TEMP\s+|UNLOGGED\s+)?(?:TABLE\s+)?{_TABLE_IDENT}",
            re.IGNORECASE | re.DOTALL,
        ),
        "write",
    ),
)
_SQL_DROP_CLAUSE_RE = re.compile(
    r"\bDROP\s+(?:TABLE|VIEW|INDEX|MATERIALIZED\s+VIEW|DATABASE)\s+(?:IF\s+EXISTS\s+)?(.+?)(?=\b(?:CASCADE|RESTRICT)\b|$)",
    re.IGNORECASE | re.DOTALL,
)
# Read table references: FROM <table> (including FROM"table" with no space) and JOIN <table>
_SQL_READ_TABLE_RE = re.compile(
    rf"\b(?:FROM|JOIN)(?:\s+|(?=[`\"\[])|\s*\(\s*(?!SELECT\b)){_TABLE_IDENT}",
    re.IGNORECASE,
)
_SQL_SHORTHAND_TABLE_RE = re.compile(
    rf"(?:^|(?:\bUNION(?:\s+ALL)?|\bINTERSECT|\bEXCEPT)\s+)TABLE\s+{_TABLE_IDENT}",
    re.IGNORECASE,
)
_SQL_KEYWORDS_NOT_TABLES = frozenset(
    {
        "select",
        "where",
        "set",
        "values",
        "into",
        "from",
        "join",
        "on",
        "using",
        "group",
        "order",
        "limit",
        "offset",
        "union",
        "intersect",
        "except",
        "lateral",
        "unnest",
        "generate_series",
        "dual",
        "table",
    }
)


def _clean_sql_identifier(raw_ident: str) -> str:
    parts = [p.strip().strip('"`[]') for p in raw_ident.split(".")]
    return ".".join(p.lower() for p in parts if p)


def _strip_sql_literals_then_comments(raw: str) -> str:
    """Replace string literals BEFORE stripping comments so `'--'` cannot hide SQL (B1)."""
    cleaned = (raw or "").lstrip(_INVISIBLE_LEADING).strip()
    # Replace quoted string literals first, then strip comments
    no_lits = _SQL_STRING_LIT_RE.sub("''", cleaned)
    return _SQL_COMMENT_RE.sub(" ", no_lits).strip()


def looks_like_sql(raw: str) -> bool:
    """Return True if *raw* begins with a SQL keyword/comment or contains multi-statement SQL."""
    sanitized = _strip_sql_literals_then_comments(raw)
    if not sanitized:
        return False
    if _SQL_ALLOWED_TOP_RE.match(sanitized) or _SQL_FORBIDDEN_LEADING_RE.match(sanitized):
        return True
    return ";" in sanitized and bool(
        re.search(
            r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|MERGE|EXPLAIN|WITH|TABLE|VALUES)\b",
            sanitized,
            re.IGNORECASE,
        )
    )


_SQL_SIDE_CHANNEL_RE = re.compile(
    r"(?:\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bMERGE\s+INTO\b|"
    r"(?:^|[^a-z0-9_])[\"`\[]?(?:dblink(?:_[a-z0-9_]+)?|pg_read_file|pg_read_binary_file|"
    r"pg_ls_dir|pg_stat_file|pg_execute_server_program|lo_import|lo_export|load_file|"
    r"openrowset|opendatasource|xp_cmdshell|utl_http|utl_file|http_get|http_post|"
    r"query_to_xml|query_to_json|query_to_xmlschema|cursor_to_xml|table_to_xml|"
    r"set_config)\b[\"`\]]?\s*\()",
    re.IGNORECASE,
)
_SQL_TABLE_FUNC_RE = re.compile(
    rf"\b(?:FROM|JOIN)(?:\s+|(?=[`\"\[])|\s*\(\s*){_TABLE_IDENT}\s*\(",
    re.IGNORECASE,
)
_SQL_FROM_CLAUSE_RE = re.compile(
    r"\bFROM(?:\s+|(?=[`\"\[]))(?!\()(.+?)(?=\b(?:WHERE|GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|"
    r"UNION|INTERSECT|EXCEPT|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|NATURAL|ON|USING|"
    r"SET|VALUES|INTO|FOR\s+UPDATE|RETURNING)\b|\)|$)",
    re.IGNORECASE | re.DOTALL,
)
_SQL_LEADING_TABLE_RE = re.compile(rf"^\s*(?:ONLY\s+)?{_TABLE_IDENT}", re.IGNORECASE)


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf.clear()
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


_SQL_DISALLOWED_QUOTING_RE = re.compile(
    r"\$[a-zA-Z0-9_]*\$"  # D1: PostgreSQL dollar-quoted strings ($t$...$t$, $$...$$)
    r"|(?:^|[^a-zA-Z0-9_])[eEuU]&?'"  # D1/D4: C-escape (E'...') or Unicode-escape (U&'...')
    r"|(?:^|[^a-zA-Z0-9_])[uU]&\""  # D4: Unicode-escape identifiers (U&"...")
    r"|\\'"  # Backslash-escaped single quotes (MySQL/PG differential)
    r"|\"[^\"]*\"\"[^\"]*\"",  # D4: Escaped doubled-quote identifiers ("a""b")
)


def parse_sql_resources(raw: str) -> list[tuple[str, str]]:
    """Deterministically extract ALL ``(action, 'table/<name>')`` pairs from a SQL statement (defense-in-depth).

    Note: Argument-level SQL parsing is defense-in-depth. For strong isolation on
    arbitrary SQL tools, compile Agent RAC grants into native database roles via
    ``rac compile --target postgres``.
    """
    if not isinstance(raw, str) or not raw.strip():
        msg = "Expected non-empty SQL string"
        raise ValueError(msg)

    # D1/D4: Fail closed on dollar-quoted strings, escape-quoted literals/identifiers, etc.
    if _SQL_DISALLOWED_QUOTING_RE.search(raw):
        msg = (
            "Disallowed SQL quoting syntax (dollar-quotes / escape-strings / escaped identifiers) "
            "rejected fail-closed; use parameterized tools or `rac compile --target postgres`."
        )
        raise ValueError(msg)

    # Strip string literals BEFORE comments so `'--'` inside strings cannot hide SQL (B1)
    sanitized = _strip_sql_literals_then_comments(raw)
    if not sanitized:
        msg = f"Empty SQL statement after stripping comments: {raw!r}"
        raise ValueError(msg)

    # Reject multi-statement SQL (any semicolon with non-whitespace after it)
    if ";" in sanitized:
        parts = [p.strip() for p in sanitized.split(";") if p.strip()]
        if len(parts) > 1:
            msg = f"Multi-statement SQL is not permitted: {raw!r}"
            raise ValueError(msg)
        sanitized = parts[0] if parts else ""
        if not sanitized:
            msg = f"Empty SQL statement: {raw!r}"
            raise ValueError(msg)

    if _SQL_FORBIDDEN_LEADING_RE.match(sanitized):
        msg = f"Unsupported or disallowed SQL statement (fail-closed): {raw!r}"
        raise ValueError(msg)

    if _SQL_SIDE_CHANNEL_RE.search(sanitized):
        msg = f"Disallowed SQL side-channel construct (fail-closed): {raw!r}"
        raise ValueError(msg)

    if _SQL_TABLE_FUNC_RE.search(sanitized):
        msg = f"Disallowed table-valued SQL function in FROM/JOIN (fail-closed): {raw!r}"
        raise ValueError(msg)

    if not _SQL_ALLOWED_TOP_RE.match(sanitized):
        msg = f"Could not extract SQL action and table from query: {raw!r}"
        raise ValueError(msg)

    cte_names = {
        _clean_sql_identifier(m.group(1))
        for m in _SQL_CTE_NAME_RE.finditer(sanitized)
    }

    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(action: str, raw_table: str, *, allow_cte_shadow: bool = False) -> None:
        table = _clean_sql_identifier(raw_table)
        if not table or table in _SQL_KEYWORDS_NOT_TABLES:
            return
        if not allow_cte_shadow and table in cte_names:
            return
        pair = (action, f"table/{table}")
        if pair not in seen:
            seen.add(pair)
            results.append(pair)

    # 1. Extract all mutation targets (INSERT, UPDATE, DELETE, DROP multi-table, TRUNCATE, ALTER, CREATE)
    for pattern, action in _SQL_MUTATION_PATTERNS:
        for match in pattern.finditer(sanitized):
            _add(action, match.group(1), allow_cte_shadow=True)

    for drop_match in _SQL_DROP_CLAUSE_RE.finditer(sanitized):
        for item in _split_top_level_commas(drop_match.group(1)):
            tbl_match = _SQL_LEADING_TABLE_RE.match(item.strip())
            if tbl_match:
                _add("delete", tbl_match.group(1), allow_cte_shadow=True)

    # 2. Extract all read targets (FROM including comma joins, JOIN, shorthand TABLE)
    delete_tables = {res for act, res in results if act == "delete"}
    is_top_delete = sanitized.upper().startswith("DELETE")

    def _add_read(raw_table: str) -> None:
        table = _clean_sql_identifier(raw_table)
        if not table or table in _SQL_KEYWORDS_NOT_TABLES or table in cte_names:
            return
        res = f"table/{table}"
        if res in delete_tables and is_top_delete:
            return
        pair = ("read", res)
        if pair not in seen:
            seen.add(pair)
            results.append(pair)

    for from_match in _SQL_FROM_CLAUSE_RE.finditer(sanitized):
        clause = from_match.group(1)
        for item in _split_top_level_commas(clause):
            stripped_item = item.strip()
            if not stripped_item or stripped_item.startswith("("):
                continue
            tbl_match = _SQL_LEADING_TABLE_RE.match(stripped_item)
            if tbl_match:
                _add_read(tbl_match.group(1))

    for match in _SQL_READ_TABLE_RE.finditer(sanitized):
        _add_read(match.group(1))

    for match in _SQL_SHORTHAND_TABLE_RE.finditer(sanitized):
        _add_read(match.group(1))

    if not results:
        msg = f"Could not extract SQL action and table from query: {raw!r}"
        raise ValueError(msg)

    return results


def extract_sql_resource(
    arg_name: str = "query",
    *,
    arg_index: int = 0,
) -> ResourceExtractor:
    """Return a deterministic extractor parsing SQL into ``(action, 'table/<name>')``.

    Supports ``SELECT`` (``read``), ``INSERT`` / ``UPDATE`` (``write``), and
    ``DELETE`` / ``DROP`` (``delete``) statements (plus ``TRUNCATE`` / ``ALTER`` / ``CREATE``
    and ``WITH`` CTEs). Fails closed on multi-statement or unsupported SQL, and
    exposes ``_extract_all`` so ``@rac.guard`` enforces EVERY referenced table across
    ``UNION`` / ``JOIN`` / subqueries / CTEs.
    """

    def _extract_all(args: tuple[Any, ...], kwargs: dict[str, Any]) -> list[tuple[str, str]]:
        raw = _extract_arg(args, kwargs, arg_name, arg_index)
        if not isinstance(raw, str) or not raw.strip():
            msg = f"Expected non-empty SQL string for {arg_name!r}"
            raise ValueError(msg)
        return parse_sql_resources(raw)

    def _extractor(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, str]:
        pairs = _extract_all(args, kwargs)
        return pairs[0]

    _extractor._extract_all = _extract_all  # type: ignore[attr-defined]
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
                derived_pairs: list[tuple[str, str]]
                if extractor is not None:
                    extract_all = getattr(extractor, "_extract_all", None)
                    if callable(extract_all):
                        raw_pairs = extract_all(args, merged_kwargs)
                        derived_pairs = [
                            (_norm_action(a), r.strip()) for a, r in raw_pairs
                        ]
                    else:
                        raw_action, raw_resource = extractor(args, merged_kwargs)
                        derived_pairs = [(_norm_action(raw_action), raw_resource.strip())]
                else:
                    assert static_action is not None and static_resource is not None
                    derived_pairs = [(static_action, static_resource)]

                derived_action, derived_resource = derived_pairs[0]
                resolved_obo = _resolve_on_behalf_of(obo_resolver, args, merged_kwargs)

                # 1. Declared-intent cross-check (always runs before allow check)
                norm_decl_action = (
                    _norm_action(eff_declared_action) if eff_declared_action is not None else None
                )
                norm_decl_resource = (
                    eff_declared_resource.strip() if eff_declared_resource is not None else None
                )
                action_diverges = norm_decl_action is not None and any(
                    norm_decl_action != act for act, _ in derived_pairs
                )
                resource_diverges = norm_decl_resource is not None and any(
                    norm_decl_resource != res for _, res in derived_pairs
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

                # 2. Graph authorization evaluation (ALL derived pairs must be permitted)
                denied_pair: tuple[str, str] | None = None
                for req_act, req_res in derived_pairs:
                    if not self._check_graph(req_act, req_res, on_behalf_of=resolved_obo):
                        denied_pair = (req_act, req_res)
                        break

                if denied_pair is None:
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

                derived_action, derived_resource = denied_pair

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
