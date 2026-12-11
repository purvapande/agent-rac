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
import json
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
from .row_scope import LOGIN_NOT_VERIFIED, ON_BEHALF_OF_MISMATCH
from .vocabulary import normalize_action

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])
GuardMode = Literal["enforce", "shadow"]
GuardOutcome = Literal["allow", "deny", "approval_required", "shadow_deny", "intent_mismatch"]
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
        decision_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.agent_id = agent_id
        self.action = action
        self.resource = resource
        self.on_behalf_of = on_behalf_of
        self.decision_id = decision_id


class ApprovalRequiredError(AccessDeniedError):
    """Raised when the action needs a human sign-off rather than being forbidden.

    Subclasses ``AccessDeniedError`` so existing ``except AccessDeniedError`` handlers keep
    blocking the call.
    """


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
    decision_id: str | None = None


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

try:  # pglast wraps PostgreSQL's own lexer and parser (libpg_query)
    from pglast import parser as _pg_parser
except ImportError:  # pragma: no cover - pglast is a hard dependency
    _pg_parser = None  # type: ignore[assignment]

# Statement node types that may be parsed and checked; every other statement type is
# denied (fail closed). MERGE stays denied: earlier rounds decided it is out of scope.
_SQL_ALLOWED_STMTS = frozenset(
    {
        "SelectStmt",
        "InsertStmt",
        "UpdateStmt",
        "DeleteStmt",
        "TruncateStmt",
        "DropStmt",
        "CreateStmt",
        "CreateTableAsStmt",
        "ViewStmt",
        "IndexStmt",
        "AlterTableStmt",
    }
)
# Statement types that may appear nested inside another statement (CTEs, subqueries).
_SQL_ALLOWED_NESTED_STMTS = frozenset({"SelectStmt", "InsertStmt", "UpdateStmt", "DeleteStmt"})
_SQL_DROPPABLE_OBJECTS = frozenset(
    {"OBJECT_TABLE", "OBJECT_VIEW", "OBJECT_MATVIEW", "OBJECT_INDEX"}
)
_SQL_CREATE_AS_OBJECTS = frozenset({"OBJECT_TABLE", "OBJECT_MATVIEW"})
# Non-statement AST nodes that execute code or read data in ways we cannot attribute to a table.
_SQL_DENIED_NODES = frozenset({"RangeFunction", "RangeTableFunc", "JsonTable", "MergeStmt"})

# Functions that execute SQL text, touch the server filesystem/network, sleep, or change settings.
_SQL_DENIED_FUNCTIONS = frozenset(
    {
        "set_config",
        "current_setting",
        "setval",
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "query_to_json",
        "cursor_to_xml",
        "cursor_to_xmlschema",
        "table_to_xml",
        "table_to_xmlschema",
        "table_to_xml_and_xmlschema",
        "schema_to_xml",
        "schema_to_xmlschema",
        "schema_to_xml_and_xmlschema",
        "database_to_xml",
        "database_to_xmlschema",
        "database_to_xml_and_xmlschema",
        "ts_stat",
        "ts_rewrite",
        "crosstab",
        "crosstab2",
        "crosstab3",
        "crosstab4",
        "connectby",
        "load_file",
        "sleep",
        "benchmark",
        "openquery",
        "openrowset",
        "opendatasource",
        "openxml",
        "sp_executesql",
        "exec",
        "execute",
        "xp_cmdshell",
        "sys_exec",
        "sys_eval",
        "http",
        "http_get",
        "http_post",
        "http_put",
        "http_patch",
        "http_delete",
        "http_head",
        "utl_http",
        "utl_file",
        "utl_inaddr",
    }
)
_SQL_DENIED_FUNCTION_PREFIXES = ("pg_", "lo_", "dblink", "xp_", "sp_", "crosstab", "utl_")
_SQL_DENIED_FUNCTION_SCHEMAS = frozenset(
    {"pg_catalog", "information_schema", "utl_http", "utl_file", "utl_inaddr", "dbms_xmlgen", "sys"}
)
_SQL_LITERAL_TOKENS = frozenset({"SCONST", "USCONST", "BCONST", "XCONST"})
_SQL_COMMENT_TOKENS = frozenset({"SQL_COMMENT", "C_COMMENT"})
_SQL_SAFE_IDENT_RE = re.compile(r"[^\W][\w$]*|_[\w$]*")
_SQL_WS = " \t\n\r\f\v"

# First words that mark a value as SQL for looks_like_sql (any dialect, including denied ones).
_SQL_STARTER_TEXT = """
    select with insert update delete drop truncate alter create table values merge explain call
    exec execute do copy attach detach pragma load grant revoke set vacuum reindex prepare
    deallocate show lock begin commit rollback declare fetch listen notify unlisten refresh
    comment security reassign cluster analyze analyse checkpoint discard reset import use replace
    upsert handler waitfor backup restore shutdown kill open close move abort start end savepoint
    release bulk rename describe desc optimize flush purge install uninstall
"""
_SQL_STARTER_WORDS = frozenset(_SQL_STARTER_TEXT.split())
_SQL_LEADING_JUNK_RE = re.compile(
    r"(?:\s|\(|--[^\n]*(?:\n|$)|#[^\n]*(?:\n|$)|/\*.*?\*/)+", re.DOTALL
)
_SQL_FIRST_WORD_RE = re.compile(r"[A-Za-z_]+")
_SQL_ANY_STARTER_RE = re.compile(
    r"\b(?:" + "|".join(sorted(_SQL_STARTER_WORDS)) + r")\b", re.IGNORECASE
)


def _sql_deny(reason: str, raw: str) -> ValueError:
    return ValueError(f"{reason} (fail-closed): {raw!r}")


def _skip_quoted(s: str, i: int, quote: str, *, backslash: bool) -> int:
    """Return the index just past the literal opened at ``s[i]`` (len(s) if unterminated)."""
    n = len(s)
    j = i + 1
    while j < n:
        ch = s[j]
        if backslash and ch == "\\":
            j += 2
            continue
        if ch == quote:
            if j + 1 < n and s[j + 1] == quote:
                j += 2
                continue
            return j + 1
        j += 1
    return n


def _mysql_lexical_view(s: str) -> tuple[list[bool], list[tuple[int, int]], bool]:
    """Lex *s* the way MySQL/SQLite-style backends do.

    Returns ``(code_mask, backtick_spans, has_executable_comment)``. ``code_mask[i]`` is
    True when character *i* is executable code (not whitespace, literal or comment)
    under MySQL rules: backslash escapes in '...' and "..." strings, ``#`` and ``-- ``
    comments, NON-nested ``/* */`` comments, no dollar quoting. Unterminated literals or
    comments make MySQL reject the statement, so their tail is not marked as code.
    """
    n = len(s)
    mask = [False] * n
    backticks: list[tuple[int, int]] = []
    executable = False
    i = 0
    while i < n:
        ch = s[i]
        if ch in _SQL_WS:
            i += 1
        elif ch in "'\"":
            i = _skip_quoted(s, i, ch, backslash=True)
        elif ch == "`":
            end = _skip_quoted(s, i, "`", backslash=False)
            if end <= n and s[end - 1] == "`" and end - 1 > i:
                backticks.append((i, end - 1))
                for k in range(i, end):
                    mask[k] = True
            i = end
        elif ch == "#" or (
            s.startswith("--", i) and (i + 2 >= n or s[i + 2] in _SQL_WS or ord(s[i + 2]) < 32)
        ):
            nl = s.find("\n", i)
            i = n if nl < 0 else nl + 1
        elif s.startswith("/*", i):
            if s[i + 2 : i + 3] in ("!", "+"):
                executable = True
            close = s.find("*/", i + 2)
            i = n if close < 0 else close + 2
        elif ch.isalnum() or ch in "_$" or ord(ch) > 127:
            k = i
            while k < n and (s[k].isalnum() or s[k] in "_$" or ord(s[k]) > 127):
                k += 1
            word = s[i:k].lower()
            if k < n and s[k] == "'" and (word in ("e", "n", "b", "x") or word.startswith("_")):
                i = _skip_quoted(s, k, "'", backslash=True)  # literal prefix (E'', N'', _utf8'')
            elif word == "u" and s[k : k + 2] in ("&'", '&"'):
                i = _skip_quoted(s, k + 1, s[k + 1], backslash=True)
            else:
                for p in range(i, k):
                    mask[p] = True
                i = k
        else:
            mask[i] = True
            i += 1
    return mask, backticks, executable


def _pg_tokens(sql: str, raw: str) -> list[Any]:
    if _pg_parser is None:
        raise _sql_deny("SQL parser (pglast) is not installed; SQL arguments are denied", raw)
    try:
        return list(_pg_parser.scan(sql))
    except Exception as exc:
        msg = f"Could not tokenize SQL ({exc}) (fail-closed): {raw!r}"
        raise ValueError(msg) from exc


def _prepare_sql(raw: str) -> tuple[str, list[Any]]:
    """Tokenize *raw* with PostgreSQL's lexer and reject cross-dialect lexical ambiguity.

    Returns the text to hand to the PostgreSQL parser (MySQL backtick identifiers are
    rewritten to double-quoted identifiers, same length) plus its tokens.
    """
    sql = raw.lstrip(_INVISIBLE_LEADING)
    if any(ord(ch) < 32 and ch not in _SQL_WS for ch in sql):
        raise _sql_deny("Disallowed control character in SQL", raw)
    tokens = _pg_tokens(sql, raw)
    my_mask, backticks, executable = _mysql_lexical_view(sql)
    if executable:
        raise _sql_deny("Disallowed SQL quoting: MySQL executable/hint comment (/*! or /*+)", raw)
    for tok in tokens:
        if tok.name == "C_COMMENT":
            body = sql[tok.start : tok.end + 1]
            if "/*!" in body or "/*+" in body:
                raise _sql_deny(
                    "Disallowed SQL quoting: MySQL executable/hint comment (/*! or /*+)", raw
                )

    # Rewrite `ident` to "ident" only where PostgreSQL also sees the backticks as code.
    op_backticks = {t.start for t in tokens if t.name == "Op" and sql[t.start : t.end + 1] == "`"}
    translated: set[int] = set()
    if backticks:
        chars = list(sql)
        for start, end in backticks:
            inner = sql[start + 1 : end]
            if (
                start in op_backticks
                and end in op_backticks
                and '"' not in inner
                and "`" not in inner
            ):
                chars[start] = '"'
                chars[end] = '"'
                translated.add(start)
        sql = "".join(chars)
        tokens = _pg_tokens(sql, raw)

    pg_code = [False] * len(sql)
    for tok in tokens:
        if tok.name in _SQL_LITERAL_TOKENS or tok.name in _SQL_COMMENT_TOKENS:
            continue
        if (
            sql[tok.start] in '"uU'
            and tok.start not in translated
            and (tok.name == "UIDENT" or (tok.name == "IDENT" and sql[tok.start] == '"'))
        ):
            # Quoted identifiers are string literals to MySQL/SQLite-style lexers, so their
            # interior must not be treated as shared code (`"\"" UNION ...`).
            continue
        for k in range(tok.start, min(tok.end + 1, len(sql))):
            pg_code[k] = True
    # Anything another dialect would execute must also be code to PostgreSQL; otherwise a
    # literal or comment that only PostgreSQL honours (dollar quotes, nested comments,
    # backslash differences, `--x`) could hide SQL from this check (F1/F3/B1).
    for k, is_code in enumerate(my_mask):
        if is_code and not pg_code[k]:
            raise _sql_deny(
                "Disallowed SQL quoting: text is a literal or comment to PostgreSQL but "
                f"executable to other SQL dialects near offset {k}",
                raw,
            )
    return sql, tokens


def looks_like_sql(raw: str) -> bool:
    """Return True if *raw* looks like a SQL statement in any dialect (errs towards True)."""
    if not isinstance(raw, str):
        return False
    text = raw.lstrip(_INVISIBLE_LEADING).strip()
    if not text:
        return False
    stripped = _SQL_LEADING_JUNK_RE.sub(" ", text[:4096], count=1).lstrip()
    # Also skip PostgreSQL-style nested leading comments via the real lexer when possible.
    candidates = [stripped]
    if _pg_parser is not None:
        try:
            toks = [t for t in _pg_parser.scan(text) if t.name not in _SQL_COMMENT_TOKENS]
            toks = [t for t in toks if text[t.start : t.end + 1] != "("]
            if toks:
                candidates.append(text[toks[0].start :])
        except Exception:  # noqa: BLE001 - unlexable text falls back to the regex view
            logger.debug("looks_like_sql: PostgreSQL lexer rejected input; using regex view")
    for cand in candidates:
        m = _SQL_FIRST_WORD_RE.match(cand)
        if m and m.group(0).lower() in _SQL_STARTER_WORDS:
            return True
    return ";" in text and bool(_SQL_ANY_STARTER_RE.search(text))


def _sql_table_name(rv: dict[str, Any], raw: str) -> str:
    parts = [rv.get("catalogname"), rv.get("schemaname"), rv.get("relname")]
    names = [p for p in parts if isinstance(p, str) and p]
    if not names:
        raise _sql_deny("Could not extract SQL table name", raw)
    for name in names:
        # Quoted identifiers may contain '/', '.', quotes etc. that would alias other
        # resource keys (table/a/b, table/a.b); only plain identifier characters pass.
        if not _SQL_SAFE_IDENT_RE.fullmatch(name):
            raise _sql_deny(
                f"Disallowed SQL quoting: identifier {name!r} contains unsupported characters", raw
            )
    return ".".join(n.lower() for n in names)


class _SqlResourceWalker:
    """Walk the PostgreSQL JSON AST collecting ``(action, table)`` pairs (fail closed)."""

    def __init__(self, raw: str) -> None:
        self.raw = raw
        self.targets: list[tuple[str, str]] = []
        self.reads: list[tuple[str, str]] = []

    def results(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for pair in (*self.targets, *self.reads):
            if pair not in out:
                out.append(pair)
        return out

    def table(self, rv: Any, action: str, scope: frozenset[str]) -> None:
        if not isinstance(rv, dict):
            raise _sql_deny("Unexpected SQL relation node", self.raw)
        name = _sql_table_name(rv, self.raw)
        if action == "read":
            # An unqualified reference to a CTE in scope is the CTE, not a table.
            if (
                not rv.get("schemaname")
                and not rv.get("catalogname")
                and rv.get("relname") in scope
            ):
                return
            self.reads.append(("read", f"table/{name}"))
        else:
            self.targets.append((action, f"table/{name}"))
        for key, val in rv.items():
            if key not in ("catalogname", "schemaname", "relname"):
                self.walk(val, scope)

    def check_function(self, body: dict[str, Any]) -> None:
        names = [
            n.get("String", {}).get("sval", "")
            for n in body.get("funcname", [])
            if isinstance(n, dict)
        ]
        if not names or not all(isinstance(n, str) and n for n in names):
            raise _sql_deny("Unrecognised SQL function call", self.raw)
        if body.get("funcformat") == "COERCE_SQL_SYNTAX":
            return  # generated by SQL grammar (SUBSTRING ... FROM, EXTRACT, TRIM), not by name
        low = [n.lower() for n in names]
        func = low[-1]
        if (
            func in _SQL_DENIED_FUNCTIONS
            or func.startswith(_SQL_DENIED_FUNCTION_PREFIXES)
            or any(s in _SQL_DENIED_FUNCTION_SCHEMAS for s in low[:-1])
        ):
            raise _sql_deny(
                f"Disallowed SQL side-channel construct: function {'.'.join(names)}", self.raw
            )

    def walk_with(self, body: dict[str, Any], scope: frozenset[str]) -> frozenset[str]:
        with_clause = body.get("withClause")
        if not isinstance(with_clause, dict):
            return scope
        ctes = [c.get("CommonTableExpr", {}) for c in with_clause.get("ctes", [])]
        names = [c.get("ctename") for c in ctes if isinstance(c.get("ctename"), str)]
        if with_clause.get("recursive"):
            inner = scope | frozenset(names)
            for cte in ctes:
                self.walk(cte, inner)
            return inner
        current = scope
        for cte in ctes:
            # A non-recursive CTE body sees only earlier siblings, so
            # `WITH orders AS (SELECT * FROM orders)` reads the real table.
            self.walk(cte, current)
            if isinstance(cte.get("ctename"), str):
                current = current | {cte["ctename"]}
        return current

    def stmt(self, kind: str, body: dict[str, Any], scope: frozenset[str]) -> None:
        scope = self.walk_with(body, scope)
        skip = {"withClause"}
        if kind == "SelectStmt":
            into = body.get("intoClause")
            if isinstance(into, dict):
                self.table(into.get("rel"), "write", scope)
                skip.add("intoClause")
        elif kind in ("InsertStmt", "UpdateStmt", "CreateStmt", "AlterTableStmt", "IndexStmt"):
            self.table(body.get("relation"), "write", scope)
            skip.add("relation")
        elif kind == "DeleteStmt":
            self.table(body.get("relation"), "delete", scope)
            skip.add("relation")
        elif kind == "TruncateStmt":
            for rel in body.get("relations", []):
                self.table(rel.get("RangeVar") if isinstance(rel, dict) else None, "delete", scope)
            skip.add("relations")
        elif kind == "ViewStmt":
            self.table(body.get("view"), "write", scope)
            skip.add("view")
        elif kind == "CreateTableAsStmt":
            if body.get("objtype") not in _SQL_CREATE_AS_OBJECTS:
                raise _sql_deny("Unsupported or disallowed SQL statement", self.raw)
            self.table((body.get("into") or {}).get("rel"), "write", scope)
            skip.add("into")
        elif kind == "DropStmt":
            if body.get("removeType") not in _SQL_DROPPABLE_OBJECTS:
                raise _sql_deny("Unsupported or disallowed SQL statement", self.raw)
            for obj in body.get("objects", []):
                items = obj.get("List", {}).get("items", []) if isinstance(obj, dict) else []
                parts = [i.get("String", {}).get("sval") for i in items if isinstance(i, dict)]
                if not parts or not all(isinstance(p, str) and p for p in parts):
                    raise _sql_deny("Could not extract SQL table name", self.raw)
                rv = dict(zip(("catalogname", "schemaname", "relname")[-len(parts) :], parts))
                if len(parts) > 3:
                    raise _sql_deny("Could not extract SQL table name", self.raw)
                self.targets.append(("delete", f"table/{_sql_table_name(rv, self.raw)}"))
            skip.add("objects")
        for key, val in body.items():
            if key not in skip:
                self.walk(val, scope)

    def walk(self, node: Any, scope: frozenset[str]) -> None:
        if isinstance(node, list):
            for item in node:
                self.walk(item, scope)
            return
        if not isinstance(node, dict):
            return
        if len(node) == 1:
            kind, body = next(iter(node.items()))
            if isinstance(body, dict) and kind[:1].isupper():
                self.node(kind, body, scope)
                return
        if "relname" in node:  # bare RangeVar in a typed field
            self.table(node, "read", scope)
            return
        for val in node.values():
            self.walk(val, scope)

    def node(self, kind: str, body: dict[str, Any], scope: frozenset[str]) -> None:
        if kind in _SQL_DENIED_NODES:
            raise _sql_deny(f"Disallowed SQL side-channel construct: {kind}", self.raw)
        if kind.endswith("Stmt"):
            if kind not in _SQL_ALLOWED_NESTED_STMTS:
                raise _sql_deny(f"Unsupported or disallowed SQL statement: {kind}", self.raw)
            self.stmt(kind, body, scope)
            return
        if kind == "RangeVar":
            self.table(body, "read", scope)
            return
        if kind == "FuncCall":
            self.check_function(body)
        for val in body.values():
            self.walk(val, scope)


def parse_sql_resources(raw: str) -> list[tuple[str, str]]:
    """Deterministically extract ALL ``(action, 'table/<name>')`` pairs from a SQL statement.

    The statement is tokenized and parsed by PostgreSQL's own parser (pglast /
    libpg_query) and the AST is walked for every table reference: mutation targets
    (``INSERT``/``UPDATE`` -> write, ``DELETE``/``TRUNCATE``/``DROP`` -> delete, DDL and
    ``SELECT INTO`` -> write) and every other relation (FROM, JOIN, USING, subqueries,
    set operations, CTE bodies, RETURNING) -> read. Unparseable input, unknown
    statement types, multi-statement input, table functions, dangerous functions and
    lexically ambiguous input (text that another SQL dialect would execute but
    PostgreSQL treats as a literal or comment) raise ``ValueError`` so callers deny.

    Note: Argument-level SQL parsing is defense-in-depth. For strong isolation on
    arbitrary SQL tools, compile Agent RAC grants into native database roles via
    ``rac compile --target postgres``.
    """
    if not isinstance(raw, str) or not raw.strip():
        msg = "Expected non-empty SQL string"
        raise ValueError(msg)

    sql, tokens = _prepare_sql(raw)
    if not any(t.name not in _SQL_COMMENT_TOKENS and t.name != "ASCII_59" for t in tokens):
        msg = f"Empty SQL statement after stripping comments: {raw!r}"
        raise ValueError(msg)

    try:
        tree = json.loads(_pg_parser.parse_sql_json(sql))
    except Exception as exc:
        msg = f"Could not parse SQL statement ({exc}) (fail-closed): {raw!r}"
        raise ValueError(msg) from exc

    stmts = tree.get("stmts") or []
    if len(stmts) > 1:
        msg = f"Multi-statement SQL is not permitted: {raw!r}"
        raise ValueError(msg)
    if not stmts or not isinstance(stmts[0].get("stmt"), dict) or len(stmts[0]["stmt"]) != 1:
        msg = f"Could not extract SQL action and table from query: {raw!r}"
        raise ValueError(msg)

    kind, body = next(iter(stmts[0]["stmt"].items()))
    if kind not in _SQL_ALLOWED_STMTS or not isinstance(body, dict):
        raise _sql_deny(f"Unsupported or disallowed SQL statement: {kind}", raw)

    walker = _SqlResourceWalker(raw)
    walker.stmt(kind, body, frozenset())
    results = walker.results()
    if not results:
        msg = f"Could not extract SQL action and table from query: {raw!r}"
        raise ValueError(msg)
    return results


def _column_ref_parts(body: dict[str, Any]) -> list[str]:
    parts: list[str] = []
    for f in body.get("fields", []):
        if not isinstance(f, dict):
            continue
        if "A_Star" in f:
            parts.append("*")
        elif isinstance(f.get("String"), dict):
            parts.append(str(f["String"].get("sval", "")).lower())
    return parts


def parse_sql_columns(raw: str) -> dict[str, list[str]]:
    """Columns a SQL statement touches, per ``table/<name>`` (``"*"`` = every column).

    Fail-closed attribution for column scope checks: a column whose table is not named
    (``SELECT amount FROM a JOIN b``) counts against every table in the statement, a bare
    table or alias name (a whole-row reference such as ``row_to_json(t)``) and ``*`` count
    as every column, and ``INSERT`` without a column list counts as every column. The
    statement is validated by :func:`parse_sql_resources` first.
    """
    parse_sql_resources(raw)
    sql, _tokens = _prepare_sql(raw)
    tree = json.loads(_pg_parser.parse_sql_json(sql))
    tables: dict[str, str] = {}  # alias or name -> resource
    refs: list[list[str]] = []
    targets: list[tuple[str, list[str] | None]] = []  # (resource, columns or None=all)

    def resource_of(rv: dict[str, Any]) -> str | None:
        try:
            return f"table/{_sql_table_name(rv, raw)}"
        except ValueError:
            return None

    def visit(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item)
            return
        if not isinstance(node, dict):
            return
        for kind, body in node.items():
            if kind == "RangeVar" and isinstance(body, dict):
                res = resource_of(body)
                if res is not None:
                    tables.setdefault(str(body.get("relname", "")).lower(), res)
                    if body.get("schemaname"):
                        tables.setdefault(
                            f"{str(body['schemaname']).lower()}.{str(body['relname']).lower()}", res
                        )
                    alias = (body.get("alias") or {}).get("aliasname")
                    if isinstance(alias, str):
                        tables[alias.lower()] = res
            elif kind == "ColumnRef" and isinstance(body, dict):
                refs.append(_column_ref_parts(body))
            elif kind in ("InsertStmt", "UpdateStmt") and isinstance(body, dict):
                rel = body.get("relation")
                res = resource_of(rel) if isinstance(rel, dict) else None
                if res is not None:
                    key = "cols" if kind == "InsertStmt" else "targetList"
                    names = [
                        str(t["ResTarget"].get("name", "")).lower()
                        for t in body.get(key) or []
                        if isinstance(t, dict) and isinstance(t.get("ResTarget"), dict)
                        and t["ResTarget"].get("name")
                    ]
                    targets.append((res, names or None))
            if isinstance(body, dict | list):
                visit(body)
            elif "relname" in node:
                pass
        if "relname" in node and "RangeVar" not in node:
            res = resource_of(node)
            if res is not None:
                tables.setdefault(str(node.get("relname", "")).lower(), res)

    visit(tree.get("stmts") or [])
    all_tables = sorted(set(tables.values()))
    out: dict[str, set[str]] = {t: set() for t in all_tables}
    for parts in refs:
        if not parts:
            continue
        col = parts[-1]
        qual = ".".join(parts[:-1])
        if len(parts) == 1 and col in tables:
            out[tables[col]].add("*")  # whole-row reference to a table or alias
            continue
        owners = [tables[qual]] if qual and qual in tables else all_tables
        for t in owners:
            out.setdefault(t, set()).add(col)
    for res, names in targets:
        out.setdefault(res, set()).update(names if names is not None else ["*"])
    return {t: sorted(c for c in cols if c) for t, cols in out.items()}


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

    def _extract_columns(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, list[str]]:
        raw = _extract_arg(args, kwargs, arg_name, arg_index)
        return parse_sql_columns(raw)

    def _extractor(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[str, str]:
        pairs = _extract_all(args, kwargs)
        return pairs[0]

    _extractor._extract_all = _extract_all  # type: ignore[attr-defined]
    _extractor._extract_columns = _extract_columns  # type: ignore[attr-defined]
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


def _log_refusal(
    graph: Any,
    code: str,
    detail: str,
    *,
    agent_id: str,
    action: str,
    resource: str,
    on_behalf_of: str | None,
) -> str:
    """Write a deny ``DecisionRecord`` with rule *code*; return its decision ID."""
    from .decision_log import DecisionRecord, shared_decision_log

    record = DecisionRecord(
        agent_id=agent_id,
        on_behalf_of=on_behalf_of,
        action=action,
        resource=resource,
        decision="deny",
        decided_by="agent",
        rule=code,
        rule_detail=detail[:500],
    )
    log = getattr(graph, "decision_log", None) or shared_decision_log()
    log.write(record)
    return record.decision_id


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
        return self._decide(action, resource, on_behalf_of=on_behalf_of)[0] == "allow"

    def _decide(
        self,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        columns: list[str] | None = None,
    ) -> tuple[str, str | None]:
        """Return ``(decision, decision_id)``; decision is allow, approval_required or deny."""
        if hasattr(self._graph, "explain_access"):
            extra: dict[str, Any] = {"columns": columns} if columns is not None else {}
            record = self._graph.explain_access(
                self.agent_id, action, resource, on_behalf_of=on_behalf_of, **extra
            )
            decision = str(record.decision)
            did = getattr(record, "decision_id", None)
        elif hasattr(self._graph, "evaluate_access"):
            decision = str(
                self._graph.evaluate_access(
                    self.agent_id, action, resource, on_behalf_of=on_behalf_of
                )
            )
            did = None
        elif hasattr(self._graph, "can_act"):
            decision = (
                "allow"
                if self._graph.can_act(
                    self.agent_id,
                    action,
                    resource,
                    on_behalf_of=on_behalf_of,
                )
                else "deny"
            )
            did = None
        elif hasattr(self._graph, "can"):
            decision = "allow" if self._graph.can(self.agent_id, action, resource) else "deny"
            did = None
        else:
            msg = "graph must implement can_act() or can()"
            raise TypeError(msg)
        if decision not in ("allow", "approval_required", "deny"):
            decision = "deny"
        return decision, did

    def _refuse_scope(
        self,
        code: str,
        detail: str,
        *,
        action: str,
        resource: str,
        on_behalf_of: str | None,
        function_name: str | None,
        mode: GuardMode,
        hook: Callable[[GuardEvent], Any] | None,
    ) -> None:
        """Write a refusal with *code* to the decision log, emit the event, raise in enforce."""
        did = _log_refusal(
            self._graph, code, detail, agent_id=self.agent_id, action=action,
            resource=resource, on_behalf_of=on_behalf_of,
        )
        event = GuardEvent(
            agent_id=self.agent_id,
            action=action,
            resource=resource,
            on_behalf_of=on_behalf_of,
            mode=mode,
            outcome="deny" if mode == "enforce" else "shadow_deny",
            allowed=mode != "enforce",
            function_name=function_name,
            reason=f"{code}: {detail}",
            decision_id=did,
        )
        self._emit_event(event, hook_override=hook)
        if mode == "enforce":
            raise AccessDeniedError(
                f"{code}: {detail}",
                agent_id=self.agent_id,
                action=action,
                resource=resource,
                on_behalf_of=on_behalf_of,
                decision_id=did,
            )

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
                try:
                    resolved_obo = _resolve_on_behalf_of(obo_resolver, args, merged_kwargs)
                except ValueError as exc:
                    if getattr(exc, "code", None) != LOGIN_NOT_VERIFIED:
                        raise
                    self._refuse_scope(
                        LOGIN_NOT_VERIFIED,
                        f"The login could not be verified: {exc}",
                        action=derived_action,
                        resource=derived_resource,
                        on_behalf_of=None,
                        function_name=fn.__name__,
                        mode=effective_mode,
                        hook=audit_hook,
                    )
                    resolved_obo = None
                columns_by_table: dict[str, list[str]] = {}
                extract_columns = getattr(extractor, "_extract_columns", None)
                if callable(extract_columns):
                    columns_by_table = extract_columns(args, merged_kwargs)
                claimed = merged_kwargs.get("on_behalf_of")
                if (
                    isinstance(claimed, str)
                    and claimed.strip()
                    and claimed.strip() != (resolved_obo or "")
                ):
                    # The person comes from the verified login, never from the agent's claim.
                    self._refuse_scope(
                        ON_BEHALF_OF_MISMATCH,
                        f"The agent named {claimed.strip()!r} as the person it works for, which "
                        f"differs from the verified login ({resolved_obo or 'none'}).",
                        action=derived_action,
                        resource=derived_resource,
                        on_behalf_of=resolved_obo,
                        function_name=fn.__name__,
                        mode=effective_mode,
                        hook=audit_hook,
                    )
                    if effective_mode == "enforce":
                        return call_kwargs  # unreachable: _refuse_scope raised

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
                # Most restrictive wins: any deny beats approval_required, which beats allow.
                denied_pair: tuple[str, str] | None = None
                denied_id: str | None = None
                approval_pair: tuple[str, str] | None = None
                approval_id: str | None = None
                for req_act, req_res in derived_pairs:
                    dec, did = self._decide(
                        req_act,
                        req_res,
                        on_behalf_of=resolved_obo,
                        columns=columns_by_table.get(req_res),
                    )
                    if dec == "deny":
                        denied_pair, denied_id = (req_act, req_res), did
                        break
                    if dec == "approval_required" and approval_pair is None:
                        approval_pair, approval_id = (req_act, req_res), did
                needs_approval = denied_pair is None and approval_pair is not None
                if needs_approval:
                    denied_pair, denied_id = approval_pair, approval_id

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
                    (
                        f"Agent {self.agent_id!r} denied {derived_action!r} on "
                        f"{derived_resource!r}: human approval required"
                    )
                    if needs_approval
                    else f"Agent {self.agent_id!r} denied {derived_action!r} on {derived_resource!r}"
                ) + (f" (on_behalf_of={resolved_obo!r})" if resolved_obo else "")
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
                        decision_id=denied_id,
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
                    outcome="approval_required" if needs_approval else "deny",
                    allowed=False,
                    declared_action=norm_decl_action,
                    declared_resource=norm_decl_resource,
                    function_name=fn.__name__,
                    reason=reason,
                    decision_id=denied_id,
                )
                self._emit_event(event, hook_override=audit_hook)
                logger.warning("RAC access %s: %s", event.outcome, reason)
                err_cls = ApprovalRequiredError if needs_approval else AccessDeniedError
                raise err_cls(
                    reason,
                    agent_id=self.agent_id,
                    action=derived_action,
                    resource=derived_resource,
                    on_behalf_of=resolved_obo,
                    decision_id=denied_id,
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
    "ApprovalRequiredError",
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
