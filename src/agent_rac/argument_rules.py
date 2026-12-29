"""Shared rules that turn tool-call arguments into resources and actions.

Used by the MCP proxy and the framework guards when no :class:`~agent_rac.tool_contracts.ToolContract`
is declared for a tool. The rules only see names and values, so they err on the strict side:

- an argument is a resource if its *name* says so (``path``, ``output_path``, ``targetUrl``) or
  its *value* has the shape of a path, URL or SQL statement;
- JSON packed inside a string is opened and inspected;
- a tool whose name does not say "read" needs write access to the files it names.

Guessing cannot be complete. Declare a tool contract for any tool that matters.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal

ArgumentKind = Literal["file", "url", "uri", "sql"]

_FILE_KEYS = frozenset(
    {
        "path", "paths", "file_path", "filepath", "filename", "file", "files", "source", "src",
        "dest", "destination", "target", "dir", "directory", "folder", "folders", "cwd", "root",
        "workdir", "glob", "globs",
    }
)  # fmt: skip
_URI_KEYS = frozenset({"uri", "uris", "file_uri"})
_URL_KEYS = frozenset({"url", "urls", "endpoint", "href"})
_SQL_KEYS = frozenset({"query", "sql", "statement"})

RESOURCE_KEYS = (_FILE_KEYS - {"folder", "folders", "cwd", "root", "workdir", "glob", "globs"}) | {
    "uri", "file_uri",
} | _URL_KEYS | _SQL_KEYS  # fmt: skip

# Matched against the end of the name with separators removed, so ``outputPath``,
# ``output_path`` and ``output-path`` are all recognised.
_FILE_SUFFIXES = ("path", "paths", "filename", "filenames", "directory", "directories", "folder", "pathname")
_FILE_LAST_TOKENS = frozenset({"file", "files", "dir", "dirs"})
_URL_SUFFIXES = ("url", "urls", "webhook", "website", "hostname")
_URL_LAST_TOKENS = frozenset({"link", "links", "host", "hosts", "endpoint", "endpoints", "href"})
_URI_SUFFIXES = ("uri", "uris")

# Names whose value is a path only when it contains a separator.
_MAYBE_FILE_KEYS = frozenset({"from", "to", "old", "new", "input", "output", "dst", "location"})

# Free text written by the agent. Its value may legitimately contain a path, a URL or JSON.
_FREE_TEXT_KEYS = frozenset(
    {
        "content", "contents", "text", "body", "message", "description", "title", "comment",
        "filetext", "oldstring", "newstring", "oldstr", "newstr", "oldtext", "newtext",
        "prompt", "code", "patch", "diff", "summary", "reason", "note", "notes", "memo",
        "thought", "goal", "question",
        # Expressions that look like paths.
        "xpath", "jsonpath", "selector", "css", "locator", "expression", "regex", "pattern", "jq",
    }
)  # fmt: skip

_ZERO_WIDTH = "\ufeff\u200b\u200c\u200d\u2060"
_IGNORED_EDGES = "".join(map(chr, range(0x21))) + "\x7f\x85\xa0" + _ZERO_WIDTH
# ``https:/host`` and ``https:\\host`` are repaired by lenient clients, so they count as URLs.
_URL_SHAPE = re.compile(
    r"^(?:(?:https?|wss?|ftps?|file):|[a-z][a-z0-9+.-]*://|//[\w-]+(?:\.[\w-]+)+(?:[:/?#]|$))",
    re.IGNORECASE,
)
_WEB_URL = re.compile(r"^(?:https?:|//)", re.IGNORECASE)
_PATH_SHAPE = re.compile(
    r"^(?:/|~(?:[/\\]|$|[\w.-]+[/\\])|\.{1,2}(?:[/\\]|$)|[A-Za-z]:[/\\]|\\\\)"
)
_BOOLISH = frozenset({"true", "false", "yes", "no", "on", "off", "none", "null"})
_FLAG_PREFIXES = frozenset({"has", "is", "with", "no", "include", "use", "enable", "allow", "follow"})
# Statements whose first words are enough: ordinary prose does not start like this.
_SQL_SHAPE = re.compile(
    r"^(?:insert\s+into\s|update\s+(?:only\s+)?\S+\s+(?:as\s+\S+\s+)?set\s|delete\s+from\b|merge\s+into\s"
    r"|(?:drop|alter|truncate)\s+(?:table|view|schema|database|index|function|role|user)\s"
    r"|create\s+(?:or\s+replace\s+)?(?:temp\s+)?table\s+\S+\s*(?:\(|as\b)"
    r"|copy\s+\S+\s+(?:to|from)\s|grant\s.+\son\s.+\sto\s|revoke\s.+\son\s.+\sfrom\s"
    r"|with\s+(?:recursive\s+)?\S+\s+as\s*\(|call\s+[\w.]+\s*\(|do\s+\$|table\s+\w+\s*;?$"
    r"|select\b.*\bfrom\s+[`\[\"])",
    re.IGNORECASE | re.DOTALL,
)
# Statements that also read as prose ("select the best option"): SQL only if they parse.
_SQL_MAYBE = re.compile(
    r"^(?:select|explain|truncate|begin|start|values|create|drop|alter|execute|lock|refresh)\b",
    re.IGNORECASE,
)
_SQL_COMMENTS = re.compile(r"/\*.*?\*/|--[^\n]*(?:\n|$)", re.DOTALL)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_MAX_DEPTH = 8


def _tokens(name: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", _CAMEL.sub("_", name).lower()) if t]


def _iter_leaves(obj: Any, key: str | None, depth: int) -> list[tuple[str | None, Any]]:
    """Yield ``(argument_name, leaf)`` pairs; raise when nesting is too deep to inspect."""
    if depth <= 0:
        msg = "Tool arguments exceed maximum inspection depth (fail-closed)"
        raise ValueError(msg)
    if isinstance(obj, Mapping):
        out: list[tuple[str | None, Any]] = []
        for k, v in obj.items():
            name = str(k)
            # ``files: {"/etc/shadow": "x"}`` names the file in the key.
            shaped = _clean(name)
            if _PATH_SHAPE.match(shaped) or _URL_SHAPE.match(shaped):
                out.append((None, name))
            elif key is not None and _names_a_file(key) and "/" in name:
                out.append(("path", name))
            out.extend(_iter_child(v, name, depth))
        return out
    out = []
    for item in obj:
        out.extend(_iter_child(item, key, depth))
    return out


def _iter_child(val: Any, key: str | None, depth: int) -> list[tuple[str | None, Any]]:
    if isinstance(val, (Mapping, list, tuple, set, frozenset)):
        return _iter_leaves(val, key, depth - 1)
    if isinstance(val, os.PathLike):
        val = os.fspath(val)
    if isinstance(val, str) and "".join(_tokens(key or "")) not in _FREE_TEXT_KEYS:
        packed = _packed_json(val)
        if packed is not None:
            # The text itself stays checked: ``[1]`` is JSON and also a valid file pattern.
            return [(key, val), *_iter_leaves(packed, key, depth - 1)]
    return [(key, val)]


def _packed_json(val: str) -> dict[str, Any] | list[Any] | None:
    text = val.lstrip(_ZERO_WIDTH).strip()
    if not text or text[0] not in "{[":
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def iter_argument_leaves(arguments: Mapping[str, Any]) -> list[tuple[str | None, Any]]:
    return _iter_leaves(arguments, None, _MAX_DEPTH)


def _has_sql_shape(value: str) -> bool:
    text = re.sub(r"^[\s;(]+", "", _SQL_COMMENTS.sub(" ", value))
    parts = [p.lstrip(" \t\r\n(") for p in text.split(";")]
    if any(_SQL_SHAPE.match(p) for p in parts):
        return True
    if not _SQL_MAYBE.match(text):
        return False
    try:
        from pglast import parse_sql
        from pglast.parser import ParseError
    except ImportError:
        return bool(re.search(r"\bfrom\b", text, re.IGNORECASE))
    try:
        parse_sql(value)
    except ParseError:
        return False
    # "select a hotel" parses as well. It touches nothing without FROM or a function call.
    return not re.match(r"select\b", text, re.IGNORECASE) or bool(
        re.search(r"\bfrom\b|\(", text, re.IGNORECASE)
    )


def _clean(value: str) -> str:
    """Drop everything a lenient path or URL parser would skip at the ends."""
    return value.strip(_IGNORED_EDGES)


def _names_a_file(name: str) -> bool:
    tokens = _tokens(name)
    compact = "".join(tokens)
    if compact in _FREE_TEXT_KEYS:
        return False
    return (
        name.strip().lower() in _FILE_KEYS
        or compact.endswith(_FILE_SUFFIXES)
        or bool(tokens and tokens[-1] in _FILE_LAST_TOKENS)
    )


def _kind(name: str, value: str, *, sql_tool: bool) -> ArgumentKind | None:
    from .guard import looks_like_sql

    low = name.strip().lower()
    tokens = _tokens(name.strip())
    compact = "".join(tokens)
    last = tokens[-1] if tokens else ""

    if low in _SQL_KEYS:
        strict = low != "query" or sql_tool or looks_like_sql(value)
        return "sql" if strict else None
    if "sql" in tokens or compact.endswith("sql") or last == "stmt":
        return "sql"
    if value.lower() in _BOOLISH and low not in _FILE_KEYS and (
        tokens[0] in _FLAG_PREFIXES or last in _URL_LAST_TOKENS
    ):
        return None
    if compact in _FREE_TEXT_KEYS:
        return "sql" if sql_tool and _has_sql_shape(value) else None
    if low in _URI_KEYS or compact.endswith(_URI_SUFFIXES):
        return "file" if _PATH_SHAPE.match(value) and not value.startswith(("//", "\\\\")) else "uri"
    if low in _URL_KEYS or compact.endswith(_URL_SUFFIXES) or last in _URL_LAST_TOKENS:
        return "url"
    if _names_a_file(name):
        # ``output_path: https://host/x`` is a URL. With ``..`` it is a path in disguise.
        web = low not in _FILE_KEYS and _WEB_URL.match(value) and ".." not in value
        return "url" if web else "file"

    # The name says nothing. Look at the value.
    if _has_sql_shape(value):
        return "sql"
    if _URL_SHAPE.match(value):
        return "uri"
    if _PATH_SHAPE.match(value):
        return "file"
    if compact in _MAYBE_FILE_KEYS and re.search(r"[/\\]", value) and not re.search(r"\s", value):
        return "file"
    return None


def classify_arguments(
    arguments: Mapping[str, Any], *, sql_tool: bool
) -> list[tuple[ArgumentKind, str]]:
    """Return every argument value that names a resource, with its kind."""
    return classify_items(iter_argument_leaves(arguments), sql_tool=sql_tool)


def classify_items(
    items: Iterable[tuple[str | None, Any]], *, sql_tool: bool
) -> list[tuple[ArgumentKind, str]]:
    out: list[tuple[ArgumentKind, str]] = []
    for name, raw in items:
        for key, val in _iter_child(raw, name, _MAX_DEPTH):
            out.extend(_classify_one(key, val, sql_tool=sql_tool))
    return out


def _classify_one(key: str | None, val: Any, *, sql_tool: bool) -> list[tuple[ArgumentKind, str]]:
    if not isinstance(val, str):
        return []
    cleaned = _clean(val)
    if not cleaned:
        return []
    kind = _kind(key or "", cleaned, sql_tool=sql_tool)
    if kind is None:
        return []
    if kind in ("url", "uri") and any(c not in "\t\n\r" and ord(c) < 0x20 for c in val):
        msg = f"Control character in URL argument: {val!r}"
        raise ValueError(msg)
    return [(kind, cleaned)]


# ── Actions ────────────────────────────────────────────────────────────────

# Matched anywhere in the name (long-standing, conservative behaviour).
_DELETE_HINTS = ("delete", "remove", "unlink", "rm", "purge")
_WRITE_HINTS = ("write", "edit", "create", "update", "save", "append", "patch", "put", "mkdir")

_DELETE_VERBS = frozenset({"del", "erase", "wipe", "destroy", "drop", "clean"})
_WRITE_VERBS = frozenset(
    {
        "move", "mv", "rename", "copy", "cp", "truncate", "upload", "download", "store", "set",
        "insert", "add", "replace", "modify", "change", "chmod", "chown", "touch", "sync",
        "import", "export", "extract", "unzip", "link", "symlink", "format", "overwrite",
        "apply", "commit", "push", "post", "send", "execute", "exec", "run", "manage",
    }
)  # fmt: skip
_READ_VERBS = frozenset(
    {
        "read", "get", "list", "ls", "search", "find", "view", "cat", "show", "stat", "info",
        "head", "tail", "grep", "glob", "tree", "fetch", "load", "open", "lookup", "describe",
        "check", "count", "diff", "compare", "analyze", "inspect", "scan", "lint", "parse",
        "preview", "query", "select", "exists", "summarize", "explain", "validate", "status",
        "log", "blame", "history",
    }
)  # fmt: skip
_READ_PREFIXES = ("read", "list", "search", "find", "view", "show", "grep", "fetch", "load")

_OPERATION_KEYS = frozenset(
    {"operation", "op", "action", "method", "httpmethod", "requestmethod", "verb", "mode"}
)
_RANK = {"read": 0, "write": 1, "delete": 2}


def named_operations(arguments: Mapping[str, Any]) -> set[str]:
    """CRUD operations named by any operation-like argument, at any depth."""
    from .mcp_operations import _map_token

    found: set[str] = set()
    for key, val in iter_argument_leaves(arguments):
        if isinstance(val, str) and "".join(_tokens(key or "")) in _OPERATION_KEYS:
            op = _map_token(val)
            if op is not None:
                found.add(op)
    return found


def infer_file_action(tool_name: str, arguments: Mapping[str, Any] | None = None) -> str:
    """Action a tool needs on the files it names: ``read`` only when something says so."""
    from .mcp_operations import _map_token

    args = arguments or {}
    low = (tool_name or "").lower()
    tokens = set(_tokens(tool_name or ""))

    if any(h in low for h in _DELETE_HINTS) or tokens & _DELETE_VERBS:
        return "delete"
    level = None
    if any(h in low for h in _WRITE_HINTS) or tokens & _WRITE_VERBS:
        level = "write"
    elif tokens & _READ_VERBS or low.startswith(_READ_PREFIXES):
        level = "read"

    named = {"read" if op == "read" else "delete" if op == "delete" else "write" for op in named_operations(args)}
    for key, val in iter_argument_leaves(args):
        # ``op: write`` and other values outside the CRUD table: not provably a read.
        name = "".join(_tokens(key or ""))
        if name not in _OPERATION_KEYS - {"mode"} or not isinstance(val, str) or not val.strip():
            continue
        unclear = level is None or any(h in val.lower() for h in _WRITE_HINTS)
        if _map_token(val) is None and unclear:
            named.add("write")
    mode = str(args.get("mode", "")).strip().lower()
    if re.fullmatch(r"r[bt]?|read(?:[ _-]?only)?", mode):
        named.add("read")
    elif any(ch in mode for ch in "wa+") and "delete" not in named:
        named.add("write")
    if level is not None:
        named.add(level)
    # Neither the name nor the arguments say: assume it can write.
    return max(named, key=_RANK.__getitem__) if named else "write"


_MUTATING_METHODS = {"POST": "write", "PUT": "write", "PATCH": "write", "DELETE": "delete"}
_BODY_KEYS = frozenset({"body", "data", "json", "payload", "form", "formdata"})


def mutating_http_actions(arguments: Mapping[str, Any]) -> list[str]:
    """Actions implied by a mutating HTTP verb under *any* argument name."""
    return [
        _MUTATING_METHODS[val.strip().upper()]
        for _key, val in iter_argument_leaves(arguments)
        if isinstance(val, str) and val.strip().upper() in _MUTATING_METHODS
    ]


def has_request_body(arguments: Mapping[str, Any]) -> bool:
    return any("".join(_tokens(str(k))) in _BODY_KEYS and v for k, v in arguments.items())
