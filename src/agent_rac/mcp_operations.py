"""Generic, deterministic operation detection & extraction for multiplexed MCP tools.

Many MCP servers expose a single "meta-tool" that can perform multiple CRUD operations:
- Structured-parameter tools (e.g. ``method: "PATCH"`` or ``operation: "update"``)
- SQL query tools (e.g. ``execute_sql(query="UPDATE ...")``)
- Code-mode tools (e.g. Cloudflare ``execute(code="async () => cloudflare.request({ method: 'PUT', ... })")``)

This module provides two deterministic functions with zero vendor hardcoding:
1. :func:`detect_tool_operations` — inspects a tool's JSON Schema and description at
   onboarding time to determine whether it supports multiple CRUD operations
   (``read``, ``create``, ``update``, ``delete``).
2. :func:`extract_call_operations` — inspects ``tools/call`` arguments at runtime in
   ``mcp_proxy.py`` using structured param lookup, ``pglast`` SQL AST, or ``tree-sitter``
   JavaScript AST, **failing closed** on dynamic or obfuscated calls.
"""

from __future__ import annotations

import re
from typing import Any, Literal

__all__ = [
    "ALL_OPERATIONS",
    "Operation",
    "detect_tool_operations",
    "extract_call_operations",
]

Operation = Literal["read", "create", "update", "delete"]
ALL_OPERATIONS: tuple[Operation, ...] = ("read", "create", "update", "delete")

_METHOD_TO_OP: dict[str, Operation] = {
    "get": "read",
    "head": "read",
    "options": "read",
    "read": "read",
    "list": "read",
    "fetch": "read",
    "select": "read",
    "search": "read",
    "query": "read",
    "post": "create",
    "create": "create",
    "add": "create",
    "insert": "create",
    "new": "create",
    "put": "update",
    "patch": "update",
    "update": "update",
    "edit": "update",
    "modify": "update",
    "set": "update",
    "upsert": "update",
    "delete": "delete",
    "del": "delete",
    "remove": "delete",
    "drop": "delete",
    "destroy": "delete",
}

_OP_PARAM_NAMES = frozenset({"method", "http_method", "operation", "action", "op", "mode"})
_SQL_PARAM_NAMES = frozenset({"sql", "query", "statement"})
_CODE_PARAM_NAMES = frozenset({"code", "script", "javascript", "js"})

_CRUD_DESC_RE = re.compile(
    r"\b(?:read|create|update|delete|GET|POST|PUT|PATCH|DELETE|SELECT|INSERT|UPDATE)\b"
)
_SQL_DESC_RE = re.compile(r"\b(?:sql|postgres|postgresql|mysql|sqlite|database|select|insert)\b", re.I)


def _map_token(raw: str) -> Operation | None:
    cleaned = raw.strip().lower()
    if cleaned in _METHOD_TO_OP:
        return _METHOD_TO_OP[cleaned]
    for prefix, op in (
        ("read", "read"),
        ("get", "read"),
        ("list", "read"),
        ("create", "create"),
        ("add", "create"),
        ("update", "update"),
        ("edit", "update"),
        ("patch", "update"),
        ("delete", "delete"),
        ("remove", "delete"),
    ):
        if cleaned.startswith(prefix + "_") or cleaned.startswith(prefix + "-"):
            return op
    return None


def _ordered_ops(ops: set[Operation]) -> list[Operation]:
    return [op for op in ALL_OPERATIONS if op in ops]


# --------------------------------------------------------------------------------------
# 1. Schema-time detection (onboarding / tool discovery)
# --------------------------------------------------------------------------------------


def detect_tool_operations(
    name: str,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
    *,
    read_only_hint: bool | None = None,
) -> list[Operation]:
    """Return supported CRUD operations if *name* is a multiplexed tool, else ``[]``."""
    if read_only_hint is True:
        return []
    props = input_schema.get("properties") if isinstance(input_schema, dict) else None
    props = props if isinstance(props, dict) else {}

    # Pattern A: Explicit enum / structured operation parameter
    for pname, pdef in props.items():
        if not isinstance(pname, str) or not isinstance(pdef, dict):
            continue
        enum_vals = pdef.get("enum")
        if isinstance(enum_vals, list):
            mapped = {
                op for v in enum_vals if isinstance(v, str) and (op := _map_token(v)) is not None
            }
            if len(mapped) >= 2:
                return _ordered_ops(mapped)
        if pname.lower() in _OP_PARAM_NAMES:
            pdesc = str(pdef.get("description") or "")
            mapped = {op for tok in _CRUD_DESC_RE.findall(pdesc) if (op := _map_token(tok))}
            if len(mapped) >= 2:
                return _ordered_ops(mapped)

    # Pattern B: SQL query execution tool (e.g. execute_sql, run_query)
    lower_name = name.lower()
    has_sql_param = any(isinstance(k, str) and k.lower() in _SQL_PARAM_NAMES for k in props)
    if has_sql_param and (
        "sql" in lower_name
        or ("execute" in lower_name and _SQL_DESC_RE.search(description))
        or ("query" in lower_name and _SQL_DESC_RE.search(description) and "read" not in lower_name and "search" not in lower_name)
    ):
        return list(ALL_OPERATIONS)

    # Pattern C: Code-mode execution tool (e.g. Cloudflare execute, JS/script runner)
    has_code_param = any(isinstance(k, str) and k.lower() in _CODE_PARAM_NAMES for k in props)
    if has_code_param:
        mapped = {op for tok in _CRUD_DESC_RE.findall(description) if (op := _map_token(tok))}
        if len(mapped) >= 2 or "execute" in lower_name:
            return _ordered_ops(mapped) if len(mapped) >= 2 else list(ALL_OPERATIONS)

    return []


# --------------------------------------------------------------------------------------
# 2. Runtime operation extraction (mcp_proxy.py — deterministic & fail-closed)
# --------------------------------------------------------------------------------------


def _extract_sql_operations(sql: str) -> tuple[list[Operation], bool]:
    try:
        from pglast import ast as pg_ast
        from pglast import parser as pg_parser

        stmts = pg_parser.parse_sql(sql)
    except Exception:  # noqa: BLE001 - fail closed on unparseable SQL
        return [], True

    if not stmts:
        return [], True

    ops: set[Operation] = set()
    ambiguous = False

    def _visit_stmt(stmt: Any) -> None:
        nonlocal ambiguous
        if ambiguous or stmt is None:
            return
        # Inspect WITH clause CTEs recursively (writable CTEs like WITH d AS (DELETE ...) SELECT ...)
        with_clause = getattr(stmt, "withClause", None)
        if with_clause is not None:
            for cte in getattr(with_clause, "ctes", None) or ():
                _visit_stmt(getattr(cte, "ctequery", None))
                if ambiguous:
                    return

        if isinstance(stmt, pg_ast.SelectStmt):
            if getattr(stmt, "intoClause", None) is not None:
                ops.add("create")
            ops.add("read")
            # Set operations (UNION / INTERSECT / EXCEPT)
            if getattr(stmt, "larg", None) is not None:
                _visit_stmt(stmt.larg)
            if getattr(stmt, "rarg", None) is not None:
                _visit_stmt(stmt.rarg)
        elif isinstance(stmt, pg_ast.InsertStmt):
            ops.add("create")
            if getattr(stmt, "selectStmt", None) is not None:
                _visit_stmt(stmt.selectStmt)
        elif isinstance(stmt, (pg_ast.UpdateStmt, pg_ast.CreateStmt, pg_ast.AlterTableStmt)):
            ops.add("update")
        elif isinstance(stmt, (pg_ast.DeleteStmt, pg_ast.DropStmt, pg_ast.TruncateStmt)):
            ops.add("delete")
        elif isinstance(stmt, pg_ast.MergeStmt):
            ops.update({"create", "update", "delete"})
        else:
            ambiguous = True  # unknown DDL/DCL statement -> fail closed

    for raw in stmts:
        _visit_stmt(raw.stmt)
        if ambiguous:
            return [], True
    if not ops:
        return [], True
    return _ordered_ops(ops), False


_DANGEROUS_JS_IDENT = frozenset({"eval", "Function", "Reflect", "Proxy", "Request"})
_AXIOS_METHOD_MAP: dict[str, Operation] = {
    "get": "read",
    "head": "read",
    "options": "read",
    "post": "create",
    "put": "update",
    "patch": "update",
    "delete": "delete",
}


def _strip_js_string(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"}:
        inner = raw[1:-1]
        if raw[0] == "`" and "${" in inner:
            return None  # template interpolation is dynamic -> fail closed
        if "\\" in inner:
            return None  # unicode/hex/escape sequences in key/method -> fail closed
        return inner
    return None


def _extract_js_code_operations(code: str) -> tuple[list[Operation], bool]:
    """Parse JS code with tree-sitter and extract HTTP operations (fail-closed)."""
    try:
        from tree_sitter_language_pack import get_parser

        parser = get_parser("javascript")
    except Exception:  # noqa: BLE001 - fail closed if JS AST parser unavailable
        return [], True

    src = code.encode("utf-8", errors="replace")
    tree = parser.parse(src)
    root = tree.root_node
    if root.has_error:
        return [], True

    ops: set[Operation] = set()
    ambiguous = False
    found_request_call = False

    def text_of(node: Any) -> str:
        return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def inspect_options_object(obj_node: Any) -> bool:
        """Return True if an explicit static ``method`` property was found.

        H-6: Fails closed (``ambiguous = True``) on any non-static property construct
        (shorthand ``{ method }``, getters/methods, computed keys, unicode escapes,
        or spread elements) so mutating options can never default to ``read``.
        """
        nonlocal ambiguous
        saw_method = False
        for child in obj_node.named_children:
            if child.type == "comment":
                continue
            if child.type != "pair":
                # Reject spread_element, shorthand_property_identifier, method_definition, etc.
                ambiguous = True
                return False
            key_node = child.child_by_field_name("key")
            val_node = child.child_by_field_name("value")
            if key_node is None or val_node is None:
                ambiguous = True
                return False
            if key_node.type == "property_identifier":
                key_raw = text_of(key_node)
                if "\\" in key_raw:
                    ambiguous = True
                    return False
            elif key_node.type == "string":
                key_raw = _strip_js_string(text_of(key_node))
                if key_raw is None:
                    ambiguous = True
                    return False
            else:
                # Reject computed_property_name, number, etc.
                ambiguous = True
                return False
            if key_raw.lower() == "method":
                saw_method = True
                if val_node.type not in {"string", "template_string"}:
                    ambiguous = True
                    return True
                lit = _strip_js_string(text_of(val_node))
                op = _map_token(lit) if lit is not None else None
                if op is None:
                    ambiguous = True
                else:
                    ops.add(op)
        return saw_method

    def walk(node: Any) -> None:
        nonlocal ambiguous, found_request_call
        if ambiguous:
            return
        if node.type == "identifier" and text_of(node) in _DANGEROUS_JS_IDENT:
            ambiguous = True
            return
        # Block aliasing of fetch/request (e.g. `const f = fetch; f(...)` or destructuring)
        if node.type in {"variable_declarator", "assignment_expression"}:
            rhs = node.child_by_field_name("value") or node.child_by_field_name("right")
            if rhs is not None and rhs.type in {"identifier", "member_expression"}:
                rhs_tail = text_of(rhs).rsplit(".", 1)[-1].lower()
                if rhs_tail in {"fetch", "request"} or rhs_tail in _AXIOS_METHOD_MAP:
                    ambiguous = True
                    return
        if node.type == "subscript_expression":
            # Computed member access like cloudflare["req" + "uest"] -> fail closed
            idx = node.child_by_field_name("index")
            if idx is not None and idx.type not in {"number"}:
                ambiguous = True
                return
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is not None and args is not None:
                fn_text = text_of(fn)
                last_prop = fn_text.rsplit(".", 1)[-1].lower()
                named_args = [c for c in args.named_children if c.type != "comment"]
                if last_prop in {"request", "fetch"} or fn_text.lower() == "fetch":
                    found_request_call = True
                    obj_arg = next((a for a in named_args if a.type == "object"), None)
                    if obj_arg is not None:
                        saw_method = inspect_options_object(obj_arg)
                        if not saw_method and not ambiguous:
                            ops.add("read")  # default HTTP method is GET
                    elif (
                        len(named_args) == 1
                        and last_prop == "fetch"
                        and named_args[0].type in {"string", "template_string"}
                    ):
                        ops.add("read")  # fetch("https://...") with literal URL defaults to GET
                    else:
                        ambiguous = True
                        return
                elif last_prop in _AXIOS_METHOD_MAP and "." in fn_text:
                    found_request_call = True
                    ops.add(_AXIOS_METHOD_MAP[last_prop])
        for child in node.named_children:
            walk(child)

    walk(root)
    if ambiguous or not found_request_call or not ops:
        return [], True
    return _ordered_ops(ops), False


def extract_call_operations(
    tool_name: str, arguments: dict[str, Any]
) -> tuple[list[Operation], bool]:
    """Deterministically extract CRUD operations from a ``tools/call`` invocation.

    H-4: Inspects ALL matching keys across structured op/method, SQL, and JS code
    categories and unions their operations (never allowing an extraneous ``mode``
    parameter to shadow a ``query`` or ``code`` payload). Returns ``([], True)``
    fail-closed if any matching parameter is ambiguous.
    """
    if not isinstance(arguments, dict):
        return [], True

    ops: set[Operation] = set()
    matched_any = False

    for key, val in arguments.items():
        if not isinstance(key, str):
            continue
        low = key.lower()
        if low in _OP_PARAM_NAMES:
            matched_any = True
            if not isinstance(val, str):
                return [], True
            op = _map_token(val)
            if op is None:
                return [], True
            ops.add(op)
        elif low in _SQL_PARAM_NAMES:
            if isinstance(val, str) and val.strip():
                matched_any = True
                sql_ops, amb = _extract_sql_operations(val)
                if amb or not sql_ops:
                    return [], True
                ops.update(sql_ops)
            elif val is not None and val != "":
                return [], True
        elif low in _CODE_PARAM_NAMES:
            if isinstance(val, str) and val.strip():
                matched_any = True
                code_ops, amb = _extract_js_code_operations(val)
                if amb or not code_ops:
                    return [], True
                ops.update(code_ops)
            elif val is not None and val != "":
                return [], True

    if not matched_any or not ops:
        return [], True
    return _ordered_ops(ops), False
