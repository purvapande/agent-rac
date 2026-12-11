"""Code tree for the onboarding "Codebases" step: file -> agent tools -> resources.

:func:`build_code_tree` walks folders the person picked (already cloned repos
inside the allowed scan root), finds the *agent tools* defined in each file and
the resources each tool touches, and proposes grants. Only tools are grantable
entry points: Agent RAC can only check calls that pass through a guard
(``@rac.guard``, ``guard_tools``, framework adapters) or ``rac mcp-proxy``.
Resources found outside any tool are reported per file as ``module_resources``.

Nothing is executed. Paths are resolved strictly inside the scan root (``../``
and symlinks that escape are rejected or skipped), symlinked directories are
never descended into, and the same directories as onboarding are ignored
(plus every dot-directory).

Tool detection (best effort, static):

* **Python** (stdlib :mod:`ast`):
  ``@tool`` / ``@tool("name")`` (LangChain; CrewAI when ``tool`` is imported from
  ``crewai``), ``@function_tool`` / ``@function_tool(name_override=...)``
  (OpenAI Agents), ``@<obj>.tool()`` / ``@<obj>.tool(name=...)`` (FastMCP-like
  servers), ``@<agent>.tool`` / ``@<agent>.tool_plain`` (pydantic-ai: receiver
  built with ``Agent(...)`` or named ``agent``; ``tool_plain`` always),
  ``FunctionTool(func=fn)`` / ``FunctionTool(fn)`` (Google ADK; tool name =
  function name) and ``@rac.guard(...)`` / ``@guard(...)`` (marks the function
  guarded; on its own it makes a ``rac-guard`` tool). A function whose name
  appears in the arguments of a ``guard_*`` call in the same file
  (``guard_tools([...])``, ``guard_langchain_tool(s)``, ``guard_openai_tool``,
  ...) is also marked guarded. Python tools get ``guarded`` True/False.
* **TypeScript / JavaScript**: ``<obj>.tool("name", ...)`` and
  ``<obj>.registerTool("name", ...)`` (MCP SDK, ``mcp-ts``); ``tool({...})``
  assigned to a const or object key (Vercel AI SDK, ``ai-sdk``; name = const or
  key); ``new DynamicStructuredTool({name: "x"})`` / ``new DynamicTool(...)`` and
  ``tool(fn, {name: "x"})`` (LangChain.js, ``langchain``). Range = the call.
* **Go**: ``mcp.NewTool("name", ...)`` (``mcp-go``). The handler passed to
  ``AddTool`` (directly with the ``NewTool`` call or via a variable) is resolved
  to a function declaration in the same file for the line range; a function
  literal handler uses the ``AddTool`` call range; otherwise the ``NewTool``
  call range.
* **Java**: methods annotated ``@Tool`` (``spring-ai``; ``langchain4j`` when the
  file imports ``dev.langchain4j``). Name from ``name = "..."`` or the method.
* **Rust**: functions with a ``#[tool]`` / ``#[tool(name = "...")]`` attribute
  (``rmcp``).
* **C#**: methods with ``[McpServerTool]`` (``mcp-csharp``), name from
  ``Name = "..."`` or the method name.

Non-Python tools get ``guarded=None``: there is no in-code Agent RAC guard for
those languages, so enforcement (``rac mcp-proxy``) is not visible in source.

Resource attribution: the Python scanner (:mod:`agent_rac.scanner`, Python
files) or the polyglot scanner (:mod:`agent_rac.polyglot_scanner`, other
languages; optional ``agent-rac[polyglot]`` extra) runs on each file. Each
finding goes to the innermost tool whose line range contains it, else to the
file's ``module_resources``. When a tool body calls another function defined in
the same file (by simple name, or ``self.``/``this.`` method), that function's
findings are also attributed to the tool -- one level deep only. Python
``import`` findings are dropped (every file has them; they are not grants).
Resources are deduplicated per tool by ``(action, resource)``.

Files are listed only if they have at least one tool or resource, or if they
are a supported language that could not be analysed (``parser_missing``,
``too_large``, ``error``). ``languages`` counts every walked file. Output is
sorted by file path, and tools by line.
"""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from . import polyglot_scanner
from .hierarchy import resource_sensitivity
from .onboarding import _IGNORED_DIRS, _resolve_contained_path
from .paths import canonical_code_path
from .scanner import DiscoveredResource, MultiSurfaceScanner, score_finding

FileStatus = Literal["parsed", "parser_missing", "unsupported", "too_large", "error"]


class CodeResource(BaseModel):
    """A resource access found in code (a grant suggestion for the agent)."""

    category: str
    action: str
    resource: str
    line: int | None = None
    risk_level: str
    sensitivity: str
    evidence: str
    # False when the path cannot be named as a safe, specific grant (outside the
    # workspace, or dynamic/wildcard-only); ``note`` says why.
    grantable: bool = True
    note: str | None = None


class CodeTool(BaseModel):
    """An agent tool definition: a grantable, enforceable entry point."""

    name: str
    framework: str
    line_start: int
    line_end: int
    guarded: bool | None = None
    resources: list[CodeResource] = Field(default_factory=list)
    suggested_grant: dict[str, str] = Field(default_factory=dict)


class CodeFile(BaseModel):
    """One source file with the tools defined in it."""

    path: str
    language: str | None = None
    status: FileStatus
    tools: list[CodeTool] = Field(default_factory=list)
    module_resources: list[CodeResource] = Field(default_factory=list)


class CodeTree(BaseModel):
    """File -> tool -> resource tree for the selected folders."""

    root_name: str
    files: list[CodeFile] = Field(default_factory=list)
    languages: dict[str, int] = Field(default_factory=dict)
    tool_count: int = 0
    truncated: bool = False
    warnings: list[str] = Field(default_factory=list)
    polyglot_available: bool = False


# ── Internal detection records ─────────────────────────────────────────────


@dataclass
class _Tool:
    name: str
    framework: str
    start: int
    end: int
    guarded: bool | None = None


@dataclass
class _Detection:
    tools: list[_Tool] = field(default_factory=list)
    # function name -> (start, end); first definition wins
    functions: dict[str, tuple[int, int]] = field(default_factory=dict)
    # (line, callee simple name)
    calls: list[tuple[int, str]] = field(default_factory=list)

    def add_function(self, name: str, start: int, end: int) -> None:
        if name and name not in self.functions:
            self.functions[name] = (start, end)


# ── Python (ast) ───────────────────────────────────────────────────────────


def _py_chain(node: ast.AST) -> list[str]:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.extend(reversed(_py_chain(node.func)))
    return list(reversed(parts))


def _py_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_kwarg(call: ast.Call, *names: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return None


def _py_import_lines(tree: ast.AST) -> set[int]:
    return {n.lineno for n in ast.walk(tree) if isinstance(n, ast.Import | ast.ImportFrom)}


def _detect_python(tree: ast.Module) -> _Detection:
    det = _Detection()
    imports: dict[str, str] = {}
    receivers: dict[str, str] = {}
    guard_wrapped: set[str] = set()
    func_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    function_tool_calls: list[ast.Call] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                imports[alias.asname or alias.name] = node.module
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            chain = _py_chain(node.value.func)
            if chain:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        receivers[target.id] = chain[-1]
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            func_nodes.append(node)
            start = min([d.lineno for d in node.decorator_list] + [node.lineno])
            det.add_function(node.name, start, node.end_lineno or node.lineno)
        elif isinstance(node, ast.Call):
            chain = _py_chain(node.func)
            tail = chain[-1] if chain else ""
            if tail.startswith("guard_"):
                for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                    for sub in ast.walk(arg):
                        if isinstance(sub, ast.Name):
                            guard_wrapped.add(sub.id)
            elif tail == "FunctionTool":
                function_tool_calls.append(node)
            if isinstance(node.func, ast.Name):
                det.calls.append((node.lineno, node.func.id))
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("self", "cls")
            ):
                det.calls.append((node.lineno, node.func.attr))

    for fn in func_nodes:
        framework: str | None = None
        name = fn.name
        guarded = False
        for dec in fn.decorator_list:
            call = dec if isinstance(dec, ast.Call) else None
            chain = _py_chain(call.func if call is not None else dec)
            if not chain:
                continue
            tail = chain[-1]
            if tail == "guard":
                guarded = True
                continue
            override: str | None = None
            if chain == ["tool"] or (len(chain) == 2 and chain[0] in ("langchain", "crewai")):
                module = imports.get("tool", "")
                framework = "crewai" if module.startswith("crewai") else "langchain"
                if call:
                    override = _py_str(call.args[0]) if call.args else None
                    override = override or _py_str(_py_kwarg(call, "name", "name_or_callable"))
            elif tail == "function_tool":
                framework = "openai-agents"
                if call:
                    override = _py_str(_py_kwarg(call, "name_override", "name"))
            elif len(chain) >= 2 and tail == "tool_plain":
                framework = "pydantic-ai"
                if call:
                    override = _py_str(_py_kwarg(call, "name"))
            elif len(chain) >= 2 and tail == "tool":
                recv = chain[-2]
                ctor = receivers.get(recv)
                if ctor == "Agent" or (ctor is None and recv == "agent"):
                    framework = "pydantic-ai"
                else:
                    framework = "fastmcp"
                if call:
                    override = _py_str(_py_kwarg(call, "name"))
                    if override is None and call.args and framework == "fastmcp":
                        override = _py_str(call.args[0])
            else:
                continue
            if override:
                name = override
        if framework is None and guarded:
            framework = "rac-guard"
        if framework is None:
            continue
        start, end = det.functions.get(fn.name, (fn.lineno, fn.end_lineno or fn.lineno))
        if fn.name in guard_wrapped or name in guard_wrapped:
            guarded = True
        det.tools.append(_Tool(name, framework, start, end, guarded))

    tool_funcs = {(t.start, t.end) for t in det.tools}
    for call in function_tool_calls:
        func_arg: ast.AST | None = _py_kwarg(call, "func")
        if func_arg is None and call.args:
            func_arg = call.args[0]
        if not isinstance(func_arg, ast.Name):
            continue
        target = func_arg
        span = det.functions.get(target.id, (call.lineno, call.end_lineno or call.lineno))
        if span in tool_funcs:
            continue
        tool_funcs.add(span)
        det.tools.append(_Tool(target.id, "adk", span[0], span[1], target.id in guard_wrapped))
    return det


# ── Tree-sitter languages ──────────────────────────────────────────────────

_text = polyglot_scanner._node_text
_walk_ts = polyglot_scanner._walk
_args = polyglot_scanner._get_args_node
_unquote = polyglot_scanner._unquote


def _start(node: Any) -> int:
    return int(node.start_point[0]) + 1


def _end(node: Any) -> int:
    return int(node.end_point[0]) + 1


def _tail(text: str) -> str:
    return text.replace("::", ".").rsplit(".", 1)[-1].strip()


def _str_lit(node: Any, src: bytes) -> str | None:
    if node is None:
        return None
    return _unquote(_text(node, src))


def _js_obj_name(obj: Any, src: bytes) -> str | None:
    if obj is None or obj.type != "object":
        return None
    for pair in obj.children:
        if pair.type != "pair":
            continue
        key = pair.child_by_field_name("key")
        if key is None:
            continue
        key_text = _unquote(_text(key, src)) or _text(key, src)
        if key_text == "name":
            return _str_lit(pair.child_by_field_name("value"), src)
    return None


def _js_binding_name(node: Any, src: bytes) -> str | None:
    parent = node.parent
    while parent is not None and parent.type in ("await_expression", "parenthesized_expression"):
        parent = parent.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator":
        name = parent.child_by_field_name("name")
        return _text(name, src) if name is not None and name.type == "identifier" else None
    if parent.type == "pair":
        key = parent.child_by_field_name("key")
        return (_unquote(_text(key, src)) or _text(key, src)) if key is not None else None
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        return _tail(_text(left, src)) if left is not None else None
    return None


_LANGCHAIN_JS_CLASSES = frozenset({"DynamicStructuredTool", "DynamicTool", "StructuredTool"})


def _detect_js(root: Any, src: bytes) -> _Detection:
    det = _Detection()
    for node in _walk_ts(root):
        ntype = node.type
        if ntype in ("function_declaration", "method_definition", "generator_function_declaration"):
            name = node.child_by_field_name("name")
            if name is not None:
                det.add_function(_text(name, src), _start(node), _end(node))
        elif ntype == "variable_declarator":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if (
                name is not None
                and value is not None
                and value.type in ("arrow_function", "function_expression", "function")
            ):
                det.add_function(_text(name, src), _start(node), _end(node))
        elif ntype == "new_expression":
            ctor = node.child_by_field_name("constructor")
            if ctor is not None and _tail(_text(ctor, src)) in _LANGCHAIN_JS_CLASSES:
                for arg in _args(node):
                    tool_name = _js_obj_name(arg, src)
                    if tool_name:
                        det.tools.append(_Tool(tool_name, "langchain", _start(node), _end(node)))
                        break
        elif ntype == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is None:
                continue
            args = _args(node)
            if fn.type == "member_expression":
                prop = fn.child_by_field_name("property")
                prop_text = _text(prop, src) if prop is not None else ""
                det.calls.append((_start(node), prop_text))
                if prop_text in ("tool", "registerTool") and args:
                    tool_name = _str_lit(args[0], src)
                    if tool_name:
                        det.tools.append(_Tool(tool_name, "mcp-ts", _start(node), _end(node)))
            elif fn.type == "identifier":
                fn_text = _text(fn, src)
                det.calls.append((_start(node), fn_text))
                if fn_text != "tool" or not args:
                    continue
                lc_name = next((n for a in args if (n := _js_obj_name(a, src))), None)
                if lc_name and args[0].type != "object":
                    det.tools.append(_Tool(lc_name, "langchain", _start(node), _end(node)))
                elif args[0].type == "object":
                    bound = _js_binding_name(node, src)
                    if bound:
                        det.tools.append(_Tool(bound, "ai-sdk", _start(node), _end(node)))
    return det


def _go_binding(call: Any, src: bytes) -> str | None:
    parent = call.parent
    if parent is not None and parent.type == "expression_list":
        decl = parent.parent
        if decl is not None and decl.type in (
            "short_var_declaration",
            "assignment_statement",
            "var_spec",
        ):
            left = decl.child_by_field_name("left") or decl.child_by_field_name("name")
            if left is not None:
                return _text(left, src).split(",")[0].strip()
    if parent is not None and parent.type == "var_spec":
        name = parent.child_by_field_name("name")
        return _text(name, src) if name is not None else None
    return None


def _detect_go(root: Any, src: bytes) -> _Detection:
    det = _Detection()
    new_tools: list[tuple[Any, str]] = []
    add_tools: list[Any] = []
    for node in _walk_ts(root):
        if node.type in ("function_declaration", "method_declaration"):
            name = node.child_by_field_name("name")
            if name is not None:
                det.add_function(_text(name, src), _start(node), _end(node))
        elif node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is None:
                continue
            tail = _tail(_text(fn, src))
            det.calls.append((_start(node), tail))
            args = _args(node)
            if tail == "NewTool" and args:
                tool_name = _str_lit(args[0], src)
                if tool_name:
                    new_tools.append((node, tool_name))
            elif tail in ("AddTool", "AddTools") and len(args) >= 2:
                add_tools.append(node)

    def _handler_span(add_call: Any) -> tuple[int, int]:
        handler = _args(add_call)[1]
        if handler.type in ("identifier", "selector_expression"):
            span = det.functions.get(_tail(_text(handler, src)))
            if span:
                return span
        return _start(add_call), _end(add_call)

    for call, tool_name in new_tools:
        span = (_start(call), _end(call))
        parent = call.parent
        if (
            parent is not None
            and parent.type == "argument_list"
            and parent.parent is not None
            and parent.parent in add_tools
            and _args(parent.parent)[0] == call
        ):
            span = _handler_span(parent.parent)
        else:
            var = _go_binding(call, src)
            if var:
                for add_call in add_tools:
                    first = _args(add_call)[0]
                    if first.type == "identifier" and _text(first, src) == var:
                        span = _handler_span(add_call)
                        break
        det.tools.append(_Tool(tool_name, "mcp-go", span[0], span[1]))
    return det


def _detect_java(root: Any, src: bytes) -> _Detection:
    det = _Detection()
    framework = "langchain4j" if b"dev.langchain4j" in src else "spring-ai"
    for node in _walk_ts(root):
        if node.type == "method_invocation":
            name = node.child_by_field_name("name")
            if name is not None:
                det.calls.append((_start(node), _text(name, src)))
            continue
        if node.type not in ("method_declaration", "constructor_declaration"):
            continue
        name_node = node.child_by_field_name("name")
        method = _text(name_node, src) if name_node is not None else ""
        det.add_function(method, _start(node), _end(node))
        modifiers = next((c for c in node.children if c.type == "modifiers"), None)
        if modifiers is None:
            continue
        for ann in modifiers.children:
            if ann.type not in ("annotation", "marker_annotation"):
                continue
            ann_name = ann.child_by_field_name("name")
            if ann_name is None or _tail(_text(ann_name, src)) != "Tool":
                continue
            tool_name = method
            for sub in _walk_ts(ann):
                if sub.type == "element_value_pair":
                    key = sub.child_by_field_name("key")
                    if key is not None and _text(key, src) == "name":
                        tool_name = _str_lit(sub.child_by_field_name("value"), src) or method
            if tool_name:
                det.tools.append(_Tool(tool_name, framework, _start(node), _end(node)))
            break
    return det


def _detect_rust(root: Any, src: bytes) -> _Detection:
    det = _Detection()
    for node in _walk_ts(root):
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                det.calls.append((_start(node), _tail(_text(fn, src))))
            continue
        if node.type != "function_item":
            continue
        name_node = node.child_by_field_name("name")
        fn_name = _text(name_node, src) if name_node is not None else ""
        det.add_function(fn_name, _start(node), _end(node))
        start = _start(node)
        tool_name: str | None = None
        sib = node.prev_named_sibling
        while sib is not None and sib.type in ("attribute_item", "line_comment", "block_comment"):
            if sib.type == "attribute_item":
                attr = next((c for c in sib.children if c.type == "attribute"), None)
                head = attr.children[0] if attr is not None and attr.children else None
                if attr is not None and head is not None and _tail(_text(head, src)) == "tool":
                    tool_name = fn_name
                    args = attr.child_by_field_name("arguments")
                    if args is not None:
                        children = list(args.children)
                        for i, child in enumerate(children):
                            if (
                                child.type == "identifier"
                                and _text(child, src) == "name"
                                and i + 2 < len(children)
                            ):
                                tool_name = _str_lit(children[i + 2], src) or fn_name
                start = _start(sib)
            sib = sib.prev_named_sibling
        if tool_name:
            det.tools.append(_Tool(tool_name, "rmcp", start, _end(node)))
    return det


def _detect_csharp(root: Any, src: bytes) -> _Detection:
    det = _Detection()
    for node in _walk_ts(root):
        if node.type == "invocation_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                det.calls.append((_start(node), _tail(_text(fn, src))))
            continue
        if node.type not in ("method_declaration", "local_function_statement"):
            continue
        name_node = node.child_by_field_name("name")
        method = _text(name_node, src) if name_node is not None else ""
        det.add_function(method, _start(node), _end(node))
        for attr_list in (c for c in node.children if c.type == "attribute_list"):
            for attr in (c for c in attr_list.children if c.type == "attribute"):
                attr_name = attr.child_by_field_name("name")
                if attr_name is None:
                    continue
                if _tail(_text(attr_name, src)) not in ("McpServerTool", "McpServerToolAttribute"):
                    continue
                tool_name = method
                for arg in _walk_ts(attr):
                    if arg.type == "attribute_argument":
                        parts = [c for c in arg.children if c.is_named]
                        if len(parts) == 2 and _text(parts[0], src) == "Name":
                            tool_name = _str_lit(parts[1], src) or method
                if tool_name:
                    det.tools.append(_Tool(tool_name, "mcp-csharp", _start(node), _end(node)))
    return det


_TS_DETECTORS: dict[str, Callable[[Any, bytes], _Detection]] = {
    "typescript": _detect_js,
    "tsx": _detect_js,
    "javascript": _detect_js,
    "go": _detect_go,
    "java": _detect_java,
    "rust": _detect_rust,
    "csharp": _detect_csharp,
}


# ── Attribution ────────────────────────────────────────────────────────────


def _finding_line(f: DiscoveredResource) -> int | None:
    _, _, tail = f.evidence.rpartition(":")
    return int(tail) if tail.isdigit() else None


def _to_resource(f: DiscoveredResource) -> CodeResource:
    return CodeResource(
        category=f.category,
        action=f.action,
        resource=f.resource,
        line=_finding_line(f),
        risk_level=str(f.risk_level),
        sensitivity=str(f.sensitivity),
        evidence=f.evidence,
    )


_NOTE_OUTSIDE = "path outside the workspace"
_NOTE_DYNAMIC = "dynamic path: cannot be granted from code; grant the folder in Files & Folders"
_WIN_DRIVE = re.compile(r"^[A-Za-z]:[/\\]")


def _canonicalize_file_resource(res: CodeResource, rel: str, root: Path) -> CodeResource:
    """Give a code/file resource its runtime name and mark unsafe ones not grantable.

    A relative literal is resolved against the top-level repo folder of the file
    (the first component of *rel* under the scan root; agents normally run from
    their repo root); absolute literals stay absolute. The name is
    ``canonical_code_path(resolved, root=root)``, as the guard computes it.
    """
    if res.category != "code" or not res.resource.startswith("code/"):
        return res
    lit = res.resource[len("code/") :].replace("\\", "/")
    if not lit.strip("/*"):
        return res.model_copy(update={"grantable": False, "note": _NOTE_DYNAMIC})
    if lit.startswith("/") or _WIN_DRIVE.match(lit):
        candidate = lit
    else:
        top = rel.split("/", 1)[0] if "/" in rel else ""
        candidate = os.path.join(str(root / top) if top else str(root), lit)
    resolved = os.path.realpath(candidate).replace("\\", "/")
    base = str(root).replace("\\", "/").rstrip("/")
    inside = resolved.startswith(base + "/")
    try:
        name = canonical_code_path(resolved, root=root)
    except ValueError:
        return res.model_copy(update={"grantable": False, "note": _NOTE_OUTSIDE})
    resource = f"code/{name}"
    sens = resource_sensitivity(resource)
    wildcard = "*" in lit
    risk = score_finding(res.category, res.action, sens, is_wildcard=wildcard)
    update: dict[str, Any] = {"resource": resource, "sensitivity": str(sens)}
    if not inside:
        update.update(grantable=False, note=_NOTE_OUTSIDE, risk_level="critical")
    else:
        update["risk_level"] = str(risk)
    return res.model_copy(update=update)


def _dedupe(resources: Iterable[CodeResource]) -> list[CodeResource]:
    out: dict[tuple[str, str], CodeResource] = {}
    for r in sorted(resources, key=lambda r: (r.line or 0, r.resource, r.action)):
        out.setdefault((r.action, r.resource), r)
    return list(out.values())


def _attribute(
    det: _Detection,
    findings: list[DiscoveredResource],
    *,
    server_name: str,
    rel: str = "",
    root: Path | None = None,
) -> tuple[list[CodeTool], list[CodeResource]]:
    tools = sorted(det.tools, key=lambda t: (t.start, t.end, t.name))
    own_mcp = {f"mcp/{t.name}" for t in tools}
    resources = [
        _to_resource(f)
        for f in findings
        if not (f.category == "mcp" and f.resource in own_mcp)  # the tool registering itself
    ]
    if root is not None:
        resources = [_canonicalize_file_resource(r, rel, root) for r in resources]
    per_tool: list[list[CodeResource]] = [[] for _ in tools]
    module: list[CodeResource] = []
    for res in resources:
        line = res.line
        best: int | None = None
        if line is not None:
            for idx, t in enumerate(tools):
                if t.start <= line <= t.end and (
                    best is None or (t.end - t.start) < (tools[best].end - tools[best].start)
                ):
                    best = idx
        if best is None:
            module.append(res)
        else:
            per_tool[best].append(res)

    # One level of same-file helper calls.
    for idx, t in enumerate(tools):
        callees = {
            name for line, name in det.calls if t.start <= line <= t.end and name in det.functions
        }
        for callee in sorted(callees):
            f_start, f_end = det.functions[callee]
            if t.start <= f_start and f_end <= t.end:
                continue  # nested inside the tool already
            per_tool[idx].extend(
                r for r in resources if r.line is not None and f_start <= r.line <= f_end
            )

    out = [
        CodeTool(
            name=t.name,
            framework=t.framework,
            line_start=t.start,
            line_end=t.end,
            guarded=t.guarded,
            resources=_dedupe(per_tool[idx]),
            suggested_grant={"action": "execute", "resource": f"mcp/{server_name}/{t.name}"},
        )
        for idx, t in enumerate(tools)
    ]
    return out, _dedupe(module)


# ── File walking ───────────────────────────────────────────────────────────


def _language_for(path: Path) -> str | None:
    if path.suffix.lower() in (".py", ".pyi"):
        return "python"
    return polyglot_scanner.language_for_path(path)


def _iter_files(target: Path, root: Path) -> Iterable[Path]:
    """Yield regular files under *target* (deterministic order), never leaving *root*."""
    if target.is_file():
        yield target
        return
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _IGNORED_DIRS
            and not d.startswith(".")
            and not (Path(dirpath) / d).is_symlink()
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            try:
                if path.is_symlink():
                    resolved = path.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                elif not path.is_file():
                    continue
            except OSError:
                continue
            yield path


def _scan_file(
    path: Path,
    rel: str,
    lang: str | None,
    root: Path,
    *,
    server_name: str,
    max_file_bytes: int,
    polyglot_ok: bool,
) -> CodeFile:
    if lang is None:
        return CodeFile(path=rel, language=None, status="unsupported")
    if path.stat().st_size > max_file_bytes:
        return CodeFile(path=rel, language=lang, status="too_large")
    scanner = MultiSurfaceScanner()
    source = path.read_bytes()
    findings: list[DiscoveredResource] = []
    if lang == "python":
        try:
            tree = ast.parse(source, filename=rel)
        except (SyntaxError, ValueError):
            return CodeFile(path=rel, language=lang, status="error")
        det = _detect_python(tree)
        scanner._scan_python_file(path, root, findings, [])
        import_lines = _py_import_lines(tree)
        findings = [
            f for f in findings if not (f.category == "code" and _finding_line(f) in import_lines)
        ]
        for f in findings:  # evidence relative to the scan root, posix
            f.evidence = f"{rel}:{_finding_line(f)}"
    else:
        ts_root = polyglot_scanner.parse_source(lang, source) if polyglot_ok else None
        if ts_root is None:
            if lang == "sql":  # regex fallback, same as the Python scanner
                scanner._scan_sql_text(source.decode("utf-8", "replace"), rel, 1, findings)
                _, module = _attribute(
                    _Detection(), findings, server_name=server_name, rel=rel, root=root
                )
                return CodeFile(path=rel, language=lang, status="parsed", module_resources=module)
            return CodeFile(path=rel, language=lang, status="parser_missing")
        detector = _TS_DETECTORS.get(lang)
        det = detector(ts_root, source) if detector else _Detection()
        findings = polyglot_scanner.scan_polyglot_findings(source, lang, rel) or []
    tools, module = _attribute(det, findings, server_name=server_name, rel=rel, root=root)
    return CodeFile(path=rel, language=lang, status="parsed", tools=tools, module_resources=module)


def build_code_tree(
    root: Path,
    rel_paths: Sequence[str],
    *,
    server_name: str = "tools",
    max_files: int = 5000,
    max_file_bytes: int = 1_000_000,
) -> CodeTree:
    """Build the file -> tool -> resource tree for *rel_paths* inside *root*.

    Raises :class:`PermissionError` if any path escapes *root*.
    """
    root = Path(root).resolve()
    targets = [_resolve_contained_path(rel, root) for rel in rel_paths]
    polyglot_ok = polyglot_scanner.is_polyglot_available()
    warnings: list[str] = []
    seen: set[Path] = set()
    collected: list[tuple[str, Path]] = []
    truncated = False

    for rel_input, target in zip(rel_paths, targets, strict=True):
        if not target.exists():
            warnings.append(f"Path not found: {rel_input!r}")
            continue
        for path in _iter_files(target, root):
            key = path.resolve()
            if key in seen:
                continue
            if len(collected) >= max_files:
                truncated = True
                break
            seen.add(key)
            collected.append((path.relative_to(root).as_posix(), path))
        if truncated:
            break
    if truncated:
        warnings.append(f"Stopped after {max_files} files; select a smaller folder.")

    languages: dict[str, int] = {}
    files: list[CodeFile] = []
    parser_missing = 0
    for rel, path in sorted(collected):
        lang = _language_for(path)
        languages[lang or "other"] = languages.get(lang or "other", 0) + 1
        try:
            code_file = _scan_file(
                path,
                rel,
                lang,
                root,
                server_name=server_name,
                max_file_bytes=max_file_bytes,
                polyglot_ok=polyglot_ok,
            )
        except (OSError, RecursionError, ValueError) as exc:
            warnings.append(f"Could not analyse {rel}: {type(exc).__name__}")
            code_file = CodeFile(path=rel, language=lang, status="error")
        if code_file.status == "parser_missing":
            parser_missing += 1
        if code_file.status == "too_large":
            warnings.append(f"Skipped {rel}: larger than {max_file_bytes} bytes")
        if code_file.status == "unsupported":
            continue
        if code_file.status == "parsed" and not code_file.tools and not code_file.module_resources:
            continue
        files.append(code_file)

    if parser_missing:
        warnings.append(
            f"{parser_missing} file(s) need the optional parser: pip install 'agent-rac[polyglot]'"
        )
    return CodeTree(
        root_name=root.name,
        files=files,
        languages=dict(sorted(languages.items())),
        tool_count=sum(len(f.tools) for f in files),
        truncated=truncated,
        warnings=warnings,
        polyglot_available=polyglot_ok,
    )


__all__ = [
    "CodeFile",
    "CodeResource",
    "CodeTool",
    "CodeTree",
    "build_code_tree",
]
