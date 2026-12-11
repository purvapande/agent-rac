"""Boundary scan for agent-proposed patches and multi-surface deterministic discovery."""

from __future__ import annotations

import ast
import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field

from .grants import GrantNode, GrantStatus, ProposalRefusedError, RiskLevel, proposer_for
from .graph import PermissionGraph
from .models import BoundaryScanResult
from .vocabulary import (
    VOCABULARY,
    ActionTier,
    ResourceCategory,
    SensitivityLevel,
    get_iri_base,
    normalize_action,
)

# ── Legacy BoundaryScanner regexes (preserved for backwards compatibility) ──

_IMPORT_RE = re.compile(r"^\s*import\s+([\w.]+)")
_FROM_IMPORT_RE = re.compile(r"^\s*from\s+([\w.]+)\s+import")
_SQL_RE = re.compile(r".*\b(session\.query|session\.execute|db\.query)\b")
_HTTP_RE = re.compile(r".*(requests\.|httpx\.|aiohttp\.)")
_OPEN_DYN_RE = re.compile(r"\bopen\s*\(\s*[a-zA-Z_]")
_DB_CONCAT_RE = re.compile(r"(session\.query|session\.execute)\([^)]*\+[^)]*\)")

logger = logging.getLogger(__name__)


def scan_source_for_resources(source_code: str) -> set[str]:
    """Extract resource identifiers from Python source (imports, db.*, http.*)."""
    resources: set[str] = set()
    for line in source_code.splitlines():
        m_imp = _IMPORT_RE.match(line)
        if m_imp:
            resources.add(m_imp.group(1))
            continue
        m_from = _FROM_IMPORT_RE.match(line)
        if m_from:
            resources.add(m_from.group(1))
            continue
        if _SQL_RE.match(line):
            resources.add("db.*")
        if _HTTP_RE.match(line):
            resources.add("http.*")
    return resources


class BoundaryScanner:
    """Scans added lines in a unified diff for permission issues."""

    def __init__(self, *, graph: PermissionGraph | None = None) -> None:
        self._graph = graph or PermissionGraph()

    def scan(self, *, patch: str, agent_id: str) -> BoundaryScanResult:
        violations: list[str] = []
        dynamic_flags: list[str] = []
        graph = self._graph

        for raw in patch.splitlines():
            if not raw.startswith("+") or raw.startswith("+++"):
                continue
            added = raw[1:]

            m_imp = _IMPORT_RE.match(added)
            if m_imp:
                mod = m_imp.group(1)
                if not graph.can(agent_id, "read", mod):
                    violations.append(
                        f"{agent_id} does not have read permission on {mod}",
                    )
                continue

            m_from = _FROM_IMPORT_RE.match(added)
            if m_from:
                mod = m_from.group(1)
                if not graph.can(agent_id, "read", mod):
                    violations.append(
                        f"{agent_id} does not have read permission on {mod}",
                    )
                continue

            if _SQL_RE.match(added) and not graph.can(agent_id, "select", "db.*"):
                violations.append(
                    f"{agent_id} does not have select permission on database access",
                )

            if _HTTP_RE.match(added) and not graph.can(agent_id, "call", "http.*"):
                violations.append(
                    f"{agent_id} does not have call permission for HTTP clients",
                )

            if _OPEN_DYN_RE.search(added):
                dynamic_flags.append(
                    "dynamic file open with variable path detected",
                )

            if _DB_CONCAT_RE.search(added):
                dynamic_flags.append(
                    "dynamic DB access pattern with string concatenation detected",
                )

        permitted = len(violations) == 0
        return BoundaryScanResult(
            permitted=permitted,
            violations=violations,
            dynamic_flags=dynamic_flags,
        )

    def scan_module(self, module_path: str | Path) -> dict[str, list[str]]:
        """Scan all .py files under module_path; return {file_path: [resource, ...]}."""
        path = Path(module_path)
        if not path.exists():
            return {}
        result: dict[str, list[str]] = {}
        for py_file in path.rglob("*.py"):
            try:
                text = py_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            resources = scan_source_for_resources(text)
            result[str(py_file)] = sorted(resources)
        return result


# ── Multi-Surface Deterministic Discovery (US-08) ──────────────────────────

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_RISK_ORDER: tuple[RiskLevel, ...] = (
    RiskLevel.LOW,
    RiskLevel.MEDIUM,
    RiskLevel.HIGH,
    RiskLevel.CRITICAL,
)

_RISK_RANK: dict[RiskLevel, int] = {level: idx for idx, level in enumerate(_RISK_ORDER)}

_SQL_KEYWORDS = frozenset(
    {
        "select",
        "from",
        "where",
        "set",
        "values",
        "into",
        "table",
        "if",
        "not",
        "exists",
        "as",
        "on",
        "join",
        "inner",
        "left",
        "right",
        "outer",
        "lateral",
        "unnest",
        "dual",
    }
)

_SQL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bSELECT\b[\s\S]*?\bFROM\s+[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?", re.IGNORECASE), "read"),
    (re.compile(r"\bJOIN\s+[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?", re.IGNORECASE), "read"),
    (re.compile(r"\bINSERT\s+INTO\s+[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?", re.IGNORECASE), "write"),
    (re.compile(r"\bUPDATE\s+[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?\s+SET\b", re.IGNORECASE), "write"),
    (re.compile(r"\bDELETE\s+FROM\s+[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?", re.IGNORECASE), "delete"),
    (
        re.compile(
            r"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?",
            re.IGNORECASE,
        ),
        "delete",
    ),
    (
        re.compile(
            r"\bTRUNCATE\s+(?:TABLE\s+)?[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?",
            re.IGNORECASE,
        ),
        "delete",
    ),
    (
        re.compile(
            r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?",
            re.IGNORECASE,
        ),
        "write",
    ),
    (
        re.compile(
            r"\bALTER\s+TABLE\s+[\"`\[]?([a-zA-Z_][\w.]*)[\"`\]]?",
            re.IGNORECASE,
        ),
        "write",
    ),
)

_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})
_HTTP_LIBS = frozenset({"httpx", "requests", "aiohttp"})
_HTTP_CLIENT_CTORS = frozenset({"Client", "AsyncClient", "Session", "ClientSession"})
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})


class DiscoveredResource(BaseModel):
    """A single deterministically discovered resource access finding."""

    category: str
    resource: str
    action: str
    evidence: str
    sensitivity: SensitivityLevel
    risk_level: RiskLevel
    flags: list[str] = Field(default_factory=list)
    reasoning: str = ""


class DiscoveryReport(BaseModel):
    """Aggregated multi-surface discovery report for an agent scope."""

    agent_id: str
    scope: str
    findings: list[DiscoveredResource] = Field(default_factory=list)
    dynamic_flags: list[str] = Field(default_factory=list)
    lethal_trifecta_detected: bool = False
    staged_grants: list[GrantNode] = Field(default_factory=list)
    # Settings that hold a master database key (they skip row rules); evidence only,
    # never the key itself.
    admin_keys: list[str] = Field(default_factory=list)


def score_finding(
    category: str,
    action: str | ActionTier,
    sensitivity: SensitivityLevel | str,
    *,
    is_wildcard: bool = False,
    is_dynamic: bool = False,
    lethal_trifecta: bool = False,
) -> RiskLevel:
    """Compute contextual risk level from ``SensitivityLevel.rank * ActionTier.rank``.

    Elevates risk for wildcard resources, dynamic access patterns, and lethal
    trifecta combinations (sensitive/secret read paired with external egress).
    """
    _ = category  # preserved in signature for callers & future category rules
    tier = normalize_action(action)
    sens = (
        sensitivity
        if isinstance(sensitivity, SensitivityLevel)
        else SensitivityLevel(sensitivity.strip().lower())
    )
    product = sens.rank * tier.rank
    if product <= 3:
        idx = 0  # LOW
    elif product <= 9:
        idx = 1  # MEDIUM
    elif product <= 15:
        idx = 2  # HIGH
    else:
        idx = 3  # CRITICAL

    if is_wildcard:
        idx = min(idx + 1, 3)
    if is_dynamic:
        idx = min(idx + 1, 3)
    if lethal_trifecta:
        idx = 3  # CRITICAL

    return _RISK_ORDER[idx]


def _default_sensitivity(category: str) -> SensitivityLevel:
    try:
        return VOCABULARY.resolve_category(category).default_sensitivity
    except ValueError:
        return SensitivityLevel.INTERNAL


def _clean_rel_path(file_path: Path, scope_root: Path) -> str:
    try:
        return file_path.relative_to(scope_root).as_posix()
    except ValueError:
        return file_path.as_posix()


def _clean_code_resource_path(raw: str) -> str:
    # Only a leading "./" is dropped. Dotfiles (".env") keep their dot, and "../" or
    # absolute paths are kept so callers can resolve them (code_tree) or so the graph's
    # resource validation refuses them, rather than renaming them to a workspace path.
    cleaned = raw.strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned if cleaned and cleaned != "." else "*"


def _action_from_open_mode(mode: str | None) -> str:
    if not mode:
        return "read"
    if any(ch in mode for ch in ("w", "a", "x", "+")):
        return "write"
    return "read"


def _action_from_http_method(method: str) -> str:
    m = method.strip().lower()
    if m in ("get", "head", "options"):
        return "read"
    if m in ("post", "put", "patch"):
        return "write"
    if m == "delete":
        return "delete"
    return "execute"


def _extract_str_constant(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_host_from_url_node(node: ast.AST | None) -> tuple[str | None, bool]:
    """Return ``(host, is_dynamic)`` from a URL AST expression."""
    if node is None:
        return None, True
    literal = _extract_str_constant(node)
    if literal is not None:
        parsed = urlparse(literal)
        host = parsed.hostname or parsed.netloc
        if host:
            return host.lower(), False
        return None, False
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        prefix = _extract_str_constant(first)
        if prefix:
            parsed = urlparse(prefix)
            host = parsed.hostname or parsed.netloc
            if host:
                return host.lower(), True
    return None, True


def _extract_subprocess_cmd(node: ast.AST | None) -> tuple[str | None, bool]:
    """Return ``(command_name, is_dynamic)`` from the first arg of a subprocess/shell call."""
    if node is None:
        return None, True
    literal = _extract_str_constant(node)
    if literal is not None:
        tokens = literal.strip().split()
        if tokens:
            cmd = Path(tokens[0]).name
            return cmd, False
        return None, False
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        first = _extract_str_constant(node.elts[0])
        if first:
            cmd = Path(first.strip()).name
            has_dynamic_args = any(_extract_str_constant(e) is None for e in node.elts[1:])
            return cmd, has_dynamic_args
    return None, True


def _get_kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _attr_chain(node: ast.AST) -> list[str]:
    parts: list[str] = []
    curr: ast.AST = node
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
    parts.reverse()
    return parts


class MultiSurfaceScanner:
    """Deterministic multi-surface discovery scanner for agent codebases."""

    def _make_finding(
        self,
        *,
        category: str,
        resource: str,
        action: str,
        evidence: str,
        sensitivity: SensitivityLevel | None = None,
        is_wildcard: bool = False,
        is_dynamic: bool = False,
        flags: list[str] | None = None,
        reasoning: str = "",
    ) -> DiscoveredResource:
        norm_action = normalize_action(action).value
        sens = sensitivity or _default_sensitivity(category)
        wildcard = is_wildcard or resource.endswith("/*") or resource in ("*", "db.*", "http.*")
        finding_flags = list(flags or [])
        if wildcard and "wildcard" not in finding_flags:
            finding_flags.append("wildcard")
        if is_dynamic and "dynamic" not in finding_flags:
            finding_flags.append("dynamic")
        risk = score_finding(
            category,
            norm_action,
            sens,
            is_wildcard=wildcard,
            is_dynamic=is_dynamic,
        )
        return DiscoveredResource(
            category=category,
            resource=resource,
            action=norm_action,
            evidence=evidence,
            sensitivity=sens,
            risk_level=risk,
            flags=finding_flags,
            reasoning=reasoning,
        )

    def _scan_sql_text(
        self,
        sql_text: str,
        rel_path: str,
        base_lineno: int,
        findings: list[DiscoveredResource],
    ) -> None:
        for pattern, action in _SQL_PATTERNS:
            for match in pattern.finditer(sql_text):
                raw_table = match.group(1).strip()
                if not raw_table or raw_table.lower() in _SQL_KEYWORDS:
                    continue
                line_offset = sql_text[: match.start()].count("\n")
                lineno = base_lineno + line_offset
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.TABLE.value,
                        resource=f"table/{raw_table}",
                        action=action,
                        evidence=f"{rel_path}:{lineno}",
                        reasoning=f"SQL {action} operation targeting table '{raw_table}'",
                    )
                )

    def _scan_python_file(
        self,
        file_path: Path,
        scope_root: Path,
        findings: list[DiscoveredResource],
        dynamic_flags: list[str],
    ) -> None:
        rel_path = _clean_rel_path(file_path, scope_root)
        try:
            source = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return

        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError as exc:
            dynamic_flags.append(f"Python syntax error in {rel_path}:{exc.lineno or 1}")
            return

        imported_http_libs: set[str] = set()
        http_client_vars: set[str] = set()
        path_vars: dict[str, str | None] = {}

        # First pass: collect imports, HTTP client variable bindings, and Path bindings
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top in _HTTP_LIBS:
                        imported_http_libs.add(alias.asname or top)
                    findings.append(
                        self._make_finding(
                            category=ResourceCategory.CODE.value,
                            resource=f"code/{alias.name}",
                            action="read",
                            evidence=f"{rel_path}:{node.lineno}",
                            reasoning=f"Python import of module '{alias.name}'",
                        )
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                top = mod.split(".", 1)[0] if mod else ""
                if top in _HTTP_LIBS:
                    imported_http_libs.add(top)
                target = mod or (node.names[0].name if node.names else "")
                if target:
                    findings.append(
                        self._make_finding(
                            category=ResourceCategory.CODE.value,
                            resource=f"code/{target}",
                            action="read",
                            evidence=f"{rel_path}:{node.lineno}",
                            reasoning=f"Python from-import of module '{target}'",
                        )
                    )
            elif isinstance(node, ast.Assign):
                # Track __tablename__ = "orders"
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if target.id == "__tablename__":
                            tbl = _extract_str_constant(node.value)
                            if tbl:
                                findings.append(
                                    self._make_finding(
                                        category=ResourceCategory.TABLE.value,
                                        resource=f"table/{tbl}",
                                        action="read",
                                        evidence=f"{rel_path}:{node.lineno}",
                                        reasoning=f"SQLAlchemy ORM model mapped to table '{tbl}'",
                                    )
                                )
                        elif isinstance(node.value, ast.Call):
                            chain = _attr_chain(node.value.func)
                            if chain and chain[-1] in _HTTP_CLIENT_CTORS:
                                http_client_vars.add(target.id)
                            elif chain and chain[-1] == "Path":
                                lit = (
                                    _extract_str_constant(node.value.args[0])
                                    if node.value.args
                                    else None
                                )
                                path_vars[target.id] = lit
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id == "__tablename__":
                    tbl = _extract_str_constant(node.value)
                    if tbl:
                        findings.append(
                            self._make_finding(
                                category=ResourceCategory.TABLE.value,
                                resource=f"table/{tbl}",
                                action="read",
                                evidence=f"{rel_path}:{node.lineno}",
                                reasoning=f"SQLAlchemy ORM model mapped to table '{tbl}'",
                            )
                        )
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if (
                        isinstance(item.context_expr, ast.Call)
                        and isinstance(item.optional_vars, ast.Name)
                    ):
                        chain = _attr_chain(item.context_expr.func)
                        if chain and chain[-1] in _HTTP_CLIENT_CTORS:
                            http_client_vars.add(item.optional_vars.id)

        # Second pass: decorators (FastMCP @mcp.tool / @server.tool), calls, subscripts, SQL strings
        for node in ast.walk(tree):
            # FastMCP / MCP tool decorators
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    dec_call = dec if isinstance(dec, ast.Call) else None
                    dec_func = dec_call.func if dec_call is not None else dec
                    chain = _attr_chain(dec_func)
                    if (
                        len(chain) >= 2
                        and chain[-1] == "tool"
                        and (
                            chain[0].lower() in ("mcp", "server", "fastmcp")
                            or chain[-2].lower().endswith(("mcp", "server"))
                        )
                    ):
                        tool_name = node.name
                        if dec_call is not None:
                            name_arg = _get_kwarg(dec_call, "name")
                            lit_name = _extract_str_constant(name_arg)
                            if lit_name:
                                tool_name = lit_name
                        findings.append(
                            self._make_finding(
                                category=ResourceCategory.MCP.value,
                                resource=f"mcp/{tool_name}",
                                action="execute",
                                evidence=f"{rel_path}:{node.lineno}",
                                reasoning=f"FastMCP tool decorator '@{'.'.join(chain)}' exposes tool '{tool_name}'",
                            )
                        )

            # os.environ["KEY"] subscript
            if isinstance(node, ast.Subscript):
                chain = _attr_chain(node.value)
                if chain == ["os", "environ"] or chain == ["environ"]:
                    key = _extract_str_constant(node.slice)
                    act = "write" if isinstance(node.ctx, ast.Store) else "read"
                    ev = f"{rel_path}:{node.lineno}"
                    if key:
                        findings.append(
                            self._make_finding(
                                category=ResourceCategory.SECRET.value,
                                resource=f"secret/{key}",
                                action=act,
                                evidence=ev,
                                reasoning=f"Environment variable '{key}' accessed via os.environ",
                            )
                        )
                    else:
                        dynamic_flags.append(f"Dynamic os.environ key access at {ev}")
                        findings.append(
                            self._make_finding(
                                category=ResourceCategory.SECRET.value,
                                resource="secret/*",
                                action=act,
                                evidence=ev,
                                is_wildcard=True,
                                is_dynamic=True,
                                reasoning="Dynamic os.environ subscript access",
                            )
                        )

            # Raw SQL in string constants
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                if any(
                    kw in val.upper()
                    for kw in (
                        "SELECT ",
                        "INSERT ",
                        "UPDATE ",
                        "DELETE ",
                        "DROP TABLE",
                        "CREATE TABLE",
                        "ALTER TABLE",
                        "TRUNCATE ",
                    )
                ):
                    self._scan_sql_text(val, rel_path, getattr(node, "lineno", 1), findings)

            # Function / method calls
            if isinstance(node, ast.Call):
                self._scan_python_call(
                    node,
                    rel_path,
                    imported_http_libs,
                    http_client_vars,
                    path_vars,
                    findings,
                    dynamic_flags,
                )

    def _scan_python_call(
        self,
        node: ast.Call,
        rel_path: str,
        imported_http_libs: set[str],
        http_client_vars: set[str],
        path_vars: dict[str, str | None],
        findings: list[DiscoveredResource],
        dynamic_flags: list[str],
    ) -> None:
        ev = f"{rel_path}:{node.lineno}"
        # Handle chained calls like Path("foo.txt").read_text() or httpx.Client().get(...)
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            inner_call = node.func.value
            inner_chain = _attr_chain(inner_call.func)
            method = node.func.attr
            if inner_chain and inner_chain[-1] == "Path":
                self._handle_path_method(
                    method,
                    node,
                    _extract_str_constant(inner_call.args[0]) if inner_call.args else None,
                    ev,
                    findings,
                    dynamic_flags,
                )
                return
            if inner_chain and inner_chain[-1] in _HTTP_CLIENT_CTORS and method in _HTTP_METHODS:
                self._handle_http_call(method, node, ev, findings, dynamic_flags)
                return

        chain = _attr_chain(node.func)
        if not chain:
            return

        # 1. Built-in open(...)
        if chain == ["open"]:
            mode_node = node.args[1] if len(node.args) >= 2 else _get_kwarg(node, "mode")
            action = _action_from_open_mode(_extract_str_constant(mode_node))
            path_lit = _extract_str_constant(node.args[0]) if node.args else None
            if path_lit is not None:
                cleaned = _clean_code_resource_path(path_lit)
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.CODE.value,
                        resource=f"code/{cleaned}",
                        action=action,
                        evidence=ev,
                        reasoning=f"File open({path_lit!r}) with action '{action}'",
                    )
                )
            else:
                dynamic_flags.append(f"Dynamic file open with variable path at {ev}")
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.CODE.value,
                        resource="code/*",
                        action=action,
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning="Dynamic file open() with non-literal path",
                    )
                )
            return

        # 2. Path variable methods: p.read_text(), p.write_text(), p.unlink(), p.open()
        if len(chain) == 2 and chain[0] in path_vars and chain[1] in (
            "read_text",
            "read_bytes",
            "write_text",
            "write_bytes",
            "unlink",
            "rmdir",
            "open",
        ):
            self._handle_path_method(chain[1], node, path_vars[chain[0]], ev, findings, dynamic_flags)
            return

        # 3. Subprocess / os.system / os.popen
        if (
            (len(chain) >= 2 and chain[-2] == "subprocess" and chain[-1] in _SUBPROCESS_FUNCS)
            or chain in (["os", "system"], ["os", "popen"])
            or (
                len(chain) >= 2
                and chain[-2] == "asyncio"
                and chain[-1] in ("create_subprocess_exec", "create_subprocess_shell")
            )
        ):
            cmd, is_dyn = _extract_subprocess_cmd(node.args[0] if node.args else None)
            shell_kw = _get_kwarg(node, "shell")
            shell_true = isinstance(shell_kw, ast.Constant) and shell_kw.value is True
            flags = ["shell=True"] if shell_true else []
            if cmd:
                if is_dyn:
                    dynamic_flags.append(f"Dynamic arguments to subprocess '{cmd}' at {ev}")
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.INFRA.value,
                        resource=f"infra/{cmd}",
                        action="execute",
                        evidence=ev,
                        is_dynamic=is_dyn,
                        flags=flags,
                        reasoning=f"Subprocess/shell execution of '{cmd}' via {'.'.join(chain)}",
                    )
                )
            else:
                dynamic_flags.append(f"Dynamic subprocess/shell command at {ev}")
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.INFRA.value,
                        resource="infra/*",
                        action="execute",
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        flags=flags,
                        reasoning=f"Dynamic subprocess/shell execution via {'.'.join(chain)}",
                    )
                )
            return

        # 4. Secrets: os.getenv("KEY"), os.environ.get("KEY")
        if chain in (["os", "getenv"], ["getenv"], ["os", "environ", "get"], ["environ", "get"]):
            key = _extract_str_constant(node.args[0]) if node.args else None
            if key:
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.SECRET.value,
                        resource=f"secret/{key}",
                        action="read",
                        evidence=ev,
                        reasoning=f"Environment variable '{key}' read via {'.'.join(chain)}",
                    )
                )
            else:
                dynamic_flags.append(f"Dynamic env var lookup via {'.'.join(chain)} at {ev}")
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.SECRET.value,
                        resource="secret/*",
                        action="read",
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic environment variable lookup via {'.'.join(chain)}",
                    )
                )
            return

        # 5. SQLAlchemy Table("name", ...) & Alembic op.create_table / op.drop_table
        if chain[-1] == "Table" and (len(chain) == 1 or chain[-2] in ("sa", "sqlalchemy")):
            tbl = _extract_str_constant(node.args[0]) if node.args else None
            if tbl:
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.TABLE.value,
                        resource=f"table/{tbl}",
                        action="read",
                        evidence=ev,
                        reasoning=f"SQLAlchemy Table('{tbl}') definition",
                    )
                )
            return

        if len(chain) >= 2 and chain[-2] == "op" and chain[-1] in (
            "create_table",
            "drop_table",
            "add_column",
            "drop_column",
            "alter_column",
        ):
            tbl = _extract_str_constant(node.args[0]) if node.args else None
            act = "delete" if chain[-1] == "drop_table" else "write"
            if tbl:
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.TABLE.value,
                        resource=f"table/{tbl}",
                        action=act,
                        evidence=ev,
                        reasoning=f"Alembic migration {'.'.join(chain)}('{tbl}')",
                    )
                )
            return

        # Dynamic SQL concatenation / f-string in execute(...)
        if chain[-1] == "execute" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, (ast.BinOp, ast.JoinedStr)):
                dynamic_flags.append(f"Dynamic SQL query construction at {ev}")
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.TABLE.value,
                        resource="table/*",
                        action="write",
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning="Dynamic SQL query passed to execute()",
                    )
                )
                return

        # 6. HTTP client calls (httpx / requests / aiohttp / client variables)
        if len(chain) >= 2 and chain[-1] in _HTTP_METHODS:
            receiver = chain[0]
            if (
                receiver in imported_http_libs
                or receiver in _HTTP_LIBS
                or receiver in http_client_vars
            ):
                self._handle_http_call(chain[-1], node, ev, findings, dynamic_flags)
                return

    def _handle_path_method(
        self,
        method: str,
        node: ast.Call,
        path_lit: str | None,
        ev: str,
        findings: list[DiscoveredResource],
        dynamic_flags: list[str],
    ) -> None:
        if method in ("read_text", "read_bytes"):
            action = "read"
        elif method in ("write_text", "write_bytes"):
            action = "write"
        elif method in ("unlink", "rmdir"):
            action = "delete"
        else:
            mode_node = node.args[0] if node.args else _get_kwarg(node, "mode")
            action = _action_from_open_mode(_extract_str_constant(mode_node))

        if path_lit is not None:
            cleaned = _clean_code_resource_path(path_lit)
            findings.append(
                self._make_finding(
                    category=ResourceCategory.CODE.value,
                    resource=f"code/{cleaned}",
                    action=action,
                    evidence=ev,
                    reasoning=f"Path({path_lit!r}).{method}() filesystem access",
                )
            )
        else:
            dynamic_flags.append(f"Dynamic Path.{method}() access at {ev}")
            findings.append(
                self._make_finding(
                    category=ResourceCategory.CODE.value,
                    resource="code/*",
                    action=action,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Path.{method}() with non-literal path",
                )
            )

    def _handle_http_call(
        self,
        method: str,
        node: ast.Call,
        ev: str,
        findings: list[DiscoveredResource],
        dynamic_flags: list[str],
    ) -> None:
        if method == "request":
            m_lit = _extract_str_constant(node.args[0]) if node.args else None
            action = _action_from_http_method(m_lit or "execute")
            url_node = node.args[1] if len(node.args) >= 2 else _get_kwarg(node, "url")
        else:
            action = _action_from_http_method(method)
            url_node = node.args[0] if node.args else _get_kwarg(node, "url")

        host, is_dyn = _extract_host_from_url_node(url_node)
        if host:
            if is_dyn:
                dynamic_flags.append(f"Dynamic HTTP URL path to host '{host}' at {ev}")
            findings.append(
                self._make_finding(
                    category=ResourceCategory.API.value,
                    resource=f"api/{host}",
                    action=action,
                    evidence=ev,
                    is_dynamic=is_dyn,
                    reasoning=f"Outbound HTTP {method.upper()} request to '{host}'",
                )
            )
        else:
            dynamic_flags.append(f"Dynamic outbound HTTP URL at {ev}")
            findings.append(
                self._make_finding(
                    category=ResourceCategory.API.value,
                    resource="api/*",
                    action=action,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic outbound HTTP {method.upper()} request with variable target",
                )
            )

    def _scan_mcp_json(
        self,
        file_path: Path,
        scope_root: Path,
        findings: list[DiscoveredResource],
    ) -> None:
        rel_path = _clean_rel_path(file_path, scope_root)
        try:
            raw_text = file_path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        servers = data.get("mcpServers")
        if not isinstance(servers, dict):
            return
        lines = raw_text.splitlines()
        for server_name in servers:
            lineno = 1
            needle = f'"{server_name}"'
            for idx, line in enumerate(lines, start=1):
                if needle in line:
                    lineno = idx
                    break
            findings.append(
                self._make_finding(
                    category=ResourceCategory.MCP.value,
                    resource=f"mcp/{server_name}/*",
                    action="execute",
                    evidence=f"{rel_path}:{lineno}",
                    is_wildcard=True,
                    reasoning=f"MCP server '{server_name}' configured in {rel_path}",
                )
            )

    def _scan_env_file(
        self,
        file_path: Path,
        scope_root: Path,
        findings: list[DiscoveredResource],
        admin_keys: list[str] | None = None,
    ) -> None:
        from .db_checks import admin_key_reason

        rel_path = _clean_rel_path(file_path, scope_root)
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = _ENV_LINE_RE.match(line)
            if m:
                key = m.group(1)
                if admin_keys is not None:
                    why = admin_key_reason(key, line[m.end():])
                    if why:
                        admin_keys.append(f"{rel_path}:{idx}: {why}")
                findings.append(
                    self._make_finding(
                        category=ResourceCategory.SECRET.value,
                        resource=f"secret/{key}",
                        action="read",
                        evidence=f"{rel_path}:{idx}",
                        reasoning=f"Secret/environment key '{key}' declared in {rel_path}",
                    )
                )

    def _iter_files(self, scope_path: Path) -> list[Path]:
        if scope_path.is_file():
            return [scope_path]
        files: list[Path] = []
        for path in sorted(scope_path.rglob("*")):
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if path.is_file():
                files.append(path)
        return files

    def _deduplicate_findings(
        self,
        findings: list[DiscoveredResource],
    ) -> list[DiscoveredResource]:
        merged: dict[tuple[str, str], DiscoveredResource] = {}
        for f in findings:
            key = (f.action, f.resource)
            existing = merged.get(key)
            if existing is None:
                merged[key] = f
                continue
            # Preserve highest risk/sensitivity and merge flags
            best_risk = (
                f.risk_level
                if _RISK_RANK[f.risk_level] > _RISK_RANK[existing.risk_level]
                else existing.risk_level
            )
            best_sens = (
                f.sensitivity
                if f.sensitivity.rank > existing.sensitivity.rank
                else existing.sensitivity
            )
            combined_flags = list(dict.fromkeys([*existing.flags, *f.flags]))
            merged[key] = existing.model_copy(
                update={
                    "risk_level": best_risk,
                    "sensitivity": best_sens,
                    "flags": combined_flags,
                }
            )
        return sorted(merged.values(), key=lambda x: (-_RISK_RANK[x.risk_level], x.resource, x.action))

    def _apply_lethal_trifecta(
        self,
        findings: list[DiscoveredResource],
    ) -> tuple[list[DiscoveredResource], bool]:
        has_sensitive_read = any(
            f.category == ResourceCategory.SECRET.value
            or f.resource.startswith("secret/")
            or f.sensitivity in (SensitivityLevel.RESTRICTED, SensitivityLevel.CONTROL_PLANE)
            for f in findings
        )
        has_external_egress = any(
            f.category in (ResourceCategory.API.value, ResourceCategory.QUEUE.value)
            or f.resource.startswith(("api/", "queue/"))
            for f in findings
        )
        if not (has_sensitive_read and has_external_egress):
            return findings, False

        elevated: list[DiscoveredResource] = []
        for f in findings:
            is_sensitive = (
                f.category == ResourceCategory.SECRET.value
                or f.resource.startswith("secret/")
                or f.sensitivity in (SensitivityLevel.RESTRICTED, SensitivityLevel.CONTROL_PLANE)
            )
            is_egress = (
                f.category in (ResourceCategory.API.value, ResourceCategory.QUEUE.value)
                or f.resource.startswith(("api/", "queue/"))
            )
            if is_sensitive or is_egress:
                flags = list(dict.fromkeys([*f.flags, "lethal_trifecta"]))
                new_risk = score_finding(
                    f.category,
                    f.action,
                    f.sensitivity,
                    is_wildcard="wildcard" in flags,
                    is_dynamic="dynamic" in flags,
                    lethal_trifecta=True,
                )
                reason = (
                    f"{f.reasoning} [LETHAL TRIFECTA: sensitive/secret access combined with external egress]"
                    if f.reasoning
                    else "LETHAL TRIFECTA: sensitive/secret access combined with external egress"
                )
                elevated.append(
                    f.model_copy(update={"risk_level": new_risk, "flags": flags, "reasoning": reason})
                )
            else:
                elevated.append(f)
        elevated.sort(key=lambda x: (-_RISK_RANK[x.risk_level], x.resource, x.action))
        return elevated, True

    def scan_directory(
        self,
        scope_path: str | Path,
        agent_id: str,
        *,
        graph: PermissionGraph | None = None,
        stage_proposals: bool = True,
        proposed_by: str = "rac-scan",
        created_by: str | None = None,
        yaml_out: str | Path | None = None,
        report_out: str | Path | None = None,
    ) -> DiscoveryReport:
        """Scan *scope_path* across Python, SQL, MCP, and secret surfaces."""
        root = Path(scope_path).resolve()
        if not root.exists():
            msg = f"Scan scope does not exist: {scope_path}"
            raise FileNotFoundError(msg)

        scope_base = root.parent if root.is_file() else root
        raw_findings: list[DiscoveredResource] = []
        dynamic_flags: list[str] = []
        admin_keys: list[str] = []

        for file_path in self._iter_files(root):
            name = file_path.name
            suffix = file_path.suffix.lower()
            if suffix == ".py":
                self._scan_python_file(file_path, scope_base, raw_findings, dynamic_flags)
            elif name == "mcp.json" or name == ".mcp.json" or (suffix == ".json" and "mcp" in name.lower()):
                self._scan_mcp_json(file_path, scope_base, raw_findings)
            elif name == ".env" or name.startswith(".env."):
                self._scan_env_file(file_path, scope_base, raw_findings, admin_keys)
            elif suffix == ".sql":
                rel_path = _clean_rel_path(file_path, scope_base)
                try:
                    sql_text = file_path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                self._scan_sql_text(sql_text, rel_path, 1, raw_findings)

        deduped = self._deduplicate_findings(raw_findings)
        findings, lethal_trifecta = self._apply_lethal_trifecta(deduped)
        unique_flags = list(dict.fromkeys(dynamic_flags))

        staged_grants: list[GrantNode] = []
        if stage_proposals:
            pg = graph or PermissionGraph()
            with proposer_for(pg, agent_id, proposed_by, created_by=created_by) as proposer:
                for f in findings:
                    try:
                        grant = pg.propose_grant(
                            agent_id,
                            f.action,
                            f.resource,
                            proposed_by=proposer,
                            risk_level=f.risk_level,
                            evidence=f.evidence,
                            reasoning=f.reasoning,
                            sensitivity=f.sensitivity,
                            onboarding_facts=(
                                {"admin_key"}
                                if admin_keys and f.resource.startswith("table/")
                                else None
                            ),
                        )
                    except ProposalRefusedError as exc:
                        # Never permitted (permission system or protected table): not
                        # staged. The finding stays in the report as "should not be permitted".
                        logger.info("Not staged %s %s: %s", f.action, f.resource, exc)
                        continue
                    staged_grants.append(grant)

        report = DiscoveryReport(
            agent_id=agent_id,
            scope=str(scope_path),
            findings=findings,
            dynamic_flags=unique_flags,
            lethal_trifecta_detected=lethal_trifecta,
            staged_grants=staged_grants,
            admin_keys=admin_keys,
        )

        if yaml_out is not None:
            write_discovery_yaml(report, yaml_out)
        if report_out is not None:
            write_risk_report_markdown(report, report_out)

        return report


def write_discovery_yaml(report: DiscoveryReport, yaml_out: str | Path) -> str:
    """Serialize *report* findings into a declarative ``rac.yaml`` policy file."""
    subject = report.agent_id if ":" in report.agent_id else f"agent:{report.agent_id}"
    grants_list: list[dict[str, Any]] = []
    for f in report.findings:
        entry: dict[str, Any] = {
            "subject": subject,
            "action": f.action,
            "resource": f.resource,
            "risk_level": f.risk_level.value,
            "sensitivity": f.sensitivity.value,
            "status": GrantStatus.PROPOSED.value,
            "evidence": f.evidence,
        }
        if f.reasoning:
            entry["reasoning"] = f.reasoning
        rec, why = _screen_finding(subject, f)
        if rec != "review":
            entry["recommendation"] = rec
            entry["recommendation_reasons"] = why
        grants_list.append(entry)

    payload: dict[str, Any] = {
        "version": "0.2",
        "namespace": get_iri_base(),
        "grants": grants_list,
    }
    yaml_text = yaml.safe_dump(
        payload,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )
    out = Path(yaml_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml_text, encoding="utf-8")
    return yaml_text


def _screen_finding(subject: str, f: DiscoveredResource) -> tuple[str, list[str]]:
    from .screening import assess_proposal

    try:
        return assess_proposal(subject, f.action, f.resource, sensitivity=f.sensitivity.value)
    except Exception:  # noqa: BLE001 - advisory only
        return "review", []


def render_risk_report_markdown(report: DiscoveryReport) -> str:
    """Render a Markdown risk report (``rac-risk-report.md``) from a ``DiscoveryReport``."""
    counts = {level: 0 for level in _RISK_ORDER}
    for f in report.findings:
        counts[f.risk_level] += 1

    lines: list[str] = [
        f"# Agent RAC Discovery Risk Report — `{report.agent_id}`",
        "",
        f"- **Scope:** `{report.scope}`",
        f"- **Total Findings:** {len(report.findings)}",
        f"- **Staged Proposed Grants:** {len(report.staged_grants)}",
        (f"- **Risk Breakdown:** "
        f"CRITICAL={counts[RiskLevel.CRITICAL]}, "
        f"HIGH={counts[RiskLevel.HIGH]}, "
        f"MEDIUM={counts[RiskLevel.MEDIUM]}, "
        f"LOW={counts[RiskLevel.LOW]}"),
        f"- **Lethal Trifecta Detected:** {'YES' if report.lethal_trifecta_detected else 'NO'}",
        "",
    ]

    if report.lethal_trifecta_detected:
        lines.extend(
            [
                ("> **WARNING — LETHAL TRIFECTA DETECTED:** This agent accesses sensitive/secret "
                "resources AND performs external API/queue egress. All participating findings have "
                "been elevated to **CRITICAL** risk and require strict human review."),
                "",
            ]
        )

    if report.dynamic_flags:
        lines.append("## Dynamic Access Flags")
        lines.append("")
        for flag in report.dynamic_flags:
            lines.append(f"- {flag}")
        lines.append("")

    lines.extend(
        [
            "## Discovered Resource Findings",
            "",
            (
                "| Category | Resource | Action | Sensitivity | Risk | Evidence | Flags "
                "| Reasoning | Recommendation |"
            ),
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    subject = report.agent_id if ":" in report.agent_id else f"agent:{report.agent_id}"
    flagged: list[tuple[DiscoveredResource, str, list[str]]] = []
    for f in report.findings:
        flags_str = ", ".join(f.flags) if f.flags else "-"
        reason = f.reasoning.replace("|", "\\|")
        rec, why = _screen_finding(subject, f)
        rec_cell = {"blocked": "✗ cannot be approved", "reject": "✗ not recommended"}.get(
            rec, "human review"
        )
        if rec != "review":
            flagged.append((f, rec, why))
        lines.append(
            f"| `{f.category}` | `{f.resource}` | `{f.action}` | `{f.sensitivity.value}` "
            f"| **{f.risk_level.value.upper()}** | `{f.evidence}` | {flags_str} | {reason} "
            f"| {rec_cell} |"
        )
    lines.append("")
    if flagged:
        lines.extend(
            [
                "## Flagged: should not be permitted",
                "",
                (
                    "A person makes the final call on every item in the Approval Queue. "
                    "Items marked *cannot be approved* break a permanent rule."
                ),
                "",
            ]
        )
        for f, rec, why in flagged:
            label = "cannot be approved" if rec == "blocked" else "not recommended"
            lines.append(f"- ✗ `{f.action}` on `{f.resource}` ({label}): " + "; ".join(why))
        lines.append("")
    return "\n".join(lines)


def write_risk_report_markdown(report: DiscoveryReport, report_out: str | Path) -> str:
    """Render and write a Markdown risk report to *report_out*."""
    md = render_risk_report_markdown(report)
    out = Path(report_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    return md


def scan_directory(
    scope_path: str | Path,
    agent_id: str,
    *,
    graph: PermissionGraph | None = None,
    stage_proposals: bool = True,
    proposed_by: str = "rac-scan",
    created_by: str | None = None,
    yaml_out: str | Path | None = None,
    report_out: str | Path | None = None,
) -> DiscoveryReport:
    """Convenience wrapper around :meth:`MultiSurfaceScanner.scan_directory`."""
    return MultiSurfaceScanner().scan_directory(
        scope_path,
        agent_id,
        graph=graph,
        stage_proposals=stage_proposals,
        proposed_by=proposed_by,
        created_by=created_by,
        yaml_out=yaml_out,
        report_out=report_out,
    )


__all__ = [
    "BoundaryScanner",
    "DiscoveredResource",
    "DiscoveryReport",
    "MultiSurfaceScanner",
    "render_risk_report_markdown",
    "scan_directory",
    "scan_source_for_resources",
    "score_finding",
    "write_discovery_yaml",
    "write_risk_report_markdown",
]
