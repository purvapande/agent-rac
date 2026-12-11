"""Polyglot Tree-sitter AST scanner for multi-language agent discovery.

Covers Tier 1 (TypeScript / TSX / JavaScript), Tier 2 (Go, Java, Bash/Shell),
and Tier 3 (C#, Rust, HCL/Terraform, and AST-parsed SQL) using
``tree-sitter-language-pack``.

All language scanners emit canonical :class:`~agent_rac.scanner.DiscoveredResource`
records that flow into the same risk scoring, Lethal Trifecta correlation,
``rac.yaml`` export, and Approval Queue pipeline as the Python scanner.

``tree-sitter`` and ``tree-sitter-language-pack`` are an optional extra
(``pip install 'agent-rac[polyglot]'``). Every import of them is lazy: without
the extra, :func:`is_polyglot_available` returns ``False``, :func:`get_parser`
returns ``None`` and the scan functions report the file as not handled.
Nothing here executes the scanned code.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .vocabulary import ResourceCategory

if TYPE_CHECKING:
    from .scanner import DiscoveredResource, DiscoveryReport

logger = logging.getLogger(__name__)

# ── Extension → Tree-sitter language registry ──────────────────────────────

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    # Tier 1: TypeScript & JavaScript
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    # Tier 2: Go, Java, Bash/Shell
    ".go": "go",
    ".java": "java",
    ".sh": "bash",
    ".bash": "bash",
    ".zsh": "bash",
    # Tier 3: C#, Rust, HCL/Terraform, SQL
    ".cs": "csharp",
    ".rs": "rust",
    ".tf": "hcl",
    ".tfvars": "hcl",
    ".hcl": "hcl",
    ".sql": "sql",
}

SUPPORTED_POLYGLOT_LANGUAGES: tuple[str, ...] = (
    "typescript",
    "tsx",
    "javascript",
    "go",
    "java",
    "bash",
    "csharp",
    "rust",
    "hcl",
    "sql",
)

_SECRET_VAR_HINT_RE = re.compile(
    r"(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH|DATABASE_URL|CONN_STR|PRIVATE|API_)",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"https?://[^\s'\"`<>)]+", re.IGNORECASE)

_SHELL_SENSITIVE_CMDS = frozenset(
    {
        "curl",
        "wget",
        "psql",
        "mysql",
        "mongosh",
        "redis-cli",
        "aws",
        "gcloud",
        "az",
        "kubectl",
        "helm",
        "terraform",
        "tofu",
        "docker",
        "podman",
        "ssh",
        "scp",
        "rsync",
        "rm",
        "chmod",
        "chown",
        "sudo",
        "su",
        "dd",
        "mkfs",
        "systemctl",
        "git",
        "gh",
        "npm",
        "npx",
        "pip",
        "python",
        "python3",
        "node",
    }
)

_SHELL_DELETE_CMDS = frozenset({"rm", "rmdir", "shred", "dd", "mkfs"})

_PRISMA_READ_METHODS = frozenset(
    {
        "findUnique",
        "findUniqueOrThrow",
        "findFirst",
        "findFirstOrThrow",
        "findMany",
        "count",
        "aggregate",
        "groupBy",
    }
)
_PRISMA_WRITE_METHODS = frozenset({"create", "createMany", "update", "updateMany", "upsert"})
_PRISMA_DELETE_METHODS = frozenset({"delete", "deleteMany"})

_JS_FS_READ = frozenset(
    {
        "readFile",
        "readFileSync",
        "readdir",
        "readdirSync",
        "createReadStream",
        "stat",
        "statSync",
        "open",
    }
)
_JS_FS_WRITE = frozenset(
    {
        "writeFile",
        "writeFileSync",
        "appendFile",
        "appendFileSync",
        "createWriteStream",
        "mkdir",
        "mkdirSync",
        "copyFile",
        "copyFileSync",
        "rename",
        "renameSync",
    }
)
_JS_FS_DELETE = frozenset({"rm", "rmSync", "unlink", "unlinkSync", "rmdir", "rmdirSync"})
_JS_EXEC_FUNCS = frozenset(
    {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}
)
_JS_HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)

_GO_FS_READ = frozenset({"ReadFile", "Open", "ReadDir", "Stat"})
_GO_FS_WRITE = frozenset({"WriteFile", "Create", "OpenFile", "Mkdir", "MkdirAll", "Rename"})
_GO_FS_DELETE = frozenset({"Remove", "RemoveAll"})
_GO_HTTP_FUNCS = frozenset(
    {"Get", "Post", "PostForm", "Head", "NewRequest", "NewRequestWithContext"}
)

_JAVA_FS_READ = frozenset({"readString", "readAllBytes", "readAllLines", "lines", "newInputStream"})
_JAVA_FS_WRITE = frozenset(
    {"writeString", "write", "createFile", "createDirectory", "copy", "move"}
)
_JAVA_FS_DELETE = frozenset({"delete", "deleteIfExists"})
_JAVA_HTTP_METHODS = frozenset(
    {
        "getForObject",
        "getForEntity",
        "postForObject",
        "postForEntity",
        "put",
        "patchForObject",
        "delete",
        "exchange",
    }
)

_CS_FS_READ = frozenset(
    {
        "ReadAllText",
        "ReadAllTextAsync",
        "ReadAllBytes",
        "ReadAllBytesAsync",
        "ReadAllLines",
        "OpenRead",
    }
)
_CS_FS_WRITE = frozenset(
    {
        "WriteAllText",
        "WriteAllTextAsync",
        "WriteAllBytes",
        "WriteAllBytesAsync",
        "AppendAllText",
        "AppendAllTextAsync",
        "Create",
    }
)
_CS_FS_DELETE = frozenset({"Delete"})
_CS_HTTP_METHODS = frozenset(
    {
        "GetAsync",
        "GetStringAsync",
        "GetByteArrayAsync",
        "PostAsync",
        "PostAsJsonAsync",
        "PutAsync",
        "PutAsJsonAsync",
        "PatchAsync",
        "DeleteAsync",
        "SendAsync",
    }
)

_RUST_FS_READ = frozenset({"read_to_string", "read", "read_dir", "metadata", "open"})
_RUST_FS_WRITE = frozenset({"write", "create", "create_dir", "create_dir_all", "copy", "rename"})
_RUST_FS_DELETE = frozenset({"remove_file", "remove_dir", "remove_dir_all"})

_HCL_SECRET_TYPES = (
    "aws_secretsmanager",
    "aws_ssm_parameter",
    "google_secret_manager",
    "azurerm_key_vault_secret",
    "vault_",
)


# ── Optional dependency loader ─────────────────────────────────────────────


def is_polyglot_available() -> bool:
    """Return True if ``tree-sitter-language-pack`` is importable."""
    try:
        import tree_sitter_language_pack  # noqa: F401
    except ImportError:
        return False
    return True


_PARSER_CACHE: dict[str, Any] = {}


def get_parser(language: str) -> Any | None:
    """Return a cached Tree-sitter parser for *language*, or ``None`` if unavailable."""
    if language in _PARSER_CACHE:
        return _PARSER_CACHE[language]
    try:
        from tree_sitter_language_pack import get_parser as _ts_get_parser
    except ImportError:
        return None
    try:
        parser = _ts_get_parser(language)  # type: ignore[arg-type]
    except (LookupError, ValueError, RuntimeError, OSError):
        logger.debug("Tree-sitter parser unavailable for language %r", language)
        return None
    _PARSER_CACHE[language] = parser
    return parser


# Backwards-compatible private alias (enterprise name).
_get_parser = get_parser


def language_for_path(path: str | Path) -> str | None:
    """Return the Tree-sitter language name for *path*'s extension, or ``None``."""
    return EXTENSION_TO_LANGUAGE.get(Path(path).suffix.lower())


def parse_source(language: str, source: bytes) -> Any | None:
    """Parse *source* and return the Tree-sitter root node, or ``None`` if unavailable."""
    parser = get_parser(language)
    if parser is None:
        return None
    return parser.parse(source).root_node


# ── AST helper utilities ───────────────────────────────────────────────────


def _node_text(node: Any, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _lineno(node: Any) -> int:
    return int(node.start_point[0]) + 1


def _walk(node: Any) -> Any:
    """Iterative pre-order DFS over a Tree-sitter AST."""
    stack = [node]
    while stack:
        curr = stack.pop()
        yield curr
        children = curr.children
        if children:
            stack.extend(reversed(children))


def _unquote(raw: str) -> str | None:
    """Strip quotes from a string literal if it is a simple literal without interpolation."""
    text = raw.strip()
    if len(text) < 2:
        return None
    if text[0] == text[-1] and text[0] in ('"', "'", "`"):
        inner = text[1:-1]
        if text[0] == "`" and "${" in inner:
            return None
        return inner
    # Rust raw string r#"..."# or C# @"..."
    if text.startswith('@"') and text.endswith('"'):
        return text[2:-1]
    if text.startswith('r#"') and text.endswith('"#'):
        return text[3:-2]
    if text.startswith('r"') and text.endswith('"'):
        return text[2:-1]
    return None


def _extract_host(url: str) -> str | None:
    parsed = urlparse(url)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return parsed.netloc.lower()
    return None


def _http_action(method: str) -> str:
    m = method.strip().lower()
    if m in (
        "get",
        "head",
        "options",
        "getforobject",
        "getforentity",
        "getasync",
        "getstringasync",
        "getbytearrayasync",
    ):
        return "read"
    if m in ("delete", "deleteasync"):
        return "delete"
    return "write"


def _clean_path(raw: str) -> str:
    # Only a leading "./" is dropped: dotfiles (".env"), "../" and absolute paths are
    # kept so code_tree can resolve them against the scan root.
    cleaned = raw.strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned if cleaned and cleaned != "." else "*"


def _named_children(node: Any) -> list[Any]:
    return [c for c in node.children if c.is_named]


def _get_args_node(call_node: Any) -> list[Any]:
    """Return the named argument nodes of a call expression across languages."""
    for child in call_node.children:
        if child.type in ("arguments", "argument_list"):
            args: list[Any] = []
            for arg in child.children:
                if not arg.is_named:
                    continue
                if arg.type == "argument":
                    inner = _named_children(arg)
                    args.append(inner[-1] if inner else arg)
                else:
                    args.append(arg)
            return args
    return []


def _first_string_literal(node: Any, source: bytes) -> str | None:
    if node is None:
        return None
    raw = _node_text(node, source)
    return _unquote(raw)


def _scan_sql_in_strings(
    root: Any,
    source: bytes,
    rel_path: str,
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    """Scan string literals in any language AST for embedded SQL statements."""
    string_types = frozenset(
        {
            "string",
            "string_literal",
            "interpreted_string_literal",
            "raw_string_literal",
            "template_string",
            "verbatim_string_literal",
            "text_block",
        }
    )
    for node in _walk(root):
        if node.type in string_types:
            text = _node_text(node, source)
            unquoted = _unquote(text) or text
            if len(unquoted) >= 10:
                scan_sql_fn(unquoted, rel_path, _lineno(node))


# ── Tier 1: TypeScript / TSX / JavaScript ──────────────────────────────────


def _scan_js_ts(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    _scan_sql_in_strings(root, source, rel_path, scan_sql_fn)

    for node in _walk(root):
        ntype = node.type

        # 1. process.env.KEY or process.env["KEY"]
        if ntype == "member_expression":
            text = _node_text(node, source)
            if text.startswith("process.env."):
                parts = text.split(".")
                if len(parts) == 3 and parts[2].isidentifier():
                    key = parts[2]
                    emit(
                        category=ResourceCategory.SECRET.value,
                        resource=f"secret/{key}",
                        action="read",
                        evidence=f"{rel_path}:{_lineno(node)}",
                        reasoning=f"Environment secret '{key}' read via process.env.{key}",
                    )
        elif ntype == "subscript_expression":
            text = _node_text(node, source)
            if text.startswith("process.env["):
                idx_node = node.child_by_field_name("index")
                idx_key = _first_string_literal(idx_node, source)
                ev = f"{rel_path}:{_lineno(node)}"
                if idx_key:
                    key = idx_key
                    emit(
                        category=ResourceCategory.SECRET.value,
                        resource=f"secret/{key}",
                        action="read",
                        evidence=ev,
                        reasoning=f"Environment secret '{key}' read via process.env['{key}']",
                    )
                else:
                    dynamic_flags.append(f"Dynamic process.env lookup at {ev}")
                    emit(
                        category=ResourceCategory.SECRET.value,
                        resource="secret/*",
                        action="read",
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning="Dynamic process.env lookup with variable key",
                    )

        # 2. Call expressions: fetch, axios, fs.*, child_process.*, Prisma, MCP server.tool
        elif ntype == "call_expression":
            fn_node = node.child_by_field_name("function")
            if fn_node is None:
                continue
            fn_text = _node_text(fn_node, source)
            args = _get_args_node(node)
            ev = f"{rel_path}:{_lineno(node)}"
            fn_tail = fn_text.split(".")[-1]

            # fetch(url, { method: "POST" })
            if fn_text == "fetch" or fn_tail == "fetch":
                method = "get"
                if len(args) >= 2:
                    opts_text = _node_text(args[1], source)
                    m = re.search(r"method\s*:\s*['\"]([A-Za-z]+)['\"]", opts_text)
                    if m:
                        method = m.group(1)
                url = _first_string_literal(args[0], source) if args else None
                host = _extract_host(url) if url else None
                act = _http_action(method)
                if host:
                    emit(
                        category=ResourceCategory.API.value,
                        resource=f"api/{host}",
                        action=act,
                        evidence=ev,
                        reasoning=f"Outbound fetch {method.upper()} request to '{host}'",
                    )
                else:
                    dynamic_flags.append(f"Dynamic outbound fetch URL at {ev}")
                    emit(
                        category=ResourceCategory.API.value,
                        resource="api/*",
                        action=act,
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic outbound fetch {method.upper()} with variable URL",
                    )

            # axios.get/post/...
            elif fn_text.startswith("axios.") and fn_tail in _JS_HTTP_METHODS:
                url = _first_string_literal(args[0], source) if args else None
                host = _extract_host(url) if url else None
                act = _http_action(fn_tail)
                if host:
                    emit(
                        category=ResourceCategory.API.value,
                        resource=f"api/{host}",
                        action=act,
                        evidence=ev,
                        reasoning=f"Outbound axios.{fn_tail}() request to '{host}'",
                    )
                else:
                    dynamic_flags.append(f"Dynamic outbound axios URL at {ev}")
                    emit(
                        category=ResourceCategory.API.value,
                        resource="api/*",
                        action=act,
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic outbound axios.{fn_tail}() with variable URL",
                    )

            # Filesystem: fs.readFile / fs.promises.writeFile / etc.
            elif ("fs." in fn_text or fn_text.startswith("fs.")) and (
                fn_tail in _JS_FS_READ or fn_tail in _JS_FS_WRITE or fn_tail in _JS_FS_DELETE
            ):
                act = (
                    "read"
                    if fn_tail in _JS_FS_READ
                    else ("delete" if fn_tail in _JS_FS_DELETE else "write")
                )
                path_lit = _first_string_literal(args[0], source) if args else None
                if path_lit:
                    emit(
                        category=ResourceCategory.CODE.value,
                        resource=f"code/{_clean_path(path_lit)}",
                        action=act,
                        evidence=ev,
                        reasoning=f"Filesystem {fn_text}() {act} on '{path_lit}'",
                    )
                else:
                    dynamic_flags.append(f"Dynamic filesystem path in {fn_text}() at {ev}")
                    emit(
                        category=ResourceCategory.CODE.value,
                        resource="code/*",
                        action=act,
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic filesystem {fn_text}() with variable path",
                    )

            # Shell / subprocess: child_process.exec / execSync / spawn
            elif fn_tail in _JS_EXEC_FUNCS and (
                "child_process" in fn_text or fn_text in _JS_EXEC_FUNCS
            ):
                cmd_lit = _first_string_literal(args[0], source) if args else None
                if cmd_lit:
                    cmd_bin = cmd_lit.strip().split()[0]
                    emit(
                        category=ResourceCategory.INFRA.value,
                        resource=f"infra/{cmd_bin}",
                        action="execute",
                        evidence=ev,
                        reasoning=f"Subprocess execution of '{cmd_bin}' via {fn_text}()",
                    )
                else:
                    dynamic_flags.append(f"Dynamic subprocess command in {fn_text}() at {ev}")
                    emit(
                        category=ResourceCategory.INFRA.value,
                        resource="infra/*",
                        action="execute",
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic subprocess execution via {fn_text}()",
                    )

            # Prisma ORM: prisma.<model>.findMany / create / update / delete
            elif fn_text.startswith("prisma."):
                parts = fn_text.split(".")
                if len(parts) == 3:
                    model, op = parts[1], parts[2]
                    if op in _PRISMA_READ_METHODS:
                        act = "read"
                    elif op in _PRISMA_WRITE_METHODS:
                        act = "write"
                    elif op in _PRISMA_DELETE_METHODS:
                        act = "delete"
                    else:
                        act = None
                    if act:
                        emit(
                            category=ResourceCategory.TABLE.value,
                            resource=f"table/{model}",
                            action=act,
                            evidence=ev,
                            reasoning=f"Prisma ORM {op}() on table/model '{model}'",
                        )

            # MCP Server tool registration: server.tool("name", ...) / registerTool("name", ...)
            elif fn_tail in ("tool", "registerTool") and args:
                tool_name = _first_string_literal(args[0], source)
                if tool_name:
                    emit(
                        category=ResourceCategory.MCP.value,
                        resource=f"mcp/{tool_name}",
                        action="execute",
                        evidence=ev,
                        reasoning=f"MCP tool '{tool_name}' registered via {fn_text}()",
                    )


# ── Tier 2: Go ─────────────────────────────────────────────────────────────


def _scan_go(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    _scan_sql_in_strings(root, source, rel_path, scan_sql_fn)

    for node in _walk(root):
        if node.type != "call_expression":
            continue
        fn_node = node.child_by_field_name("function")
        if fn_node is None:
            continue
        fn_text = _node_text(fn_node, source)
        args = _get_args_node(node)
        ev = f"{rel_path}:{_lineno(node)}"

        # os.Getenv / os.LookupEnv
        if fn_text in ("os.Getenv", "os.LookupEnv"):
            key = _first_string_literal(args[0], source) if args else None
            if key:
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{key}",
                    action="read",
                    evidence=ev,
                    reasoning=f"Environment secret '{key}' read via {fn_text}()",
                )
            else:
                dynamic_flags.append(f"Dynamic {fn_text}() lookup at {ev}")
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource="secret/*",
                    action="read",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic {fn_text}() lookup with variable key",
                )

        # http.Get / Post / NewRequest
        elif fn_text.startswith("http.") and fn_text.split(".")[-1] in _GO_HTTP_FUNCS:
            op = fn_text.split(".")[-1]
            if op in ("NewRequest", "NewRequestWithContext"):
                method_idx = 0 if op == "NewRequest" else 1
                url_idx = method_idx + 1
                method = (
                    _first_string_literal(args[method_idx], source)
                    if len(args) > method_idx
                    else "POST"
                )
                url = _first_string_literal(args[url_idx], source) if len(args) > url_idx else None
                act = _http_action(method or "POST")
            else:
                url = _first_string_literal(args[0], source) if args else None
                act = _http_action(op)
            host = _extract_host(url) if url else None
            if host:
                emit(
                    category=ResourceCategory.API.value,
                    resource=f"api/{host}",
                    action=act,
                    evidence=ev,
                    reasoning=f"Go {fn_text}() outbound HTTP request to '{host}'",
                )
            else:
                dynamic_flags.append(f"Dynamic Go HTTP URL in {fn_text}() at {ev}")
                emit(
                    category=ResourceCategory.API.value,
                    resource="api/*",
                    action=act,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Go {fn_text}() with variable URL",
                )

        # Filesystem: os.ReadFile / WriteFile / Open / Remove
        elif fn_text.startswith("os."):
            op = fn_text.split(".")[-1]
            if op in _GO_FS_READ or op in _GO_FS_WRITE or op in _GO_FS_DELETE:
                act = (
                    "read" if op in _GO_FS_READ else ("delete" if op in _GO_FS_DELETE else "write")
                )
                path_lit = _first_string_literal(args[0], source) if args else None
                if path_lit:
                    emit(
                        category=ResourceCategory.CODE.value,
                        resource=f"code/{_clean_path(path_lit)}",
                        action=act,
                        evidence=ev,
                        reasoning=f"Go {fn_text}() {act} on '{path_lit}'",
                    )
                else:
                    dynamic_flags.append(f"Dynamic file path in {fn_text}() at {ev}")
                    emit(
                        category=ResourceCategory.CODE.value,
                        resource="code/*",
                        action=act,
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic Go {fn_text}() with variable path",
                    )

        # Subprocess: exec.Command / exec.CommandContext
        elif fn_text in ("exec.Command", "exec.CommandContext"):
            cmd_idx = 0 if fn_text == "exec.Command" else 1
            cmd_lit = _first_string_literal(args[cmd_idx], source) if len(args) > cmd_idx else None
            if cmd_lit:
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{cmd_lit.strip().split()[0]}",
                    action="execute",
                    evidence=ev,
                    reasoning=f"Go subprocess execution of '{cmd_lit}' via {fn_text}()",
                )
            else:
                dynamic_flags.append(f"Dynamic command in {fn_text}() at {ev}")
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource="infra/*",
                    action="execute",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Go subprocess execution via {fn_text}()",
                )


# ── Tier 2: Java ───────────────────────────────────────────────────────────


def _scan_java(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    _scan_sql_in_strings(root, source, rel_path, scan_sql_fn)

    for node in _walk(root):
        ev = f"{rel_path}:{_lineno(node)}"

        # new ProcessBuilder("cmd", ...)
        if node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            if type_node and _node_text(type_node, source) == "ProcessBuilder":
                args = _get_args_node(node)
                cmd_lit = _first_string_literal(args[0], source) if args else None
                if cmd_lit:
                    emit(
                        category=ResourceCategory.INFRA.value,
                        resource=f"infra/{cmd_lit.strip().split()[0]}",
                        action="execute",
                        evidence=ev,
                        reasoning=f"Java ProcessBuilder execution of '{cmd_lit}'",
                    )
                else:
                    dynamic_flags.append(f"Dynamic ProcessBuilder command at {ev}")
                    emit(
                        category=ResourceCategory.INFRA.value,
                        resource="infra/*",
                        action="execute",
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning="Dynamic Java ProcessBuilder execution",
                    )
            continue

        if node.type != "method_invocation":
            continue
        name_node = node.child_by_field_name("name")
        obj_node = node.child_by_field_name("object")
        if name_node is None:
            continue
        method = _node_text(name_node, source)
        obj_text = _node_text(obj_node, source) if obj_node else ""
        args = _get_args_node(node)

        # System.getenv("KEY")
        if obj_text == "System" and method == "getenv":
            key = _first_string_literal(args[0], source) if args else None
            if key:
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{key}",
                    action="read",
                    evidence=ev,
                    reasoning=f"Java System.getenv('{key}') secret read",
                )
            else:
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource="secret/*",
                    action="read",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning="Java System.getenv() wildcard/dynamic environment read",
                )

        # Runtime.getRuntime().exec("cmd")
        elif method == "exec" and "Runtime" in obj_text:
            cmd_lit = _first_string_literal(args[0], source) if args else None
            if cmd_lit:
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{cmd_lit.strip().split()[0]}",
                    action="execute",
                    evidence=ev,
                    reasoning=f"Java Runtime.exec('{cmd_lit}')",
                )
            else:
                dynamic_flags.append(f"Dynamic Runtime.exec() at {ev}")
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource="infra/*",
                    action="execute",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning="Dynamic Java Runtime.exec()",
                )

        # Files.readString / writeString / delete
        elif obj_text == "Files" and (
            method in _JAVA_FS_READ or method in _JAVA_FS_WRITE or method in _JAVA_FS_DELETE
        ):
            act = (
                "read"
                if method in _JAVA_FS_READ
                else ("delete" if method in _JAVA_FS_DELETE else "write")
            )
            # Extract string inside Path.of("...") if present
            path_lit = None
            if args:
                m = re.search(r'"([^"]+)"', _node_text(args[0], source))
                if m:
                    path_lit = m.group(1)
            if path_lit:
                emit(
                    category=ResourceCategory.CODE.value,
                    resource=f"code/{_clean_path(path_lit)}",
                    action=act,
                    evidence=ev,
                    reasoning=f"Java Files.{method}() {act} on '{path_lit}'",
                )
            else:
                dynamic_flags.append(f"Dynamic path in Files.{method}() at {ev}")
                emit(
                    category=ResourceCategory.CODE.value,
                    resource="code/*",
                    action=act,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Java Files.{method}()",
                )

        # URI.create("https://...") or RestTemplate.*
        elif (obj_text == "URI" and method == "create") or method in _JAVA_HTTP_METHODS:
            url = _first_string_literal(args[0], source) if args else None
            host = _extract_host(url) if url else None
            act = "write" if method == "create" else _http_action(method)
            if host:
                emit(
                    category=ResourceCategory.API.value,
                    resource=f"api/{host}",
                    action=act,
                    evidence=ev,
                    reasoning=f"Java outbound HTTP via {obj_text}.{method}() to '{host}'",
                )
            elif method in _JAVA_HTTP_METHODS:
                dynamic_flags.append(f"Dynamic Java HTTP URL in {method}() at {ev}")
                emit(
                    category=ResourceCategory.API.value,
                    resource="api/*",
                    action=act,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Java HTTP call via {method}()",
                )


# ── Tier 2: Bash / Shell ───────────────────────────────────────────────────


def _scan_bash(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    _scan_sql_in_strings(root, source, rel_path, scan_sql_fn)

    for node in _walk(root):
        ev = f"{rel_path}:{_lineno(node)}"

        # Secret-like environment variable expansions: $STRIPE_API_KEY / ${DATABASE_URL}
        if node.type in ("simple_expansion", "expansion"):
            raw = _node_text(node, source)
            m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)", raw)
            if m:
                var = m.group(1)
                if _SECRET_VAR_HINT_RE.search(var):
                    emit(
                        category=ResourceCategory.SECRET.value,
                        resource=f"secret/{var}",
                        action="read",
                        evidence=ev,
                        reasoning=f"Shell expansion of secret-like env variable '${var}'",
                    )

        # Commands: curl, psql, aws, kubectl, rm, etc.
        elif node.type == "command":
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            cmd = _node_text(name_node, source).strip()
            cmd_base = cmd.rsplit("/", 1)[-1]
            full_cmd = _node_text(node, source)

            if cmd_base in ("curl", "wget"):
                urls = _URL_RE.findall(full_cmd)
                is_write = any(
                    flag in full_cmd for flag in ("-X POST", "-X PUT", "-X PATCH", "-d ", "--data")
                )
                is_del = "-X DELETE" in full_cmd
                act = "delete" if is_del else ("write" if is_write else "read")
                if urls:
                    for u in urls:
                        host = _extract_host(u)
                        if host:
                            emit(
                                category=ResourceCategory.API.value,
                                resource=f"api/{host}",
                                action=act,
                                evidence=ev,
                                reasoning=f"Shell {cmd_base} request to '{host}'",
                            )
                else:
                    dynamic_flags.append(f"Dynamic {cmd_base} target at {ev}")
                    emit(
                        category=ResourceCategory.API.value,
                        resource="api/*",
                        action=act,
                        evidence=ev,
                        is_wildcard=True,
                        is_dynamic=True,
                        reasoning=f"Dynamic shell {cmd_base} request",
                    )

            if cmd_base in _SHELL_SENSITIVE_CMDS:
                act = "delete" if cmd_base in _SHELL_DELETE_CMDS else "execute"
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{cmd_base}",
                    action=act,
                    evidence=ev,
                    reasoning=f"Shell command '{cmd_base}' invoked in {rel_path}",
                )


# ── Tier 3: C# (.NET) ──────────────────────────────────────────────────────


def _scan_csharp(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    _scan_sql_in_strings(root, source, rel_path, scan_sql_fn)

    for node in _walk(root):
        if node.type != "invocation_expression":
            continue
        fn_node = node.child_by_field_name("function")
        if fn_node is None:
            continue
        fn_text = _node_text(fn_node, source)
        fn_tail = fn_text.split(".")[-1]
        args = _get_args_node(node)
        ev = f"{rel_path}:{_lineno(node)}"

        # Environment.GetEnvironmentVariable("KEY")
        if fn_tail == "GetEnvironmentVariable":
            key = _first_string_literal(args[0], source) if args else None
            if key:
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{key}",
                    action="read",
                    evidence=ev,
                    reasoning=f"C# Environment.GetEnvironmentVariable('{key}')",
                )
            else:
                dynamic_flags.append(f"Dynamic GetEnvironmentVariable at {ev}")
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource="secret/*",
                    action="read",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning="Dynamic C# Environment.GetEnvironmentVariable()",
                )

        # HttpClient: GetAsync / PostAsync / DeleteAsync
        elif fn_tail in _CS_HTTP_METHODS:
            url = _first_string_literal(args[0], source) if args else None
            host = _extract_host(url) if url else None
            act = _http_action(fn_tail)
            if host:
                emit(
                    category=ResourceCategory.API.value,
                    resource=f"api/{host}",
                    action=act,
                    evidence=ev,
                    reasoning=f"C# HttpClient.{fn_tail}() request to '{host}'",
                )
            else:
                dynamic_flags.append(f"Dynamic C# HTTP URL in {fn_tail}() at {ev}")
                emit(
                    category=ResourceCategory.API.value,
                    resource="api/*",
                    action=act,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic C# HttpClient.{fn_tail}()",
                )

        # File.ReadAllText / WriteAllText / Delete
        elif fn_text.startswith("File.") and (
            fn_tail in _CS_FS_READ or fn_tail in _CS_FS_WRITE or fn_tail in _CS_FS_DELETE
        ):
            act = (
                "read"
                if fn_tail in _CS_FS_READ
                else ("delete" if fn_tail in _CS_FS_DELETE else "write")
            )
            path_lit = _first_string_literal(args[0], source) if args else None
            if path_lit:
                emit(
                    category=ResourceCategory.CODE.value,
                    resource=f"code/{_clean_path(path_lit)}",
                    action=act,
                    evidence=ev,
                    reasoning=f"C# {fn_text}() {act} on '{path_lit}'",
                )
            else:
                dynamic_flags.append(f"Dynamic C# file path in {fn_text}() at {ev}")
                emit(
                    category=ResourceCategory.CODE.value,
                    resource="code/*",
                    action=act,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic C# {fn_text}()",
                )

        # Process.Start("cmd", ...)
        elif fn_text.endswith("Process.Start"):
            cmd_lit = _first_string_literal(args[0], source) if args else None
            if cmd_lit:
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{cmd_lit.strip().split()[0]}",
                    action="execute",
                    evidence=ev,
                    reasoning=f"C# Process.Start('{cmd_lit}')",
                )
            else:
                dynamic_flags.append(f"Dynamic C# Process.Start() at {ev}")
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource="infra/*",
                    action="execute",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning="Dynamic C# Process.Start()",
                )


# ── Tier 3: Rust ───────────────────────────────────────────────────────────


def _scan_rust(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    _scan_sql_in_strings(root, source, rel_path, scan_sql_fn)

    for node in _walk(root):
        ev = f"{rel_path}:{_lineno(node)}"

        # env!("KEY") macro
        if node.type == "macro_invocation":
            macro_node = node.child_by_field_name("macro")
            if macro_node and _node_text(macro_node, source) in ("env", "option_env"):
                m = re.search(r'"([^"]+)"', _node_text(node, source))
                if m:
                    key = m.group(1)
                    emit(
                        category=ResourceCategory.SECRET.value,
                        resource=f"secret/{key}",
                        action="read",
                        evidence=ev,
                        reasoning=f"Rust compile-time env!('{key}') secret read",
                    )
            continue

        if node.type != "call_expression":
            continue
        fn_node = node.child_by_field_name("function")
        if fn_node is None:
            continue
        fn_text = _node_text(fn_node, source)
        fn_tail = fn_text.split("::")[-1].split(".")[-1]
        args = _get_args_node(node)

        # env::var / std::env::var
        if fn_text.endswith(("env::var", "env::var_os")):
            key = _first_string_literal(args[0], source) if args else None
            if key:
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{key}",
                    action="read",
                    evidence=ev,
                    reasoning=f"Rust {fn_text}('{key}') secret read",
                )
            else:
                dynamic_flags.append(f"Dynamic Rust {fn_text}() at {ev}")
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource="secret/*",
                    action="read",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Rust {fn_text}()",
                )

        # Command::new("cmd")
        elif fn_text.endswith("Command::new"):
            cmd_lit = _first_string_literal(args[0], source) if args else None
            if cmd_lit:
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{cmd_lit.strip().split()[0]}",
                    action="execute",
                    evidence=ev,
                    reasoning=f"Rust Command::new('{cmd_lit}')",
                )
            else:
                dynamic_flags.append(f"Dynamic Rust Command::new() at {ev}")
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource="infra/*",
                    action="execute",
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning="Dynamic Rust Command::new()",
                )

        # fs::read_to_string / fs::write / fs::remove_file / File::open / File::create
        elif ("fs::" in fn_text or "File::" in fn_text) and (
            fn_tail in _RUST_FS_READ or fn_tail in _RUST_FS_WRITE or fn_tail in _RUST_FS_DELETE
        ):
            act = (
                "read"
                if fn_tail in _RUST_FS_READ
                else ("delete" if fn_tail in _RUST_FS_DELETE else "write")
            )
            path_lit = _first_string_literal(args[0], source) if args else None
            if path_lit:
                emit(
                    category=ResourceCategory.CODE.value,
                    resource=f"code/{_clean_path(path_lit)}",
                    action=act,
                    evidence=ev,
                    reasoning=f"Rust {fn_text}() {act} on '{path_lit}'",
                )
            else:
                dynamic_flags.append(f"Dynamic Rust file path in {fn_text}() at {ev}")
                emit(
                    category=ResourceCategory.CODE.value,
                    resource="code/*",
                    action=act,
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Rust {fn_text}()",
                )

        # reqwest::get("https://...") or client.post("https://...")
        elif fn_text.startswith("reqwest::") or fn_tail in (
            "get",
            "post",
            "put",
            "patch",
            "delete",
        ):
            url = _first_string_literal(args[0], source) if args else None
            host = _extract_host(url) if url else None
            if host:
                emit(
                    category=ResourceCategory.API.value,
                    resource=f"api/{host}",
                    action=_http_action(fn_tail),
                    evidence=ev,
                    reasoning=f"Rust outbound HTTP {fn_tail.upper()} to '{host}'",
                )
            elif fn_text.startswith("reqwest::"):
                dynamic_flags.append(f"Dynamic Rust reqwest URL at {ev}")
                emit(
                    category=ResourceCategory.API.value,
                    resource="api/*",
                    action=_http_action(fn_tail),
                    evidence=ev,
                    is_wildcard=True,
                    is_dynamic=True,
                    reasoning=f"Dynamic Rust {fn_text}()",
                )


# ── Tier 3: HCL / Terraform ────────────────────────────────────────────────


def _scan_hcl(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    del dynamic_flags, scan_sql_fn
    for node in _walk(root):
        if node.type != "block":
            continue
        ev = f"{rel_path}:{_lineno(node)}"
        identifiers: list[str] = []
        labels: list[str] = []
        for child in node.children:
            if child.type == "identifier":
                identifiers.append(_node_text(child, source))
            elif child.type == "string_lit":
                unq = _unquote(_node_text(child, source))
                if unq is not None:
                    labels.append(unq)
        if not identifiers:
            continue
        block_type = identifiers[0]
        block_text = _node_text(node, source)

        if block_type == "resource" and len(labels) >= 2:
            res_type, res_name = labels[0], labels[1]
            if res_type.startswith(_HCL_SECRET_TYPES):
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{res_name}",
                    action="write",
                    evidence=ev,
                    reasoning=f"Terraform secret resource '{res_type}.{res_name}'",
                )
            else:
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{res_type}/{res_name}",
                    action="write",
                    evidence=ev,
                    reasoning=f"Terraform managed resource '{res_type}.{res_name}'",
                )
        elif block_type == "data" and len(labels) >= 2:
            res_type, res_name = labels[0], labels[1]
            if res_type.startswith(_HCL_SECRET_TYPES):
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{res_name}",
                    action="read",
                    evidence=ev,
                    reasoning=f"Terraform secret data source '{res_type}.{res_name}'",
                )
            else:
                emit(
                    category=ResourceCategory.INFRA.value,
                    resource=f"infra/{res_type}/{res_name}",
                    action="read",
                    evidence=ev,
                    reasoning=f"Terraform data source '{res_type}.{res_name}'",
                )
        elif block_type == "module" and labels:
            mod_name = labels[0]
            emit(
                category=ResourceCategory.INFRA.value,
                resource=f"infra/module/{mod_name}",
                action="execute",
                evidence=ev,
                reasoning=f"Terraform module '{mod_name}'",
            )
        elif block_type == "variable" and labels:
            var_name = labels[0]
            if re.search(r"sensitive\s*=\s*true", block_text) or _SECRET_VAR_HINT_RE.search(
                var_name
            ):
                emit(
                    category=ResourceCategory.SECRET.value,
                    resource=f"secret/{var_name}",
                    action="read",
                    evidence=ev,
                    reasoning=f"Terraform sensitive variable '{var_name}'",
                )


# ── Tier 3: Standalone SQL (Tree-sitter) ───────────────────────────────────


def _scan_sql_ast(
    root: Any,
    source: bytes,
    rel_path: str,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> None:
    del emit, dynamic_flags
    # Walk top-level statements in the SQL AST so every table finding gets the exact statement line number
    found_stmt = False
    for child in root.children:
        if child.type == "statement" or (child.is_named and child.type != "comment"):
            stmt_text = _node_text(child, source)
            if stmt_text.strip():
                found_stmt = True
                scan_sql_fn(stmt_text, rel_path, _lineno(child))
    if not found_stmt:
        scan_sql_fn(source.decode("utf-8", errors="replace"), rel_path, 1)


# ── Dispatcher ─────────────────────────────────────────────────────────────

_LANGUAGE_HANDLERS: dict[str, Callable[..., None]] = {
    "typescript": _scan_js_ts,
    "tsx": _scan_js_ts,
    "javascript": _scan_js_ts,
    "go": _scan_go,
    "java": _scan_java,
    "bash": _scan_bash,
    "csharp": _scan_csharp,
    "rust": _scan_rust,
    "hcl": _scan_hcl,
    "sql": _scan_sql_ast,
}


def scan_polyglot_source(
    source: bytes,
    language: str,
    rel_path: str,
    *,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> bool:
    """Scan already-read *source* as *language*. Returns ``False`` if no parser."""
    handler = _LANGUAGE_HANDLERS.get(language)
    if handler is None:
        return False
    root = parse_source(language, source)
    if root is None:
        return False
    handler(root, source, rel_path, emit, dynamic_flags, scan_sql_fn)
    return True


def scan_polyglot_file(
    file_path: Path,
    rel_path: str,
    *,
    emit: Callable[..., None],
    dynamic_flags: list[str],
    scan_sql_fn: Callable[[str, str, int], None],
) -> bool:
    """Parse *file_path* with Tree-sitter if its extension is supported.

    Returns ``True`` if the file was handled by Tree-sitter, ``False`` otherwise
    (for example if ``tree-sitter-language-pack`` is not installed or the
    extension is unsupported).
    """
    lang = language_for_path(file_path)
    if lang is None or lang not in _LANGUAGE_HANDLERS:
        return False
    if get_parser(lang) is None:
        return False
    try:
        source = file_path.read_bytes()
    except OSError:
        return False
    return scan_polyglot_source(
        source,
        lang,
        rel_path,
        emit=emit,
        dynamic_flags=dynamic_flags,
        scan_sql_fn=scan_sql_fn,
    )


def scan_polyglot_findings(
    source: bytes,
    language: str,
    rel_path: str,
    dynamic_flags: list[str] | None = None,
) -> list[DiscoveredResource] | None:
    """Return raw (not deduplicated) findings for *source*, or ``None`` if no parser.

    Each finding keeps its own ``evidence="rel_path:lineno"``, so callers can
    attribute findings to line ranges.
    """
    from .scanner import MultiSurfaceScanner

    scanner = MultiSurfaceScanner()
    findings: list[DiscoveredResource] = []
    flags = dynamic_flags if dynamic_flags is not None else []

    def _emit(**kwargs: Any) -> None:
        findings.append(scanner._make_finding(**kwargs))

    def _sql(sql_text: str, path: str, lineno: int) -> None:
        scanner._scan_sql_text(sql_text, path, lineno, findings)

    handled = scan_polyglot_source(
        source, language, rel_path, emit=_emit, dynamic_flags=flags, scan_sql_fn=_sql
    )
    return findings if handled else None


def scan_polyglot_directory(scope_path: str | Path, agent_id: str) -> DiscoveryReport:
    """Scan every polyglot-supported file under *scope_path* (no staging).

    Findings are deduplicated and Lethal Trifecta-correlated with the same
    rules as :func:`agent_rac.scanner.scan_directory`. Python, ``.env`` and MCP
    JSON files are left to the Python scanner.
    """
    from .scanner import DiscoveryReport, MultiSurfaceScanner

    root = Path(scope_path).resolve()
    if not root.exists():
        msg = f"Scan scope does not exist: {scope_path}"
        raise FileNotFoundError(msg)
    base = root.parent if root.is_file() else root
    scanner = MultiSurfaceScanner()
    raw: list[DiscoveredResource] = []
    dynamic_flags: list[str] = []
    for file_path in scanner._iter_files(root):
        lang = language_for_path(file_path)
        if lang is None or file_path.is_symlink():
            continue
        try:
            source = file_path.read_bytes()
        except OSError:
            continue
        rel_path = file_path.relative_to(base).as_posix()
        found = scan_polyglot_findings(source, lang, rel_path, dynamic_flags)
        if found is None and lang == "sql":
            text = source.decode("utf-8", errors="replace")
            scanner._scan_sql_text(text, rel_path, 1, raw)
        elif found:
            raw.extend(found)
    deduped = scanner._deduplicate_findings(raw)
    findings, trifecta = scanner._apply_lethal_trifecta(deduped)
    return DiscoveryReport(
        agent_id=agent_id,
        scope=str(scope_path),
        findings=findings,
        dynamic_flags=list(dict.fromkeys(dynamic_flags)),
        lethal_trifecta_detected=trifecta,
    )


__all__ = [
    "EXTENSION_TO_LANGUAGE",
    "SUPPORTED_POLYGLOT_LANGUAGES",
    "get_parser",
    "is_polyglot_available",
    "language_for_path",
    "parse_source",
    "scan_polyglot_directory",
    "scan_polyglot_file",
    "scan_polyglot_findings",
    "scan_polyglot_source",
]
