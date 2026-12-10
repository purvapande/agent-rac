"""Resource hierarchy engine (`perm:parent`), MCP tool modes, and sensitivity-guarded inheritance.

Materializes directed child -> parent containment edges (``urn:agent-rac/permission/parent``)
across all 10 canonical resource categories so SPARQL ``perm:parent*`` queries can evaluate
hierarchical inheritance while enforcing sensitivity-guarded boundaries:

- Granting a parent (e.g. ``read code/src``) inherits to standard descendants
  (``code/src/billing/invoice.py``), but NEVER silently crosses upward into a higher
  sensitivity tier (e.g. ``code/src/.env`` or ``table/orders.customer_ssn``) or into
  protected control-plane resources (``table/audit_log``, ``permissions/*``).
- ``secret/*`` resources never inherit from a root/parent by default.
- MCP server root grants respect ``perm:toolMode`` (e.g. ``read`` on ``mcp/github``
  covers ``read`` tools while denying ``write``/``delete`` tools).
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

import pyoxigraph

from .invariants import _BASE, GRAPH_IRI
from .iri import parent_iri
from .vocabulary import VOCABULARY, ActionTier, SensitivityLevel, normalize_action

if TYPE_CHECKING:
    from .grants import GrantNode

logger = logging.getLogger(__name__)

P_PARENT = parent_iri()
P_RESOURCE_KIND = f"{_BASE}/permission/resourceKind"
P_TOOL_MODE = f"{_BASE}/permission/toolMode"
P_RESOURCE_SENSITIVITY = f"{_BASE}/permission/sensitivity"
P_RESOURCE_KEY = f"{_BASE}/permission/resourceKey"

MAX_HIERARCHY_DEPTH = 32
MAX_RESOURCE_LENGTH = 512

_ASCII_TOOL_RE = re.compile(r"^[a-z0-9_.-]+$")

_SENSITIVE_LEAF_PATTERNS = (
    ".env",
    "api_key",
    "apikey",
    "secret",
    "credential",
    "password",
    "passwd",
    "private_key",
    "privatekey",
    "access_token",
    "auth_token",
    "token.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    "kubeconfig",
    "tfstate",
    "tfvars",
    "npmrc",
    "pypirc",
    "netrc",
    "pgpass",
    "htpasswd",
    "dockercfg",
    "ssn",
    "tax_id",
    "credit_card",
    "card_number",
    "cvv",
)

_SENSITIVE_DIR_SEGMENTS = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        "secrets",
        "secret",
        "env",
        "envs",
        "credentials",
        "creds",
        "private",
    }
)

_SENSITIVE_EXTENSIONS = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".kdbx",
        ".tfstate",
        ".tfvars",
        ".env",
        ".crt",
        ".cer",
        ".der",
        ".ppk",
    }
)

_SAFE_CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".scala",
        ".md",
        ".rst",
        ".txt",
        ".html",
        ".css",
        ".scss",
        ".sql",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".csv",
        ".sh",
        ".Makefile",
    }
)

_BENIGN_DOTFILES = frozenset({".gitignore", ".editorconfig", ".gitattributes"})

_DELETE_TOOL_HINTS = ("delete", "remove", "drop", "destroy", "purge", "unlink", "rm", "terminate")
_ADMIN_TOOL_HINTS = ("admin", "grant", "revoke", "manage_members", "rotate_key", "set_role", "iam")
_READ_WRITE_TOOL_HINTS = (
    "sql",
    "query_db",
    "run_query",
    "execute_query",
    "http_request",
    "git_op",
    "file_op",
    "shell",
    "exec",
    "eval",
    "run",
)
_WRITE_TOOL_HINTS = (
    "create",
    "write",
    "update",
    "edit",
    "insert",
    "post",
    "put",
    "patch",
    "send",
    "publish",
    "upload",
    "merge",
    "comment",
    "append",
    "mkdir",
    "deploy",
    "push",
    "move",
    "rename",
    "copy",
    "transfer",
    "charge",
    "pay",
    "refund",
    "modify",
    "set",
)
_SAFE_READ_TOOL_PREFIXES = (
    "get_",
    "list_",
    "read_",
    "fetch_",
    "search_",
    "find_",
    "describe_",
    "inspect_",
    "show_",
    "view_",
    "count_",
    "check_",
    "stat_",
    "status_",
    "lookup_",
    "query_",
)
_SAFE_READ_TOOL_EXACT = frozenset(
    {
        "get",
        "list",
        "read",
        "fetch",
        "search",
        "find",
        "describe",
        "inspect",
        "show",
        "view",
        "count",
        "check",
        "stat",
        "status",
        "ping",
        "health",
    }
)


def resource_key_to_node_iri(resource: str) -> str:
    """Convert a canonical resource key (e.g. ``code/src/app.py``) to its hierarchy node IRI."""
    cleaned = (resource or "").strip().strip("/")
    if not cleaned:
        msg = "resource must not be empty"
        raise ValueError(msg)
    if cleaned.startswith(f"{_BASE}/resource/"):
        return cleaned
    return f"{_BASE}/resource/{cleaned}"


def node_iri_to_resource_key(iri: str) -> str:
    prefix = f"{_BASE}/resource/"
    if iri.startswith(prefix):
        return iri.removeprefix(prefix)
    return iri


def classify_mcp_tool_mode(
    tool_name: str,
    *,
    annotations: dict[str, Any] | None = None,
) -> str:
    """Classify an MCP tool into ``read``, ``write``, ``read-write``, ``delete``, or ``admin``.

    Fails closed (C2): non-ASCII/homoglyph names and unrecognized tool names
    default to ``write``, never ``read``.
    """
    ann = annotations or {}
    if ann.get("destructiveHint") is True:
        return "delete"

    low = (tool_name or "").strip().lower()
    # C2: Reject non-ASCII homoglyphs (e.g., Cyrillic 'е' in dеlete_repo) by failing closed to write
    if not low or not _ASCII_TOOL_RE.match(low):
        return "write"

    if any(tok in low for tok in _ADMIN_TOOL_HINTS):
        return "admin"
    if any(tok in low for tok in _DELETE_TOOL_HINTS):
        return "delete"
    if any(tok in low for tok in _READ_WRITE_TOOL_HINTS):
        return "read-write"
    if any(tok in low for tok in _WRITE_TOOL_HINTS):
        return "write"
    if ann.get("readOnlyHint") is True:
        return "read"
    if low in _SAFE_READ_TOOL_EXACT or low.startswith(_SAFE_READ_TOOL_PREFIXES):
        return "read"
    # Fail closed: any unknown tool name defaults to write
    return "write"


def resource_sensitivity(resource: str) -> SensitivityLevel:
    """Derive the sensitivity tier of a specific resource node (C8: fail-closed for sensitive/unlisted files)."""
    low = (resource or "").strip().lower()
    alnum = re.sub(r"[^a-z0-9]", "", low)
    if (
        low == "*"
        or low == "permissions"
        or low.startswith("permissions/")
        or "auditlog" in alnum
    ):
        return SensitivityLevel.CONTROL_PLANE

    cat_spec = VOCABULARY.classify_resource(resource)
    base = cat_spec.default_sensitivity

    def _restrict() -> SensitivityLevel:
        return (
            SensitivityLevel.RESTRICTED
            if SensitivityLevel.RESTRICTED.rank > base.rank
            else base
        )

    if any(pat in low for pat in _SENSITIVE_LEAF_PATTERNS):
        return _restrict()

    # Check path segments & file names for code/doc resources
    if "/" in low:
        _, rest = low.split("/", 1)
        path_only = rest.split("::", 1)[0]
        segs = [s for s in path_only.split("/") if s]
        if any(s in _SENSITIVE_DIR_SEGMENTS for s in segs):
            return _restrict()
        if segs and cat_spec.name == "code":
            leaf = segs[-1]
            # Any dotfile (except benign repo config) is restricted
            if leaf.startswith(".") and leaf not in _BENIGN_DOTFILES:
                return _restrict()
            # Explicit sensitive extensions
            if any(leaf.endswith(ext) for ext in _SENSITIVE_EXTENSIONS):
                return _restrict()
            # Unlisted file extensions on code/* leaves fail closed as restricted
            if "." in leaf:
                ext = "." + leaf.rsplit(".", 1)[1]
                if ext not in _SAFE_CODE_EXTENSIONS:
                    return _restrict()

    return base


def is_protected_control_plane(resource: str) -> bool:
    """Return True if *resource* is protected by hard safety invariants (audit_log, permissions/*)."""
    low = (resource or "").strip().lower()
    alnum = re.sub(r"[^a-z0-9]", "", low)
    return (
        low == "permissions"
        or low.startswith("permissions/")
        or "auditlog" in alnum
    )


def derive_parent_chain(resource: str) -> list[tuple[str, str]]:
    """Return ordered ``[(resource_key, resource_kind), ...]`` from root -> leaf for *resource*."""
    raw = (resource or "").strip()
    if not raw or raw == "*" or len(raw) > MAX_RESOURCE_LENGTH:
        return []
    # C9: Reject path traversal segments
    if ".." in raw.split("/"):
        return []
    raw = raw.removesuffix("/*")
    if "/" not in raw:
        return [(raw, "resource")]

    prefix, ident = raw.split("/", 1)
    ident = ident.strip("/")
    if not ident:
        return [(prefix.lower(), "category")]

    cat = VOCABULARY.classify_resource(raw).name
    head = prefix.strip().lower()
    chain: list[tuple[str, str]] = []

    if cat == "code":
        # code/src/billing/invoice.py[::symbol]
        symbol: str | None = None
        path_part = ident
        if "::" in ident:
            path_part, symbol = ident.split("::", 1)
        segs = [s for s in path_part.split("/") if s]
        for idx in range(len(segs)):
            sub = "/".join(segs[: idx + 1])
            is_last = idx == len(segs) - 1
            kind = "file" if (is_last and ("." in segs[idx] or symbol)) else "directory"
            chain.append((f"{head}/{sub}", kind))
        if symbol:
            chain.append((f"{head}/{path_part}::{symbol}", "symbol"))
        return chain

    if cat == "table":
        # table/db.schema.table.column OR table/schema.table OR table/table
        parts = [p for p in ident.split(".") if p]
        if len(parts) == 1:
            chain.append((f"{head}/{parts[0]}", "table"))
        elif len(parts) == 2:
            chain.append((f"{head}/{parts[0]}", "schema"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}", "table"))
        elif len(parts) == 3:
            chain.append((f"{head}/{parts[0]}", "database"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}", "schema"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}.{parts[2]}", "table"))
        else:
            chain.append((f"{head}/{parts[0]}", "database"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}", "schema"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}.{parts[2]}", "table"))
            chain.append((f"{head}/{'.'.join(parts)}", "column"))
        return chain

    if cat == "mcp":
        # mcp/server/tool -> [(mcp/server, mcp_server), (mcp/server/tool, mcp_tool)]
        segs = [s for s in ident.split("/") if s]
        if len(segs) == 1:
            chain.append((f"{head}/{segs[0]}", "mcp_server"))
        else:
            chain.append((f"{head}/{segs[0]}", "mcp_server"))
            chain.append((f"{head}/{'/'.join(segs)}", "mcp_tool"))
        return chain

    if cat == "api":
        # api/host/v1/charges -> host -> service/version -> endpoint
        segs = [s for s in ident.split("/") if s]
        for idx in range(len(segs)):
            sub = "/".join(segs[: idx + 1])
            kind = "host" if idx == 0 else ("service" if idx < len(segs) - 1 else "endpoint")
            chain.append((f"{head}/{sub}", kind))
        return chain

    if cat in ("doc", "queue", "secret", "infra", "agent", "user"):
        kind_map = {
            "doc": ("corpus", "collection", "document"),
            "queue": ("broker", "namespace", "topic"),
            "secret": ("vault", "namespace", "secret_key"),
            "infra": ("environment", "host", "command"),
            "agent": ("org", "agent", "sub_agent"),
            "user": ("org", "team", "user"),
        }
        root_k, mid_k, leaf_k = kind_map[cat]
        segs = [s for s in ident.split("/") if s]
        for idx in range(len(segs)):
            sub = "/".join(segs[: idx + 1])
            if len(segs) == 1:
                kind = leaf_k
            elif idx == 0:
                kind = root_k
            elif idx == len(segs) - 1:
                kind = leaf_k
            else:
                kind = mid_k
            chain.append((f"{head}/{sub}", kind))
        return chain

    return [(raw, "resource")]


def materialize_resource_hierarchy(
    store: Any,
    resource: str,
    *,
    tool_mode: str | None = None,
    sensitivity: SensitivityLevel | str | None = None,
) -> list[tuple[str, str]]:
    """Persist ``perm:parent``, ``perm:resourceKind``, ``perm:toolMode``, and ``perm:sensitivity`` quads."""
    chain = derive_parent_chain(resource)[:MAX_HIERARCHY_DEPTH]
    if not chain:
        return []

    graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
    p_parent = pyoxigraph.NamedNode(P_PARENT)
    p_kind = pyoxigraph.NamedNode(P_RESOURCE_KIND)
    p_sens = pyoxigraph.NamedNode(P_RESOURCE_SENSITIVITY)
    p_key = pyoxigraph.NamedNode(P_RESOURCE_KEY)
    p_mode = pyoxigraph.NamedNode(P_TOOL_MODE)

    quads: list[pyoxigraph.Quad] = []
    for idx, (res_key, kind) in enumerate(chain):
        node = pyoxigraph.NamedNode(resource_key_to_node_iri(res_key))
        quads.append(pyoxigraph.Quad(node, p_kind, pyoxigraph.Literal(kind), graph_node))
        quads.append(pyoxigraph.Quad(node, p_key, pyoxigraph.Literal(res_key), graph_node))

        eff_sens = (
            (
                sensitivity.value
                if isinstance(sensitivity, SensitivityLevel)
                else SensitivityLevel(sensitivity.strip().lower()).value
            )
            if (idx == len(chain) - 1 and sensitivity is not None)
            else resource_sensitivity(res_key).value
        )
        quads.append(pyoxigraph.Quad(node, p_sens, pyoxigraph.Literal(eff_sens), graph_node))

        if idx > 0:
            parent_key = chain[idx - 1][0]
            parent_node = pyoxigraph.NamedNode(resource_key_to_node_iri(parent_key))
            quads.append(pyoxigraph.Quad(node, p_parent, parent_node, graph_node))

        if idx == len(chain) - 1 and kind == "mcp_tool":
            resolved_mode = tool_mode or classify_mcp_tool_mode(res_key.rsplit("/", 1)[-1])
            quads.append(pyoxigraph.Quad(node, p_mode, pyoxigraph.Literal(resolved_mode), graph_node))

    store.extend(quads)
    return chain


def ancestors_for_resource(store: Any, resource: str) -> list[str]:
    """Query Oxigraph via SPARQL ``perm:parent*`` for *resource* and all its materialized ancestors."""
    try:
        target_iri = resource_key_to_node_iri(resource)
    except ValueError:
        return []
    if any(ch.isspace() or ch in '<>"{}|^`\\' for ch in target_iri):
        return []

    q = f"""
    SELECT DISTINCT ?anc WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        <{target_iri}> <{P_PARENT}>* ?anc .
      }}
    }}
    """
    found: list[str] = []
    seen: set[str] = set()
    for row in store.query(q):
        term = row["anc"]
        if term is None:
            continue
        iri = str(term.value) if hasattr(term, "value") else str(term)
        key = node_iri_to_resource_key(iri)
        if key not in seen:
            seen.add(key)
            found.append(key)

    # Also include deterministic syntactic parents from derive_parent_chain
    # so inheritance works consistently even before explicit materialization
    for key, _ in reversed(derive_parent_chain(resource)):
        if key not in seen:
            seen.add(key)
            found.append(key)
    return found


def get_declared_tool_mode(store: Any, resource: str) -> str | None:
    """Look up explicitly materialized ``perm:toolMode`` for an MCP tool (returns None if undeclared, C2)."""
    cat = VOCABULARY.classify_resource(resource).name
    if cat != "mcp":
        return None
    parts = [p for p in resource.strip("/").split("/") if p]
    if len(parts) < 3:
        return None
    try:
        node_iri = resource_key_to_node_iri(resource)
        q = f"""
        SELECT ?mode WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{node_iri}> <{P_TOOL_MODE}> ?mode .
          }}
        }}
        """
        for row in store.query(q):
            term = row["mode"]
            if term is not None:
                return str(term.value) if hasattr(term, "value") else str(term)
    except Exception:
        logger.debug("Declared tool mode lookup failed for %r", resource, exc_info=True)
    return None


def get_tool_mode(store: Any, resource: str) -> str | None:
    """Look up materialized ``perm:toolMode`` for an MCP tool, falling back to fail-closed classification."""
    declared = get_declared_tool_mode(store, resource)
    if declared is not None:
        return declared
    cat = VOCABULARY.classify_resource(resource).name
    if cat != "mcp":
        return None
    parts = [p for p in resource.strip("/").split("/") if p]
    if len(parts) < 3:
        return None
    return classify_mcp_tool_mode(parts[-1])


def can_inherit_from_parent(
    parent_resource: str,
    child_resource: str,
    *,
    granted_action: str | ActionTier,
    child_tool_mode: str | None = None,
    tool_mode_declared: bool = True,
) -> tuple[bool, str | None]:
    """Check whether a grant on *parent_resource* may inherit down to *child_resource*.

    Implements **sensitivity-guarded inheritance** and fail-closed MCP tool-mode scoping (C2/C8/C9):
    1. Path traversal segments (``..``) are always denied.
    2. ``secret/*`` resources never inherit from a parent by default.
    3. Higher-sensitivity children (e.g. ``code/src/.env``, ``code/src/.ssh/id_rsa``,
       ``table/orders.customer_ssn``) are excluded from lower-sensitivity parent grants.
    4. Protected control-plane resources (``table/audit_log``, ``permissions/*``)
       never inherit write/delete/admin from a parent.
    5. For MCP server -> tool inheritance, ``propose`` never covers ``execute``; ``read``
       only covers tools explicitly declared with ``perm:toolMode = "read"`` in the graph.
    """
    p_clean = parent_resource.strip().removesuffix("/*")
    c_clean = child_resource.strip()
    if ".." in c_clean.split("/") or ".." in p_clean.split("/"):
        return False, "Path traversal segments ('..') are not allowed."
    if p_clean == c_clean:
        return True, None

    child_cat = VOCABULARY.classify_resource(c_clean).name
    if child_cat == "secret":
        return (
            False,
            "Secrets never inherit automatically. Approve individual secret keys explicitly.",
        )

    parent_sens = resource_sensitivity(p_clean)
    child_sens = resource_sensitivity(c_clean)
    if child_sens.rank > parent_sens.rank:
        return (
            False,
            (
                f"Not covered by parent grant on {p_clean}. Granting a parent never automatically "
                f"exposes {child_sens.value} items. Approve this item explicitly if needed."
            ),
        )

    tier = normalize_action(granted_action)
    if is_protected_control_plane(c_clean) and tier.rank >= ActionTier.WRITE.rank:
        return (
            False,
            (
                "Protected by safety invariants. Agents can never write or delete this resource, "
                "even when access is granted on the parent."
            ),
        )

    if child_cat == "mcp":
        is_explicit_wildcard = parent_resource.strip().endswith("/*")
        if tier == ActionTier.PROPOSE:
            return (
                False,
                f"Server-level 'propose' grant on {p_clean} does not grant MCP tool execution.",
            )
        if tier == ActionTier.READ:
            if not tool_mode_declared or child_tool_mode != "read":
                return (
                    False,
                    (
                        f"Server-level 'read' grant on {p_clean} only covers MCP tools explicitly "
                        "declared with perm:toolMode='read' in the graph."
                    ),
                )
            return True, None

        if child_tool_mode is not None:
            mode = child_tool_mode.strip().lower()
            if tier == ActionTier.EXECUTE:
                allowed_modes = (
                    {"read", "write", "read-write", "delete", "admin"}
                    if is_explicit_wildcard
                    else {"read", "write", "read-write", "delete"}
                )
            elif tier == ActionTier.WRITE:
                allowed_modes = {"read", "write", "read-write"}
            elif tier == ActionTier.DELETE:
                allowed_modes = {"read", "write", "read-write", "delete"}
            else:
                allowed_modes = {"read", "write", "read-write", "delete", "admin"}

            if mode not in allowed_modes:
                return (
                    False,
                    f"MCP tool mode is '{mode}', which exceeds server-level '{tier.value}' grant on {p_clean}.",
                )

    return True, None


def build_resource_tree(
    graph: Any,
    *,
    subject: str | None = None,
) -> list[dict[str, Any]]:
    """Build a hierarchical resource tree with inheritance & exclusion metadata for `rac ui`."""
    store = graph.store
    q = f"""
    SELECT ?res ?parent ?kind ?sens ?key ?mode WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?res <{P_RESOURCE_KEY}> ?key .
        OPTIONAL {{ ?res <{P_PARENT}> ?parent }}
        OPTIONAL {{ ?res <{P_RESOURCE_KIND}> ?kind }}
        OPTIONAL {{ ?res <{P_RESOURCE_SENSITIVITY}> ?sens }}
        OPTIONAL {{ ?res <{P_TOOL_MODE}> ?mode }}
      }}
    }}
    """
    nodes_by_key: dict[str, dict[str, Any]] = {}
    parent_of: dict[str, str] = {}

    def _s(row: Any, col: str) -> str:
        try:
            t = row[col]
            if t is None:
                return ""
            return str(t.value) if hasattr(t, "value") else str(t)
        except (KeyError, AttributeError):
            return ""

    for row in store.query(q):
        key = _s(row, "key")
        if not key:
            continue
        parent_iri_str = _s(row, "parent")
        if parent_iri_str:
            parent_of[key] = node_iri_to_resource_key(parent_iri_str)
        nodes_by_key.setdefault(
            key,
            {
                "resource": key,
                "label": key.rsplit("/", 1)[-1],
                "category": VOCABULARY.classify_resource(key).name,
                "kind": _s(row, "kind") or "resource",
                "sensitivity": _s(row, "sens") or resource_sensitivity(key).value,
                "tool_mode": _s(row, "mode") or None,
                "protected": is_protected_control_plane(key),
                "direct_grants": [],
                "inherited_from": None,
                "inherited_action": None,
                "inherited_until": None,
                "excluded_from_parent": False,
                "exclusion_reason": None,
                "excluded_descendants": [],
                "children": [],
            },
        )

    # Also ensure every grant's resource chain is represented in the tree
    all_grants = graph.list_grants(subject=subject) if subject else graph.list_grants()
    active_by_res: dict[str, list[GrantNode]] = {}
    for g in all_grants:
        chain = derive_parent_chain(g.resource)
        for idx, (rk, kind) in enumerate(chain):
            if rk not in nodes_by_key:
                nodes_by_key[rk] = {
                    "resource": rk,
                    "label": rk.rsplit("/", 1)[-1],
                    "category": VOCABULARY.classify_resource(rk).name,
                    "kind": kind,
                    "sensitivity": resource_sensitivity(rk).value,
                    "tool_mode": (
                        classify_mcp_tool_mode(rk.rsplit("/", 1)[-1]) if kind == "mcp_tool" else None
                    ),
                    "protected": is_protected_control_plane(rk),
                    "direct_grants": [],
                    "inherited_from": None,
                    "inherited_action": None,
                    "inherited_until": None,
                    "excluded_from_parent": False,
                    "exclusion_reason": None,
                    "excluded_descendants": [],
                    "children": [],
                }
            if idx > 0 and rk not in parent_of:
                parent_of[rk] = chain[idx - 1][0]
        target_key = g.resource.strip().rstrip("/*") if g.resource.endswith("/*") else g.resource.strip()
        if target_key in nodes_by_key:
            nodes_by_key[target_key]["direct_grants"].append(
                {
                    "grant_id": g.grant_id,
                    "subject": g.subject,
                    "action": g.action,
                    "status": g.status.value,
                    "execution_mode": g.execution_mode.value,
                    "effective_until": g.effective_until.isoformat() if g.effective_until else None,
                }
            )
            if g.status.value == "approved":
                active_by_res.setdefault(target_key, []).append(g)

    # Wire parent -> children links
    roots: list[dict[str, Any]] = []
    for key in sorted(nodes_by_key):
        node = nodes_by_key[key]
        pkey = parent_of.get(key)
        if pkey and pkey in nodes_by_key and pkey != key:
            nodes_by_key[pkey]["children"].append(node)
        else:
            roots.append(node)

    # Propagate inheritance & sensitivity-guarded exclusion metadata downward (C10: depth-capped)
    def _propagate(
        node: dict[str, Any],
        inherited_grant: tuple[str, str, str | None] | None,
        depth: int = 0,
    ) -> list[str]:
        if depth >= MAX_HIERARCHY_DEPTH:
            return []
        res = node["resource"]
        own_active = active_by_res.get(res, [])
        next_inherited = inherited_grant

        if own_active:
            best = max(own_active, key=lambda g: normalize_action(g.action).rank)
            until_str = best.effective_until.isoformat() if best.effective_until else "Indefinite"
            next_inherited = (res, best.action, until_str)
        elif inherited_grant is not None:
            parent_res, parent_act, parent_until = inherited_grant
            ok, reason = can_inherit_from_parent(
                parent_res,
                res,
                granted_action=parent_act,
                child_tool_mode=node.get("tool_mode"),
            )
            if ok:
                node["inherited_from"] = parent_res
                node["inherited_action"] = parent_act
                node["inherited_until"] = parent_until
            else:
                node["excluded_from_parent"] = True
                node["exclusion_reason"] = reason

        # Compute sensitive/protected descendants for root-grant preview callout (§5b)
        node_sens = SensitivityLevel(node["sensitivity"])
        excluded_desc: list[str] = []
        for child in node["children"]:
            child_sens = SensitivityLevel(child["sensitivity"])
            if (
                child["protected"]
                or child_sens.rank > node_sens.rank
                or child["category"] == "secret"
            ):
                excluded_desc.append(child["label"])
            excluded_desc.extend(_propagate(child, next_inherited, depth + 1))

        node["excluded_descendants"] = sorted(set(excluded_desc))
        return node["excluded_descendants"]

    for root in roots:
        _propagate(root, None, 0)

    return roots


__all__ = [
    "MAX_HIERARCHY_DEPTH",
    "MAX_RESOURCE_LENGTH",
    "P_PARENT",
    "P_RESOURCE_KEY",
    "P_RESOURCE_KIND",
    "P_RESOURCE_SENSITIVITY",
    "P_TOOL_MODE",
    "ancestors_for_resource",
    "build_resource_tree",
    "can_inherit_from_parent",
    "classify_mcp_tool_mode",
    "derive_parent_chain",
    "get_declared_tool_mode",
    "get_tool_mode",
    "is_protected_control_plane",
    "materialize_resource_hierarchy",
    "node_iri_to_resource_key",
    "resource_key_to_node_iri",
    "resource_sensitivity",
]
