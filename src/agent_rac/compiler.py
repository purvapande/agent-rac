"""Policy-to-Executor Compilers (`rac compile`) for Agent RAC.

Compiles active, verified ``approved`` Grant Nodes in Oxigraph into native
executor-enforced controls so the target system itself (PostgreSQL, outbound
egress proxy, Docker/container sandbox) enforces permissions with zero
parser-differential mismatch:

- ``compile_postgres_grants`` -> PostgreSQL least-privilege role DDL
- ``compile_egress_allowlist`` -> Outbound HTTP proxy allowlist JSON
- ``compile_docker_mounts`` -> Docker/OCI bind-mount specification
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .data_scope import DataScope, merge_columns
from .grants import ExecutionMode, GrantNode, _ensure_utc, _normalize_subject
from .hierarchy import is_permission_system_resource, resource_sensitivity
from .netsafety import is_public_egress_host
from .vocabulary import VOCABULARY, ActionTier, SensitivityLevel, normalize_action

# M-2: Disallow '$' so '$$' can never break out of PostgreSQL DO $$ ... $$ blocks.
_SAFE_SQL_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_SAFE_MOUNT_REL_RE = re.compile(r"^[a-zA-Z0-9_./-]+$")
_VALID_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BLOCKED_PG_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pg_toast"})
# A mount path segment: letters, digits, underscore, dot, hyphen; never all dots.
_MOUNT_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_ROLE_DIGEST_HEX_CHARS = 16


def _sanitize_sql_comment(text: str, *, limit: int = 128) -> str:
    """Strip newlines and control characters so SQL comment lines cannot be broken (C11)."""
    return "".join(ch for ch in text if ord(ch) >= 32 and ch not in ("\r", "\n"))[:limit]


def _quote_pg_ident(ident: str) -> str:
    parts = [p.strip() for p in ident.split(".") if p.strip()]
    if not parts:
        msg = f"Invalid SQL identifier: {ident!r}"
        raise ValueError(msg)
    quoted: list[str] = []
    for part in parts:
        if not _SAFE_SQL_IDENT_RE.match(part):
            msg = f"Unsafe SQL identifier for PostgreSQL DDL: {ident!r}"
            raise ValueError(msg)
        quoted.append(f'"{part}"')
    return ".".join(quoted)


def _is_blocked_pg_schema(schema_name: str) -> bool:
    low = schema_name.strip().strip("\"'`[]").strip().lower()
    return low in _BLOCKED_PG_SCHEMAS or low.startswith("pg_")


def _parse_pg_table_name(table_name: str) -> tuple[str | None, str] | None:
    """Strictly parse ``table`` or ``schema.table``; return None (deny) for anything else (E2).

    Rejects more than two dot-separated parts (``db.pg_catalog.pg_authid``), empty parts,
    quoted parts, non-identifier characters, and ANY part that names a system schema
    (pg_*, information_schema, pg_toast), compared case-insensitively.
    """
    if not table_name or table_name != table_name.strip():
        return None
    parts = table_name.split(".")
    if len(parts) > 2:
        return None
    for part in parts:
        if not part or any(_is_blocked_pg_schema(variant) for variant in (part, part.strip("\"'`[]"))):
            return None
        if not _SAFE_SQL_IDENT_RE.match(part):
            return None
    if len(parts) == 1:
        return None, parts[0]
    return parts[0], parts[1]


def _default_pg_role(agent_id: str) -> str:
    """Derive a collision-free PostgreSQL role name <= 63 bytes (C7)."""
    norm = _normalize_subject(agent_id)
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:_ROLE_DIGEST_HEX_CHARS]
    slug = norm.removeprefix("agent:").strip().lower()
    clean = re.sub(r"[^a-z0-9_]", "_", slug).strip("_") or "agent"
    # E10: 64-bit digest. Keep total <= 63 bytes: "rac_" (4) + clean (<=42) + "_" (1) + digest (16) = 63
    return f"rac_{clean[:42]}_{digest}"


def _is_valid_egress_host(host: str, *, resolve: bool = False) -> bool:
    """Validate an egress hostname strictly (C12, E9).

    Only canonical public DNS names are accepted. Rejected: userinfo, ports, trailing
    dots, IP literals in any encoding (``127.1``, ``0x7f.1``, ``2130706433``, ``[::1]``),
    internal suffixes (``.local``, ``.svc``, ``.home.arpa``, ...), single-label names,
    wildcard DNS services (``nip.io``, ``sslip.io``, ...). With *resolve*, every resolved
    address must be globally routable.
    """
    if not isinstance(host, str):
        return False
    return is_public_egress_host(host.strip().lower(), resolve=resolve)


def _active_verified_grants(
    graph: Any,
    agent_id: str,
    *,
    at: datetime | None = None,
) -> list[GrantNode]:
    """Return active, signature- and revocation-verified *standing* grants for *agent_id* (C1).

    Uses the same per-grant checks as the access decision (``grant_filter``). Any grant of
    the agent that fails its integrity check compiles nothing at all (fail closed, C13).
    """
    from .grant_filter import grant_refusal, resolve_grant_policy

    t = _ensure_utc(at or datetime.now(UTC))
    norm_subj = _normalize_subject(agent_id)
    policy = resolve_grant_policy(graph)
    if policy.stop is not None:
        return []

    out: list[GrantNode] = []
    for g in graph.grant_store._hydrate_grants():
        if g.subject != norm_subj and norm_subj not in (g.all_subjects or []):
            continue
        if g.tampered:
            return []
        if g.subject != norm_subj:
            continue
        # C1: Never compile require_human_approval grants into standing executor privileges
        if g.execution_mode != ExecutionMode.STANDING:
            continue
        # M-2: Never widen grants with runtime param_constraints or step_conditions into
        # unconstrained native executor rules.
        if getattr(g, "param_constraints", None) or getattr(g, "step_conditions", None):
            continue
        if grant_refusal(g, policy, t) is not None:
            continue
        out.append(g)
    return out


def _is_audit_table(table_name: str) -> bool:
    if is_permission_system_resource(f"table/{table_name}"):
        return True
    return "auditlog" in re.sub(r"[^a-z0-9]", "", table_name.lower())


_COMMANDS = ("SELECT", "INSERT", "UPDATE", "DELETE")


def _tier_commands(tier: ActionTier) -> tuple[str, ...]:
    """SQL commands an action tier allows on a table (same mapping as the privileges)."""
    cmds: list[str] = []
    if tier.rank >= ActionTier.READ.rank:
        cmds.append("SELECT")
    if tier.rank >= ActionTier.WRITE.rank:
        cmds += ["INSERT", "UPDATE"]
    if tier.rank >= ActionTier.DELETE.rank:
        cmds.append("DELETE")
    return tuple(cmds)


class _TableGrant:
    __slots__ = ("commands", "scope")

    def __init__(self, tier: ActionTier, scope: DataScope | None) -> None:
        self.commands = _tier_commands(tier)
        self.scope = scope



def compile_postgres_grants(
    graph: Any,
    agent_id: str,
    *,
    role_name: str | None = None,
    schema: str = "public",
    at: datetime | None = None,
) -> str:
    """Compile active approved standing ``table/*`` grants into least-privilege PostgreSQL DDL.

    The role gets column-level privileges: a grant that lists columns gives only those
    columns, a grant without a column list (or with all columns) gives the whole table.
    Several grants on one table and command give the union of their columns.
    """
    role = role_name or _default_pg_role(agent_id)
    if not _SAFE_SQL_IDENT_RE.match(role) or len(role) > 63:
        msg = f"Unsafe or overly long PostgreSQL role name: {role!r}"
        raise ValueError(msg)
    if _is_blocked_pg_schema(schema) or not _SAFE_SQL_IDENT_RE.match(schema):
        msg = f"Unsafe or system PostgreSQL schema: {schema!r}"
        raise ValueError(msg)

    q_role = _quote_pg_ident(role)
    q_schema = _quote_pg_ident(schema)
    grants = _active_verified_grants(graph, agent_id, at=at)

    by_table: dict[str, list[_TableGrant]] = {}
    parsed_tables: dict[str, tuple[str, str]] = {}
    for g in grants:
        cat = VOCABULARY.classify_resource(g.resource).name
        if cat != "table":
            continue
        res = g.resource.strip()
        if "*" in res:
            continue  # Never compile wildcards into blanket GRANT ALL
        table_name = res.split("/", 1)[1] if "/" in res else res
        if not table_name or _is_audit_table(table_name):
            continue
        # C6/E2: strict parse; system schemas in ANY part and 3+ part names are denied
        parsed = _parse_pg_table_name(table_name)
        if parsed is None:
            continue
        scope: DataScope | None = getattr(g, "data_scope", None)
        # One key per database table: "orders" and "public.orders" are the same table,
        # and unquoted SQL names fold to lower case.
        key = f"{parsed[0] or schema}.{parsed[1]}".lower()
        by_table.setdefault(key, []).append(_TableGrant(normalize_action(g.action), scope))
        parsed_tables[key] = ((parsed[0] or schema).lower(), parsed[1].lower())

    schemas_used: set[str] = {schema}
    grant_lines: list[str] = []
    for tbl in sorted(by_table):
        entries = by_table[tbl]
        tbl_schema, tbl_rel = parsed_tables[tbl]
        q_tbl = _quote_pg_ident(f"{tbl_schema}.{tbl_rel}")
        cover = {cmd: [e for e in entries if cmd in e.commands] for cmd in _COMMANDS}
        schemas_used.add(tbl_schema)

        table_level: list[str] = []
        col_parts: list[str] = []
        for cmd in ("SELECT", "INSERT", "UPDATE"):
            if not cover[cmd]:
                continue
            merged = merge_columns([e.scope for e in cover[cmd]])
            if merged is None or merged.all_columns or merged.columns is None:
                table_level.append(cmd)
            else:
                # Column scope: only the listed columns; any other column (incl. ones
                # added later) stays hidden.
                cols = ", ".join(_quote_pg_ident(c) for c in sorted(merged.columns))
                col_parts.append(f"{cmd} ({cols})")
        if cover["DELETE"]:
            table_level.append("DELETE")  # DELETE has no column form: always table-level
        if table_level:
            grant_lines.append(f"GRANT {', '.join(table_level)} ON TABLE {q_tbl} TO {q_role};")
        if col_parts:
            grant_lines.append(f"GRANT {', '.join(col_parts)} ON TABLE {q_tbl} TO {q_role};")

    safe_agent_comment = _sanitize_sql_comment(agent_id)
    lines = [
        "\\set ON_ERROR_STOP on",
        f"-- Compiled by Agent RAC for {safe_agent_comment} (default-deny PostgreSQL role)",
        f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN",
        f"  CREATE ROLE {q_role} NOLOGIN;",
        "END IF; END $$;",
        # C6/E7: Revoke across ALL non-system schemas. NOT LIKE 'pg_%' is wrong because
        # '_' is a wildcard (it would skip e.g. 'pgdata'), so compare the literal prefix.
        "DO $$ DECLARE s record; BEGIN",
        (
            "  FOR s IN SELECT nspname FROM pg_namespace "
            "WHERE left(nspname, 3) <> 'pg_' AND nspname <> 'information_schema' LOOP"
        ),
        f"    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM {q_role}', s.nspname);",
        f"    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM {q_role}', s.nspname);",
        f"    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA %I FROM {q_role}', s.nspname);",
        f"    EXECUTE format('REVOKE ALL PRIVILEGES ON SCHEMA %I FROM {q_role}', s.nspname);",
        "  END LOOP;",
        "END $$;",
        # E7: column-level grants are not removed by table-level REVOKE
        "DO $$ DECLARE c record; BEGIN",
        (
            "  FOR c IN SELECT n.nspname AS nsp, t.relname AS rel, a.attname AS col "
            "FROM pg_attribute a JOIN pg_class t ON t.oid = a.attrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL "
            "AND left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema' "
            "AND EXISTS (SELECT 1 FROM aclexplode(a.attacl) x JOIN pg_roles r ON r.oid = x.grantee "
            f"WHERE r.rolname = '{role}') LOOP"
        ),
        (
            f"    EXECUTE format('REVOKE ALL PRIVILEGES (%I) ON TABLE %I.%I FROM {q_role}', "
            "c.col, c.nsp, c.rel);"
        ),
        "  END LOOP;",
        "END $$;",
        # Policies left by earlier compiles for this role. left(..., 4) instead of
        # LIKE 'rac_%' because '_' is a LIKE wildcard.
        "DO $$ DECLARE p record; BEGIN",
        (
            "  FOR p IN SELECT schemaname, tablename, policyname FROM pg_policies "
            f"WHERE left(policyname, 4) = 'rac_' AND '{role}' = ANY(roles) LOOP"
        ),
        "    EXECUTE format('DROP POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);",
        "  END LOOP;",
        "END $$;",
    ]
    for sc in sorted(schemas_used):
        lines.append(f"GRANT USAGE ON SCHEMA {_quote_pg_ident(sc)} TO {q_role};")
    lines.extend(grant_lines)
    lines.append(
        f"-- Defense-in-depth: explicitly ensure {q_role} cannot mutate audit_log if present"
    )
    lines.append(
        f"DO $$ BEGIN IF to_regclass('{schema}.audit_log') IS NOT NULL THEN "
        f'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {q_schema}."audit_log" FROM {q_role}; '
        "END IF; END $$;"
    )
    return "\n".join(lines) + "\n"


def compile_egress_allowlist(
    graph: Any,
    agent_id: str,
    *,
    at: datetime | None = None,
    resolve: bool = False,
) -> dict[str, Any]:
    """Compile active approved standing ``api/*`` / ``http/*`` / ``endpoint/*`` grants into an egress allowlist.

    With ``resolve=True`` each host is resolved via DNS and dropped unless every resolved
    address is globally routable (off by default so compilation stays offline).
    """
    grants = _active_verified_grants(graph, agent_id, at=at)
    host_methods: dict[str, set[str]] = {}
    for g in grants:
        cat = VOCABULARY.classify_resource(g.resource).name
        if cat != "api":
            continue
        res = g.resource.strip()
        if "*" in res:
            continue
        raw_target = res.split("/", 1)[1].lower() if "/" in res else res.lower()
        host = raw_target.split("/", 1)[0]
        if not _is_valid_egress_host(host, resolve=resolve):
            continue
        tier = normalize_action(g.action)
        methods = host_methods.setdefault(host, set())
        if tier.rank >= ActionTier.READ.rank:
            methods.update({"GET", "HEAD", "OPTIONS"})
        if tier.rank >= ActionTier.WRITE.rank:
            methods.update({"POST", "PUT", "PATCH"})
        if tier.rank >= ActionTier.DELETE.rank:
            methods.add("DELETE")

    return {
        "agent_id": _normalize_subject(agent_id),
        "default_action": "deny",
        "allowed_hosts": [
            {"host": h, "methods": sorted(host_methods[h])}
            for h in sorted(host_methods)
        ],
    }


def _has_symlink_in_path(root: Path, rel: str) -> bool:
    """Return True if any component along root/rel is a symlink (C5)."""
    cur = root
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _parse_code_resource(resource: str) -> str | None:
    """Return the workspace-relative path for a strict ``code/<path>`` resource, else None (E6).

    Allowlist: exact lowercase ``code/`` category, then one or more non-empty segments of
    ``[A-Za-z0-9_.-]``, none consisting only of dots. A single trailing ``/*`` is accepted.
    Everything else (empty/'.'/'..' segments, backslashes, absolute paths, control chars,
    trailing slash, percent-encoding, other categories or no category) is denied.
    """
    if not isinstance(resource, str) or not resource.startswith("code/"):
        return None
    rel = resource[len("code/"):]
    rel = rel.removesuffix("/*")
    if not rel:
        return None
    segments = rel.split("/")
    for seg in segments:
        if not seg or set(seg) == {"."} or not _MOUNT_SEGMENT_RE.match(seg):
            return None
    return rel


def _refuse_if_sensitive(root: Path, rel: str) -> None:
    """Raise ValueError if mounting *rel* would expose a sensitive file or directory (E5)."""
    restricted = SensitivityLevel.RESTRICTED.rank
    hint = (
        "Mount sensitive material separately: use file-level mounts for the safe files, "
        "or an overlay/tmpfs that hides the sensitive paths."
    )
    if resource_sensitivity(f"code/{rel}").rank >= restricted:
        msg = f"Refusing to mount sensitive path 'code/{rel}'. {hint}"
        raise ValueError(msg)
    base = root / rel
    if not base.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        here = Path(dirpath).relative_to(root).as_posix()
        for name in (*dirnames, *filenames):
            entry = Path(dirpath) / name
            if entry.is_symlink():
                try:
                    target = entry.resolve()
                    target.relative_to(root)
                except (OSError, ValueError):
                    msg = f"Refusing to mount directory 'code/{rel}': nested symlink 'code/{here}/{name}' escapes workspace root."
                    raise ValueError(msg)
            if resource_sensitivity(f"code/{here}/{name}").rank >= restricted:
                msg = (
                    f"Refusing to mount directory 'code/{rel}': it contains sensitive path "
                    f"'code/{here}/{name}'. {hint}"
                )
                raise ValueError(msg)


def compile_docker_mounts(
    graph: Any,
    agent_id: str,
    *,
    workspace_root: str | Path = ".",
    container_root: str = "/workspace",
    at: datetime | None = None,
) -> list[str]:
    """Compile active approved standing ``code/*`` grants into safe Docker ``--mount`` bind flags."""
    root = Path(workspace_root).resolve()
    c_root = container_root.rstrip("/")
    if (
        not c_root.startswith("/")
        or not _SAFE_MOUNT_REL_RE.match(c_root)
        or "," in c_root
        or any(seg == ".." for seg in c_root.split("/"))
    ):
        msg = f"Unsafe container_root for Docker mounts: {container_root!r}"
        raise ValueError(msg)
    if not _SAFE_MOUNT_REL_RE.match(str(root)) or "," in str(root):
        msg = f"Unsafe workspace_root for Docker mounts: {workspace_root!r}"
        raise ValueError(msg)

    grants = _active_verified_grants(graph, agent_id, at=at)
    path_modes: dict[str, bool] = {}  # rel_path -> is_rw

    for g in grants:
        rel = _parse_code_resource(g.resource)
        if rel is None:
            continue
        tier = normalize_action(g.action)
        is_rw = tier.rank >= ActionTier.WRITE.rank
        path_modes[rel] = path_modes.get(rel, False) or is_rw

    mounts: list[str] = []
    for rel in sorted(path_modes):
        # C5: Reject symlinks anywhere along the path & enforce containment inside workspace_root
        if _has_symlink_in_path(root, rel):
            continue
        src = (root / rel).resolve()
        if not src.is_relative_to(root):
            continue
        _refuse_if_sensitive(root, rel)
        dst = f"{c_root}/{rel}"
        mode = "" if path_modes[rel] else ",readonly"
        mounts.append(f"--mount type=bind,source={src},target={dst}{mode}")
    return mounts


def compile_policy(
    graph: Any,
    agent_id: str,
    *,
    target: str,
    role_name: str | None = None,
    schema: str = "public",
    workspace_root: str | Path = ".",
    container_root: str = "/workspace",
    at: datetime | None = None,
) -> str:
    """Compile active approved standing grants for *agent_id* into the requested native *target*."""
    norm_target = target.strip().lower()
    if norm_target == "postgres":
        return compile_postgres_grants(
            graph,
            agent_id,
            role_name=role_name,
            schema=schema,
            at=at,
        )
    if norm_target == "egress":
        return json.dumps(compile_egress_allowlist(graph, agent_id, at=at), indent=2) + "\n"
    if norm_target == "docker-mounts":
        mounts = compile_docker_mounts(
            graph,
            agent_id,
            workspace_root=workspace_root,
            container_root=container_root,
            at=at,
        )
        return ("\n".join(mounts) + "\n") if mounts else ""
    msg = f"Unsupported compile target {target!r}; expected 'postgres', 'egress', or 'docker-mounts'"
    raise ValueError(msg)


__all__ = [
    "compile_docker_mounts",
    "compile_egress_allowlist",
    "compile_policy",
    "compile_postgres_grants",
]
