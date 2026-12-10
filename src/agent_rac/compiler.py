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
import ipaddress
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .grants import ExecutionMode, GrantNode, _ensure_utc, _normalize_subject
from .hierarchy import resource_sensitivity
from .vocabulary import VOCABULARY, ActionTier, SensitivityLevel, normalize_action

_SAFE_SQL_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_$]*$")
_SAFE_MOUNT_REL_RE = re.compile(r"^[a-zA-Z0-9_./-]+$")
_VALID_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BLOCKED_PG_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pg_toast"})
# A mount path segment: letters, digits, underscore, dot, hyphen; never all dots.
_MOUNT_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_ROLE_DIGEST_HEX_CHARS = 16


def _sanitize_sql_comment(text: str) -> str:
    """Strip newlines and control characters so SQL comment lines cannot be broken (C11)."""
    return "".join(ch for ch in text if ord(ch) >= 32 and ch not in ("\r", "\n"))[:128]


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


def _is_valid_egress_host(host: str) -> bool:
    """Validate an egress hostname strictly; reject userinfo, IPs, metadata, regex, trailing dots (C12)."""
    h = host.strip().lower()
    if not h or h.endswith(".") or "@" in h or "/" in h or ":" in h:
        return False
    if h in ("localhost", "localhost.localdomain") or h.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ip = ipaddress.ip_address(h)
        # Reject all private, loopback, link-local (169.254.169.254), multicast, reserved IPs
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        # Even public raw IPs are rejected in favor of explicit hostnames
        return False
    except ValueError:
        pass
    return len(h) <= 253 and bool(_VALID_HOSTNAME_RE.match(h))


def _active_verified_grants(
    graph: Any,
    agent_id: str,
    *,
    at: datetime | None = None,
) -> list[GrantNode]:
    """Return active, signature- and revocation-verified *standing* grants for *agent_id* (C1)."""
    t = _ensure_utc(at or datetime.now(UTC))
    norm_subj = _normalize_subject(agent_id)
    gs = graph.grant_store
    require_signed, trusted_keys, max_ttl = graph._resolve_signature_policy()
    revoked_map: dict[str, datetime | None] = {}
    store_id: str | None = None

    if require_signed:
        if not trusted_keys:
            return []
        store_id = graph.store_id
        srl_ok, revoked_map = gs._verified_revoked_grant_map(trusted_keys)
        if not srl_ok:
            return []

    out: list[GrantNode] = []
    for g in gs._hydrate_grants():
        if g.subject != norm_subj:
            continue
        # C1: Never compile require_human_approval grants into standing executor privileges
        if g.execution_mode != ExecutionMode.STANDING:
            continue
        if g.grant_id in revoked_map:
            rev_at = revoked_map[g.grant_id]
            if rev_at is None or t >= _ensure_utc(rev_at):
                continue
        if not g.is_active_at(t):
            continue
        if require_signed and not g.verify_signature(trusted_keys, store_id=store_id):
            continue
        if max_ttl is not None:
            if g.approved_effective_until is None or g.effective_from is None:
                continue
            dur = (_ensure_utc(g.approved_effective_until) - _ensure_utc(g.effective_from)).total_seconds()
            if dur > max_ttl:
                continue
        out.append(g)
    return out


def compile_postgres_grants(
    graph: Any,
    agent_id: str,
    *,
    role_name: str | None = None,
    schema: str = "public",
    at: datetime | None = None,
) -> str:
    """Compile active approved standing ``table/*`` grants into least-privilege PostgreSQL DDL."""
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

    table_privs: dict[str, set[str]] = {}
    schemas_used: set[str] = {schema}
    for g in grants:
        cat = VOCABULARY.classify_resource(g.resource).name
        if cat != "table":
            continue
        res = g.resource.strip()
        if "*" in res:
            continue  # Never compile wildcards into blanket GRANT ALL
        table_name = res.split("/", 1)[1] if "/" in res else res
        if not table_name or "auditlog" in re.sub(r"[^a-z0-9]", "", table_name.lower()):
            continue
        # C6/E2: strict parse; system schemas in ANY part and 3+ part names are denied
        parsed = _parse_pg_table_name(table_name)
        if parsed is None:
            continue
        if parsed[0] is not None:
            schemas_used.add(parsed[0])
        tier = normalize_action(g.action)
        privs = table_privs.setdefault(table_name, set())
        if tier.rank >= ActionTier.READ.rank:
            privs.add("SELECT")
        if tier.rank >= ActionTier.WRITE.rank:
            privs.update({"INSERT", "UPDATE"})
        if tier.rank >= ActionTier.DELETE.rank:
            privs.add("DELETE")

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
    ]
    for sc in sorted(schemas_used):
        lines.append(f"GRANT USAGE ON SCHEMA {_quote_pg_ident(sc)} TO {q_role};")
    for tbl in sorted(table_privs):
        q_tbl = _quote_pg_ident(tbl if "." in tbl else f"{schema}.{tbl}")
        ordered = [p for p in ("SELECT", "INSERT", "UPDATE", "DELETE") if p in table_privs[tbl]]
        if ordered:
            lines.append(f"GRANT {', '.join(ordered)} ON TABLE {q_tbl} TO {q_role};")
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
) -> dict[str, Any]:
    """Compile active approved standing ``api/*`` / ``http/*`` / ``endpoint/*`` grants into an egress allowlist."""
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
        if not _is_valid_egress_host(host):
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
    if not _SAFE_MOUNT_REL_RE.match(c_root) or "," in c_root:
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
