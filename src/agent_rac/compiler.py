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

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .grants import GrantNode, _ensure_utc, _normalize_subject
from .vocabulary import VOCABULARY, ActionTier, normalize_action

_SAFE_SQL_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_$]*$")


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


def _default_pg_role(agent_id: str) -> str:
    slug = agent_id.removeprefix("agent:").strip().lower()
    clean = re.sub(r"[^a-z0-9_]", "_", slug).strip("_") or "agent"
    return f"rac_{clean}"


def _active_verified_grants(
    graph: Any,
    agent_id: str,
    *,
    at: datetime | None = None,
) -> list[GrantNode]:
    """Return active, signature- and revocation-verified grants for *agent_id*."""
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
    """Compile active approved ``table/*`` grants into least-privilege PostgreSQL DDL."""
    role = role_name or _default_pg_role(agent_id)
    q_role = _quote_pg_ident(role)
    q_schema = _quote_pg_ident(schema)
    grants = _active_verified_grants(graph, agent_id, at=at)

    table_privs: dict[str, set[str]] = {}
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
        tier = normalize_action(g.action)
        privs = table_privs.setdefault(table_name, set())
        if tier.rank >= ActionTier.READ.rank:
            privs.add("SELECT")
        if tier.rank >= ActionTier.WRITE.rank:
            privs.update({"INSERT", "UPDATE"})
        if tier.rank >= ActionTier.DELETE.rank:
            privs.add("DELETE")

    lines = [
        f"-- Compiled by Agent RAC for {agent_id} (default-deny PostgreSQL role)",
        f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN",
        f"  CREATE ROLE {q_role} NOLOGIN;",
        "END IF; END $$;",
        f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA {q_schema} FROM {q_role};",
        f"GRANT USAGE ON SCHEMA {q_schema} TO {q_role};",
    ]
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
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {q_schema}.\"audit_log\" FROM {q_role}; "
        "END IF; END $$;"
    )
    return "\n".join(lines) + "\n"


def compile_egress_allowlist(
    graph: Any,
    agent_id: str,
    *,
    at: datetime | None = None,
) -> dict[str, Any]:
    """Compile active approved ``api/*`` / ``http/*`` / ``endpoint/*`` grants into an egress allowlist."""
    grants = _active_verified_grants(graph, agent_id, at=at)
    host_methods: dict[str, set[str]] = {}
    for g in grants:
        cat = VOCABULARY.classify_resource(g.resource).name
        if cat != "api":
            continue
        res = g.resource.strip()
        if "*" in res:
            continue
        host = res.split("/", 1)[1].lower() if "/" in res else res.lower()
        if not host:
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


def compile_docker_mounts(
    graph: Any,
    agent_id: str,
    *,
    workspace_root: str | Path = ".",
    container_root: str = "/workspace",
    at: datetime | None = None,
) -> list[str]:
    """Compile active approved ``code/*`` grants into Docker ``--mount`` bind flags."""
    root = Path(workspace_root).resolve()
    c_root = container_root.rstrip("/")
    grants = _active_verified_grants(graph, agent_id, at=at)
    path_modes: dict[str, bool] = {}  # rel_path -> is_rw

    for g in grants:
        cat = VOCABULARY.classify_resource(g.resource).name
        if cat != "code":
            continue
        res = g.resource.strip()
        rel = res.split("/", 1)[1] if "/" in res else res
        rel = rel.rstrip("/*").lstrip("/")
        if not rel or ".." in rel.split("/"):
            continue
        tier = normalize_action(g.action)
        is_rw = tier.rank >= ActionTier.WRITE.rank
        path_modes[rel] = path_modes.get(rel, False) or is_rw

    mounts: list[str] = []
    for rel in sorted(path_modes):
        src = (root / rel).resolve()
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
    """Compile active approved grants for *agent_id* into the requested native *target*."""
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
