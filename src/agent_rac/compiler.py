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

from .data_scope import PERSON_SETTING, DataScope, RowScope
from .grants import ExecutionMode, GrantNode, _ensure_utc, _normalize_subject
from .hierarchy import resource_sensitivity
from .netsafety import is_public_egress_host
from .row_scope import row_rule_name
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


def _is_audit_table(table_name: str) -> bool:
    return "auditlog" in re.sub(r"[^a-z0-9]", "", table_name.lower())


def _sql_literal(value: str) -> str:
    """Single-quoted SQL text literal (quotes doubled; values are already validated)."""
    if any(ord(ch) < 32 or ch == "\\" for ch in value):
        msg = f"Unsafe SQL literal: {value!r}"
        raise ValueError(msg)
    return "'" + value.replace("'", "''") + "'"


# NULLIF: a transaction-local setting reverts to '' (not NULL) once it has been set in
# the session, so an unset person must compare as NULL to match no row.
_PERSON_EXPR = f"NULLIF(current_setting('{PERSON_SETTING}', true), '')"


class _Policy:
    """One compiled row rule (CREATE POLICY) for the agent's role."""

    __slots__ = ("command", "enables_rls", "expr", "name", "q_tbl", "role")

    def __init__(
        self, name: str, q_tbl: str, command: str, expr: str, role: str, *, enables_rls: bool
    ) -> None:
        self.name = name
        self.q_tbl = q_tbl
        self.command = command
        self.expr = expr
        self.role = role
        self.enables_rls = enables_rls

    def lines(self) -> list[str]:
        q_name = _quote_pg_ident(self.name)
        stmt = (
            f"CREATE POLICY {q_name} ON {self.q_tbl} AS PERMISSIVE FOR {self.command} "
            f"TO {self.role} USING ({self.expr})"
        )
        if self.command == "ALL":
            stmt += f" WITH CHECK ({self.expr})"
        return [f"DROP POLICY IF EXISTS {q_name} ON {self.q_tbl};", stmt + ";"]


def _policy_command(tier: ActionTier) -> str:
    return "ALL" if tier.rank >= ActionTier.WRITE.rank else "SELECT"


def _all_rows_policy(name: str, q_tbl: str, tier: ActionTier, q_role: str) -> _Policy:
    return _Policy(name, q_tbl, _policy_command(tier), "true", q_role, enables_rls=False)


def _row_scope_parts(
    scope: DataScope,
    q_tbl: str,
    schema: str,
    grant_id: str,
    tier: ActionTier,
    q_role: str,
) -> tuple[_Policy | None, tuple[str, list[str], str] | None, str | None] | None:
    """Compile one grant's row scope: (policy, link-table grant, note), or None to deny."""
    name = row_rule_name(grant_id, scope)
    command = _policy_command(tier)
    if scope.rows == RowScope.ALL:
        # Inert while row security is off; keeps all rows visible once anyone turns it on.
        return _all_rows_policy(name, q_tbl, tier, q_role), None, None
    if scope.rows == RowScope.FILTER:
        f = scope.filter
        if f is None:
            return None
        col = f"({_quote_pg_ident(f.column)})::text"
        if f.op == "in":
            expr = f"{col} IN ({', '.join(_sql_literal(v) for v in f.values())})"
        else:
            op = "=" if f.op == "=" else "<>"
            expr = f"{col} {op} {_sql_literal(f.values()[0])}"
        return _Policy(name, q_tbl, command, expr, q_role, enables_rls=True), None, None
    # Person scope.
    if scope.setup == "A":
        note = (
            f"-- {_sanitize_sql_comment(q_tbl)}: rows limited to the person by the "
            "database's own user rules (setup A); no rac row rule is created."
        )
        return None, None, note
    link = scope.link
    if link is None:
        return None  # cannot be approved; never compile it into an unlimited grant
    if link.column is not None:
        expr = f"({_quote_pg_ident(link.column)})::text = {_PERSON_EXPR}"
        return _Policy(name, q_tbl, command, expr, q_role, enables_rls=True), None, None
    link_name = link.table or ""
    parsed = _parse_pg_table_name(link_name)
    if parsed is None or _is_audit_table(link_name):
        return None
    link_schema = parsed[0] or schema
    q_link = _quote_pg_ident(f"{link_schema}.{parsed[1]}")
    row_col = link.table_row_column or ""
    person_col = link.table_person_column or ""
    expr = (
        f"EXISTS (SELECT 1 FROM {q_link} l WHERE l.{_quote_pg_ident(row_col)} = "
        f"{q_tbl}.{_quote_pg_ident(link.row_key)} AND "
        f"(l.{_quote_pg_ident(person_col)})::text = {_PERSON_EXPR})"
    )
    policy = _Policy(name, q_tbl, command, expr, q_role, enables_rls=True)
    return policy, (q_link, [row_col, person_col], link_schema), None


def _row_security_lines(
    policies: dict[str, list[_Policy]],
    rls_tables: set[str],
    link_col_grants: dict[str, set[str]],
    notes: dict[str, list[str]],
    schema: str,
    q_role: str,
) -> list[str]:
    out: list[str] = []
    for q_link in sorted(link_col_grants):
        cols = ", ".join(_quote_pg_ident(c) for c in sorted(link_col_grants[q_link]))
        out.append(
            f"-- Row rules read {q_link} with the rights of {q_role}: "
            "it may read only the two link columns."
        )
        out.append(f"GRANT SELECT ({cols}) ON TABLE {q_link} TO {q_role};")
    for tbl in sorted(set(policies) | set(notes)):
        q_tbl = _quote_pg_ident(tbl if "." in tbl else f"{schema}.{tbl}")
        out.extend(sorted(set(notes.get(tbl, []))))
        if tbl in rls_tables:
            out += [
                f"-- WARNING: enabling row security on {q_tbl} blocks every other",
                "-- non-owner role that has no policy on this table (it then sees no rows).",
                "-- Add policies for the app's own roles first. Row security is not forced.",
                f"-- If {PERSON_SETTING} is not set, the person is NULL: person rules match no row.",
                f"ALTER TABLE {q_tbl} ENABLE ROW LEVEL SECURITY;",
            ]
        seen: set[str] = set()
        for pol in sorted(policies.get(tbl, []), key=lambda p: p.name):
            if pol.name in seen:
                continue
            seen.add(pol.name)
            out.extend(pol.lines())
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
    # Row and column scope (data_scope.py): column-limited privileges per table,
    # row rules (policies) per table, and notes for setup A.
    col_privs: dict[str, dict[str, set[str]]] = {}
    rls_tables: set[str] = set()
    policies: dict[str, list[_Policy]] = {}
    whole_table_grants: dict[str, list[tuple[str, ActionTier]]] = {}
    link_col_grants: dict[str, set[str]] = {}
    notes: dict[str, list[str]] = {}
    schemas_used: set[str] = {schema}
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
        tier = normalize_action(g.action)
        scope: DataScope | None = getattr(g, "data_scope", None)
        q_tbl = _quote_pg_ident(table_name if "." in table_name else f"{schema}.{table_name}")
        if scope is not None:
            row = _row_scope_parts(scope, q_tbl, schema, getattr(g, "grant_id", ""), tier, q_role)
            if row is None:
                continue  # fail closed: a row scope that cannot be compiled grants nothing
            policy, link, note = row
            if link is not None:
                link_tbl, link_cols, link_schema = link
                link_col_grants.setdefault(link_tbl, set()).update(link_cols)
                schemas_used.add(link_schema)
            if note:
                notes.setdefault(table_name, []).append(note)
            if policy is not None:
                policies.setdefault(table_name, []).append(policy)
                if policy.enables_rls:
                    rls_tables.add(table_name)
        else:
            whole_table_grants.setdefault(table_name, []).append((getattr(g, "grant_id", ""), tier))
        if parsed[0] is not None:
            schemas_used.add(parsed[0])
        privs = table_privs.setdefault(table_name, set())
        wanted: set[str] = set()
        if tier.rank >= ActionTier.READ.rank:
            wanted.add("SELECT")
        if tier.rank >= ActionTier.WRITE.rank:
            wanted.update({"INSERT", "UPDATE"})
        if tier.rank >= ActionTier.DELETE.rank:
            privs.add("DELETE")  # DELETE has no column form: always table-level
            wanted.discard("DELETE")
        if scope is not None and scope.columns is not None:
            cols = col_privs.setdefault(table_name, {})
            for priv in wanted:
                cols.setdefault(priv, set()).update(scope.columns)
        else:
            privs.update(wanted)

    # A whole-table grant on a table that gets row rules still sees every row.
    for tbl in sorted(rls_tables):
        for gid, tier in whole_table_grants.get(tbl, []):
            q_tbl = _quote_pg_ident(tbl if "." in tbl else f"{schema}.{tbl}")
            policies.setdefault(tbl, []).append(
                _all_rows_policy(row_rule_name(gid, DataScope(all_columns=True)), q_tbl, tier, q_role)
            )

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
    current_names = sorted({p.name for ps in policies.values() for p in ps})
    keep = (
        " AND policyname <> ALL (ARRAY[" + ", ".join(_sql_literal(n) for n in current_names) + "]::name[])"
        if current_names
        else ""
    )
    lines += [
        # Row rules from earlier compiles for this role whose grant is gone or changed.
        # left(..., 4) instead of LIKE 'rac_%' because '_' is a LIKE wildcard.
        "DO $$ DECLARE p record; BEGIN",
        (
            "  FOR p IN SELECT schemaname, tablename, policyname FROM pg_policies "
            f"WHERE left(policyname, 4) = 'rac_' AND '{role}' = ANY(roles){keep} LOOP"
        ),
        "    EXECUTE format('DROP POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);",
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
        # Column scope: only the listed columns; any other column (incl. ones added
        # later) stays hidden. A whole-table grant of the same privilege wins.
        col_parts = [
            f"{p} ({', '.join(_quote_pg_ident(c) for c in sorted(col_privs[tbl][p]))})"
            for p in ("SELECT", "INSERT", "UPDATE")
            if p in col_privs.get(tbl, {}) and p not in table_privs[tbl]
        ]
        if col_parts:
            lines.append(f"GRANT {', '.join(col_parts)} ON TABLE {q_tbl} TO {q_role};")
    lines.extend(_row_security_lines(policies, rls_tables, link_col_grants, notes, schema, q_role))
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
