"""Request check for column scope.

A table permission can list the only columns an agent may use. For one SQL query, the
check first runs the ordinary table check (``explain_access``) for every table the query
touches, then reads the column scope from the grants that allowed each table and refuses
the query when it names a column the permission does not list. Anything that would
return or compare unlisted columns without naming them (``*``, a whole-row reference,
``NATURAL JOIN``, ``ON CONFLICT ON CONSTRAINT``, an ``INSERT`` without a column list) is
refused too.

Which rows an agent sees is decided by the database login it uses. ``ScopedSession``
wraps a DB-API connection (for example psycopg) and runs one query per transaction:
column check, admin-login check, query, commit.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .data_scope import (
    COLUMN_NOT_ALLOWED,
    PRIVILEGED_CONNECTION,
    DataScope,
    canonical_table,
    merge_columns,
    table_names,
)
from .decision_log import new_decision_id

logger = logging.getLogger(__name__)

SQL_NOT_UNDERSTOOD = "SQL_NOT_UNDERSTOOD"
ADMIN_LOGIN_MESSAGE = "Admin login sees all rows."


class ScopeRefusedError(PermissionError):
    """A request was refused by the column scope check or the admin-login check."""

    def __init__(self, code: str, message: str, decision_id: str) -> None:
        super().__init__(f"{message} (decision {decision_id})")
        self.code = code
        self.decision_id = decision_id


class TableScope(BaseModel):
    """The column scope that applies to one table in a request."""

    model_config = ConfigDict(frozen=True)

    table: str
    grant_id: str | None
    # The combined column scope of every matched grant; None when the whole table applies.
    scope: DataScope | None
    action: str = "read"
    grant_ids: list[str] = Field(default_factory=list)
    # Each matched grant's own scope; None entries mean the whole table.
    scopes: list[DataScope | None] = Field(default_factory=list)
    columns: list[str] | None = None  # None = every column

    @property
    def scoped(self) -> bool:
        """True when a matched grant carries a column scope."""
        return any(s is not None for s in self.scopes)


class ScopeDecision(BaseModel):
    allowed: bool
    code: str | None = None
    message: str | None = None
    decision_id: str
    tables: list[TableScope] = Field(default_factory=list)


# ── SQL columns ────────────────────────────────────────────────────────────


class SqlColumns(BaseModel):
    """Tables a statement touches and the column references it makes."""

    tables: dict[str, set[str]]  # table name -> names it is known by (name, alias)
    refs: list[tuple[str | None, str]]  # (qualifier or None, column or '*')
    targets: dict[str, list[str] | None]  # written table -> columns (None = all columns)
    # Names of subqueries, functions and joins in FROM (and ON CONFLICT's "excluded"):
    # qualifiers that are not tables.
    other_names: set[str] = set()
    # Constructs that use columns without naming them (NATURAL JOIN, ON CONSTRAINT).
    implicit: list[str] = []


_NAMED_FROM_ITEMS = ("RangeSubselect", "RangeFunction", "RangeTableFunc")


def sql_columns(raw: str) -> SqlColumns:
    """Parse *raw* with PostgreSQL's parser and list tables and column references.

    Fails closed (``ValueError``) on anything ``guard.parse_sql_resources`` refuses.
    """
    import json as _json

    from .guard import _pg_parser, _prepare_sql, parse_sql_resources

    parse_sql_resources(raw)  # same safety rules as the table check
    sql, _ = _prepare_sql(raw)
    tree = _json.loads(_pg_parser.parse_sql_json(sql))

    tables: dict[str, set[str]] = {}
    refs: list[tuple[str | None, str]] = []
    targets: dict[str, list[str] | None] = {}
    other_names: set[str] = {"excluded"}
    implicit: list[str] = []

    def rv_name(rv: dict[str, Any]) -> str:
        if isinstance(rv.get("catalogname"), str) and rv.get("catalogname"):
            implicit.append("three-part catalog-qualified table names are not permitted under column scope")
        parts = [rv.get("schemaname"), rv.get("relname")]
        return ".".join(p.lower() for p in parts if isinstance(p, str) and p)

    def merge_target(name: str, cols: list[str] | None) -> None:
        if name not in targets:
            targets[name] = None if cols is None else list(dict.fromkeys(cols))
            return
        if targets[name] is None or cols is None:
            targets[name] = None
            return
        targets[name] = list(dict.fromkeys([*targets[name], *cols]))

    def add_rv(rv: dict[str, Any]) -> str:
        name = rv_name(rv)
        known = tables.setdefault(name, set())
        known.add(name)
        known.add(str(rv.get("relname", "")).lower())
        alias = rv.get("alias")
        if isinstance(alias, dict) and alias.get("aliasname"):
            known.add(str(alias["aliasname"]).lower())
            if alias.get("colnames"):
                # ``FROM orders AS o(a, id)`` gives a hidden column an allowed name.
                implicit.append("a table alias that renames columns is not permitted")
        return name

    def column_ref(node: dict[str, Any]) -> None:
        parts: list[str] = []
        for f in node.get("fields", []):
            if "A_Star" in f:
                parts.append("*")
            else:
                parts.append(str(f.get("String", {}).get("sval", "")).lower())
        if not parts:
            return
        col = parts[-1]
        qual = ".".join(parts[:-1]) or None
        refs.append((qual, col))

    def walk(node: Any) -> None:
        if isinstance(node, list):
            for n in node:
                walk(n)
            return
        if not isinstance(node, dict):
            return
        for key, val in node.items():
            if key == "RangeVar" and isinstance(val, dict):
                add_rv(val)
                walk({k: v for k, v in val.items() if k not in ("relname", "schemaname")})
            elif key == "ColumnRef" and isinstance(val, dict):
                column_ref(val)
            elif key in _NAMED_FROM_ITEMS and isinstance(val, dict):
                alias = val.get("alias")
                if isinstance(alias, dict) and alias.get("aliasname"):
                    other_names.add(str(alias["aliasname"]).lower())
                walk(val)
            elif key == "JoinExpr" and isinstance(val, dict):
                alias = val.get("alias")
                if isinstance(alias, dict) and alias.get("aliasname"):
                    implicit.append("an aliased JOIN exposes joined table columns under an alias")
                if val.get("isNatural"):
                    implicit.append("a NATURAL JOIN compares every column the tables share")
                # JOIN ... USING (col) compares that column of both sides.
                for item in val.get("usingClause") or []:
                    refs.append((None, str(item.get("String", {}).get("sval", "")).lower()))
                walk(val)
            elif key == "AlterTableStmt" and isinstance(val, dict):
                implicit.append("ALTER TABLE is not permitted under a column-scoped grant")
                walk(val)
            elif key == "IndexElem" and isinstance(val, dict):
                # ON CONFLICT (col): the conflict test reads that column.
                if val.get("name"):
                    refs.append((None, str(val["name"]).lower()))
                walk(val)
            elif key == "infer" and isinstance(val, dict):
                if val.get("conname"):
                    implicit.append("ON CONFLICT ON CONSTRAINT tests the constraint's columns")
                walk(val)
            elif key in ("InsertStmt", "UpdateStmt") and isinstance(val, dict):
                rel = val.get("relation")
                if isinstance(rel, dict):
                    name = add_rv(rel)
                    if key == "InsertStmt":
                        cols = val.get("cols")
                        names = [
                            str(c.get("ResTarget", {}).get("name", "")).lower() for c in cols or []
                        ]
                        # INSERT ... ON CONFLICT DO UPDATE SET col = ... writes those too.
                        occ = val.get("onConflictClause") or {}
                        upd = [
                            str(t.get("ResTarget", {}).get("name", "")).lower()
                            for t in occ.get("targetList") or []
                        ]
                        merge_target(name, (names + upd) if names else None)
                    else:
                        names = [
                            str(t.get("ResTarget", {}).get("name", "")).lower()
                            for t in val.get("targetList") or []
                        ]
                        merge_target(name, names)
                walk({k: v for k, v in val.items() if k != "relation"})
            else:
                walk(val)

    walk(tree.get("stmts"))
    return SqlColumns(
        tables=tables, refs=refs, targets=targets, other_names=other_names, implicit=implicit
    )


def _column_problem(cols: SqlColumns, table: str, columns: list[str] | None) -> str | None:
    """Return a reason when the statement uses a column the permission does not list."""
    if columns is None:
        return None
    allowed = set(columns)
    names = cols.tables.get(table, {table})
    every_name = set().union(*cols.tables.values()) if cols.tables else set()
    known = every_name | cols.other_names
    if cols.implicit:
        return f"{cols.implicit[0]}, including columns of {table} the permission does not list"
    for qual, col in cols.refs:
        # "public.orders.ssn" and "db.public.orders.ssn" name the same column as
        # "orders.ssn": compare the qualifier's trailing parts with the table's names.
        q_parts = qual.split(".") if qual else []
        tails = {".".join(q_parts[i:]) for i in range(len(q_parts))}
        # "orders", "public.orders" and "(public.orders).*" name the whole row: the
        # table's name where a column belongs, behind nothing or a schema qualifier.
        # Only a real table name counts as a qualifier here: a subquery named "public"
        # must not turn public.orders into a column reference.
        if col in names and (qual is None or not (tails & every_name)):
            return f"a whole-row reference to {table} would return hidden columns"
        mine = qual is None or bool(tails & names)
        if not mine and not (tails & known):
            return f"the qualified reference {qual}.{col} could not be matched to a table"
        if not mine:
            continue
        if col == "*":
            return f"'*' would return columns of {table} the permission does not list"
        if col not in allowed:
            # Unqualified names are checked against every scoped table (fails closed).
            return f"column {col!r} of {table} is not listed in the permission"
    if table in cols.targets:
        written = cols.targets[table]
        if written is None:
            return f"an INSERT into {table} without a column list writes every column"
        for col in written:
            if col not in allowed:
                return f"column {col!r} of {table} is not listed in the permission"
    return None


# ── Grant lookup ───────────────────────────────────────────────────────────


ACCESS_DENIED = "ACCESS_DENIED"
APPROVAL_REQUIRED = "APPROVAL_REQUIRED"


def _table_scope(graph: Any, table: str, action: str, records: list[Any]) -> TableScope:
    """The column scope for *table* from the grants the table decisions *records* matched.

    The scope is read from the same evaluations that allowed the table (one per
    spelling of its name), never from a second search, so both checks always agree on
    which grants count (grant_filter). Several grants allow the union of their columns.
    """
    from .grants import ExecutionMode

    matched: list[str] = []
    for record in records:
        subjects = getattr(record, "subjects", None) or []
        # The agent's own grants define the scope.
        matched += subjects[0].matched_grants if subjects else list(record.matched_grants or [])
    grants = []
    for gid in dict.fromkeys(matched):
        g = graph.grant_store.get_grant(gid)
        if g is not None and g.execution_mode == ExecutionMode.STANDING:
            grants.append(g)
    if not grants:
        return TableScope(table=table, grant_id=None, scope=None, action=action)
    scopes = [g.data_scope for g in grants]
    merged = merge_columns(scopes)
    return TableScope(
        table=table,
        grant_id=grants[0].grant_id,
        scope=merged,
        action=action,
        grant_ids=[g.grant_id for g in grants],
        scopes=scopes,
        columns=list(merged.columns) if merged is not None and merged.columns else None,
    )


# ── The check ──────────────────────────────────────────────────────────────


def check_scoped_request(
    graph: Any,
    agent_id: str,
    sql: str,
    *,
    at: datetime | None = None,
    table_check: bool = True,
    schema: str = "public",
) -> ScopeDecision:
    """Check one SQL request against column scopes; log and return the decision.

    Runs the ordinary table check (``explain_access``) for every table first and takes
    the scope from the grants it matched: ``ACCESS_DENIED`` / ``APPROVAL_REQUIRED`` when a
    table is not allowed (skipped with *table_check* False, for callers that check the
    tables themselves and only want the scope), then ``COLUMN_NOT_ALLOWED``.
    (``PRIVILEGED_CONNECTION`` needs the database and is checked by ``ScopedSession``.)

    ``orders`` and ``<schema>.orders`` name one table: grants on either spelling are
    combined for the scope (the table check itself is not widened).
    """
    from .guard import parse_sql_resources

    t = at or datetime.now(UTC)
    decision_id = new_decision_id()

    def done(
        allowed: bool, code: str | None, message: str | None, tables: list[TableScope]
    ) -> ScopeDecision:
        dec = ScopeDecision(
            allowed=allowed,
            code=code,
            message=message,
            decision_id=decision_id,
            tables=tables,
        )
        # Log every refusal, and every allow that a column scope applied to.
        if not allowed or any(ts.scoped for ts in tables):
            _log_decision(graph, agent_id, dec, t)
        return dec

    try:
        pairs = parse_sql_resources(sql)
        cols = sql_columns(sql)
    except ValueError as exc:
        return done(False, SQL_NOT_UNDERSTOOD, f"The query could not be checked: {exc}", [])

    tables: list[TableScope] = []
    for action, res in dict.fromkeys(pairs):
        name = res.removeprefix("table/")
        record = graph.explain_access(agent_id, action, res, at=t)
        if table_check and record.decision != "allow":
            code = APPROVAL_REQUIRED if record.decision == "approval_required" else ACCESS_DENIED
            return done(
                False,
                code,
                f"{action} on {res} is not allowed (decision {record.decision_id})",
                tables,
            )
        records = [record]
        for alias in table_names(name, schema):
            if alias != name:
                other = graph.explain_access(agent_id, action, f"table/{alias}", at=t)
                if other.decision == "allow":
                    records.append(other)
        tables.append(_table_scope(graph, name, action, records))

    for ts in tables:
        if not ts.scoped:
            continue
        problem = _column_problem(cols, ts.table, ts.columns)
        if problem:
            return done(False, COLUMN_NOT_ALLOWED, f"Refused: {problem}.", tables)

    return done(True, None, None, tables)


def _log_decision(graph: Any, agent_id: str, dec: ScopeDecision, at: datetime) -> None:
    log = getattr(graph, "decision_log", None)
    if log is None:
        return
    record = {
        "record_version": 1,
        "record_type": "data_scope_decision",
        "decision_id": dec.decision_id,
        "timestamp": at.isoformat(),
        "agent_id": agent_id,
        "decision": "allow" if dec.allowed else "deny",
        "code": dec.code,
        "reason": dec.message,
        "tables": [
            {
                "table": ts.table,
                "action": ts.action,
                "grant_id": ts.grant_id,
                "grant_ids": ts.grant_ids,
                "columns": ts.columns,
                "scope_digest": ts.scope.digest() if ts.scope else None,
                "scope_digests": [s.digest() for s in ts.scopes if s is not None],
            }
            for ts in dec.tables
        ],
    }
    log.write(record)


# ── Database session ───────────────────────────────────────────────────────


_PRIVILEGED_SQL = (
    "SELECT r.rolsuper OR r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user"
)
# The login owns the table (or is a member of its owner) and row security is on but not
# forced: the owner skips the table's row rules.
_OWNER_SQL = (
    "SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = %s AND c.relname = %s "
    "AND c.relrowsecurity AND NOT c.relforcerowsecurity "
    "AND pg_has_role(current_user, c.relowner, 'MEMBER'))"
)


class ScopedSession:
    """Run one agent query on a DB-API connection after the column check.

    *conn* must connect as the agent's own database login (never an admin login): that
    login decides which rows the agent sees. Each ``run`` call is one transaction.
    """

    def __init__(self, conn: Any, graph: Any, agent_id: str, *, schema: str = "public") -> None:
        self.conn = conn
        self.graph = graph
        self.agent_id = agent_id
        self.schema = schema

    def _refuse(self, dec: ScopeDecision, code: str, message: str) -> ScopeRefusedError:
        refused = dec.model_copy(update={"allowed": False, "code": code, "message": message})
        _log_decision(self.graph, self.agent_id, refused, datetime.now(UTC))
        return ScopeRefusedError(code, message, dec.decision_id)

    def _login_checks(self, cur: Any, dec: ScopeDecision) -> None:
        cur.execute(_PRIVILEGED_SQL)
        row = cur.fetchone()
        if row is None or bool(row[0]):
            raise self._refuse(dec, PRIVILEGED_CONNECTION, ADMIN_LOGIN_MESSAGE)
        for full in dict.fromkeys(canonical_table(ts.table, self.schema) for ts in dec.tables):
            parts = full.split(".")
            schema, table = (parts[-2], parts[-1]) if len(parts) >= 2 else (self.schema, full)
            cur.execute(_OWNER_SQL, (schema, table))
            got = cur.fetchone()
            if got is not None and bool(got[0]):
                raise self._refuse(dec, PRIVILEGED_CONNECTION, ADMIN_LOGIN_MESSAGE)

    def run(self, sql: str, params: Iterable[Any] | None = None) -> list[tuple[Any, ...]]:
        # check_scoped_request runs the table check first and takes the scope from the
        # grants it matched: a scope only narrows a grant that allows the table.
        dec = check_scoped_request(self.graph, self.agent_id, sql, schema=self.schema)
        if not dec.allowed:
            raise ScopeRefusedError(dec.code or "DENIED", dec.message or "Refused", dec.decision_id)
        cur = self.conn.cursor()
        try:
            self._login_checks(cur, dec)
            cur.execute(sql, tuple(params) if params is not None else None)
            rows = list(cur.fetchall()) if cur.description is not None else []
            self.conn.commit()
            return rows
        except BaseException:
            self.conn.rollback()
            raise
        finally:
            cur.close()


def decision_summary(dec: ScopeDecision) -> str:
    return json.dumps(dec.model_dump(mode="json"), sort_keys=True)


__all__ = [
    "ACCESS_DENIED",
    "ADMIN_LOGIN_MESSAGE",
    "APPROVAL_REQUIRED",
    "SQL_NOT_UNDERSTOOD",
    "ScopeDecision",
    "ScopeRefusedError",
    "ScopedSession",
    "SqlColumns",
    "TableScope",
    "check_scoped_request",
    "sql_columns",
]
