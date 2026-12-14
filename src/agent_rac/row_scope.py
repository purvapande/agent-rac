"""Request check for row and column scope.

The check runs after the ordinary table check (``evaluate_access``) and decides, for one
SQL query, whether the columns asked for are listed in the agent's permission and
whether a person is proven when the permission is limited to that person's rows. It
then returns the statements that tell the database who the agent works for, so the
database's row rules (lock 2) filter the rows.

The person always comes from a verified company login (``identity.OidcVerifier``),
never from the agent. A person named by the agent is only compared with the login.

``ScopedSession`` wraps a DB-API connection (for example psycopg) and runs the whole
sequence for one query: check, privileged-role check, row-rule check, session setting,
query, commit.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .data_scope import (
    COLUMN_NOT_ALLOWED,
    ON_BEHALF_OF_MISMATCH,
    ON_BEHALF_OF_REQUIRED,
    PERSON_SETTING,
    PRIVILEGED_CONNECTION,
    ROW_SCOPE_NOT_ENFORCED,
    DataScope,
    RowScope,
)
from .decision_log import new_decision_id
from .identity import (
    IdentityError,
    PersonMapper,
    VerifiedLogin,
    postgres_role_statements,
    supabase_session_statements,
)

logger = logging.getLogger(__name__)

SQL_NOT_UNDERSTOOD = "SQL_NOT_UNDERSTOOD"

Statement = tuple[str, tuple[Any, ...]]


class ScopeRefusedError(PermissionError):
    """A request was refused by the row/column scope check."""

    def __init__(self, code: str, message: str, decision_id: str) -> None:
        super().__init__(f"{message} (decision {decision_id})")
        self.code = code
        self.decision_id = decision_id


class TableScope(BaseModel):
    """The scope that applies to one table in a request."""

    model_config = ConfigDict(frozen=True)

    table: str
    grant_id: str | None
    scope: DataScope | None  # None = whole table (no row or column limits)


class ScopeDecision(BaseModel):
    allowed: bool
    code: str | None = None
    message: str | None = None
    decision_id: str
    person: str | None = None
    tables: list[TableScope] = Field(default_factory=list)
    statements: list[Statement] = Field(default_factory=list)


# ── SQL columns ────────────────────────────────────────────────────────────


class SqlColumns(BaseModel):
    """Tables a statement touches and the column references it makes."""

    tables: dict[str, set[str]]  # table name -> names it is known by (name, alias)
    refs: list[tuple[str | None, str]]  # (qualifier or None, column or '*')
    targets: dict[str, list[str] | None]  # written table -> columns (None = all columns)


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

    def rv_name(rv: dict[str, Any]) -> str:
        parts = [rv.get("schemaname"), rv.get("relname")]
        return ".".join(p.lower() for p in parts if isinstance(p, str) and p)

    def add_rv(rv: dict[str, Any]) -> str:
        name = rv_name(rv)
        known = tables.setdefault(name, set())
        known.add(name)
        known.add(str(rv.get("relname", "")).lower())
        alias = rv.get("alias")
        if isinstance(alias, dict) and alias.get("aliasname"):
            known.add(str(alias["aliasname"]).lower())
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
                        targets[name] = (names + upd) if names else None
                    else:
                        names = [
                            str(t.get("ResTarget", {}).get("name", "")).lower()
                            for t in val.get("targetList") or []
                        ]
                        targets[name] = names
                walk({k: v for k, v in val.items() if k != "relation"})
            else:
                walk(val)

    walk(tree.get("stmts"))
    return SqlColumns(tables=tables, refs=refs, targets=targets)


def _column_problem(cols: SqlColumns, table: str, scope: DataScope) -> str | None:
    """Return a reason when the statement uses a column the permission does not list."""
    if scope.columns is None:
        return None
    allowed = set(scope.columns)
    names = cols.tables.get(table, {table})
    every_name = set().union(*cols.tables.values()) if cols.tables else set()
    for qual, col in cols.refs:
        # "public.orders.ssn" and "db.public.orders.ssn" name the same column as
        # "orders.ssn": compare the qualifier's trailing parts with the table's names.
        q_parts = qual.split(".") if qual else []
        tails = {".".join(q_parts[i:]) for i in range(len(q_parts))}
        mine = qual is None or bool(tails & names)
        if not mine and len(q_parts) > 1 and not (tails & every_name):
            return f"the qualified reference {qual}.{col} could not be matched to a table"
        if not mine:
            continue
        if col == "*":
            return f"'*' would return columns of {table} the permission does not list"
        if qual is None and col in names:
            return f"a whole-row reference to {table} would return hidden columns"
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


def _table_scope(graph: Any, agent_id: str, action: str, table: str, at: datetime) -> TableScope:
    """Pick the scope for *table*: an unscoped active grant means the whole table."""
    from .grants import _normalize_subject, _resource_matches
    from .vocabulary import action_satisfies

    resource = f"table/{table}"
    subject = _normalize_subject(agent_id)
    require_signed, trusted_keys, _ = graph._resolve_signature_policy()
    store_id = graph.store_id if require_signed else None
    scoped: list[TableScope] = []
    for g in graph.grant_store._hydrate_grants():
        if g.subject != subject or not g.is_active_at(at):
            continue
        if not _resource_matches(g.resource, resource):
            continue
        if not action_satisfies(g.action, action):
            continue
        if require_signed and not g.verify_signature(trusted_keys, store_id=store_id):
            continue
        if g.data_scope is None:
            return TableScope(table=table, grant_id=g.grant_id, scope=None)
        scoped.append(TableScope(table=table, grant_id=g.grant_id, scope=g.data_scope))
    if not scoped:
        # No grant here: the table check decides (it denies); nothing to scope.
        return TableScope(table=table, grant_id=None, scope=None)
    # Several scoped grants: prefer the widest rows, then the most columns.
    order = {RowScope.ALL: 0, RowScope.FILTER: 1, RowScope.PERSON: 2}
    scoped.sort(
        key=lambda t: (
            order[t.scope.rows],  # type: ignore[union-attr]
            -(len(t.scope.columns) if t.scope and t.scope.columns else 10_000),
        )
    )
    return scoped[0]


# ── The check ──────────────────────────────────────────────────────────────


class DatabaseKind(BaseModel):
    """How the database learns who the agent works for.

    ``setup_b`` (default): ``SELECT set_config('rac.person', <person>, true)``.
    ``supabase``: setup A for Supabase (request.jwt.claims + ``authenticated`` role).
    ``postgres_roles``: setup A with one database role per person (*role_for* maps).
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    kind: str = "setup_b"
    role_for: Callable[[str], str] | None = None


def check_scoped_request(
    graph: Any,
    agent_id: str,
    sql: str,
    *,
    login: VerifiedLogin | None = None,
    mapper: PersonMapper | None = None,
    claimed_person: str | None = None,
    database: DatabaseKind | None = None,
    at: datetime | None = None,
) -> ScopeDecision:
    """Check one SQL request against row/column scopes; log and return the decision.

    The ordinary table check must have allowed every table already. This adds:
    ``ON_BEHALF_OF_REQUIRED``, ``ON_BEHALF_OF_MISMATCH`` and ``COLUMN_NOT_ALLOWED``.
    (``ROW_SCOPE_NOT_ENFORCED`` and ``PRIVILEGED_CONNECTION`` need the database and are
    checked by ``ScopedSession``.)
    """
    from .guard import parse_sql_resources

    t = at or datetime.now(UTC)
    db = database or DatabaseKind()
    decision_id = new_decision_id()

    def done(
        allowed: bool,
        code: str | None,
        message: str | None,
        person: str | None,
        tables: list[TableScope],
        statements: list[Statement] | None = None,
    ) -> ScopeDecision:
        dec = ScopeDecision(
            allowed=allowed,
            code=code,
            message=message,
            decision_id=decision_id,
            person=person,
            tables=tables,
            statements=statements or [],
        )
        # Log every refusal, and every allow that a row/column scope applied to.
        if not allowed or any(ts.scope is not None for ts in tables):
            _log_decision(graph, agent_id, dec, t)
        return dec

    try:
        pairs = parse_sql_resources(sql)
        cols = sql_columns(sql)
    except ValueError as exc:
        return done(False, SQL_NOT_UNDERSTOOD, f"The query could not be checked: {exc}", None, [])

    tables: list[TableScope] = []
    seen: set[str] = set()
    for action, res in pairs:
        name = res.removeprefix("table/")
        key = f"{action}:{name}"
        if key in seen:
            continue
        seen.add(key)
        tables.append(_table_scope(graph, agent_id, action, name, t))

    # Who the agent works for: only a verified login counts.
    person: str | None = None
    if login is not None:
        try:
            person = (mapper or PersonMapper(identity=True)).map(login)
        except IdentityError as exc:
            return done(False, ON_BEHALF_OF_REQUIRED, str(exc), None, tables)
        if claimed_person is not None and claimed_person not in (person, login.subject):
            return done(
                False,
                ON_BEHALF_OF_MISMATCH,
                "The agent named a person who differs from the verified login; "
                "the person comes only from the login.",
                person,
                tables,
            )

    needs_person = any(ts.scope is not None and ts.scope.needs_person for ts in tables)
    if needs_person and person is None:
        return done(
            False,
            ON_BEHALF_OF_REQUIRED,
            "This permission is limited to the rows of the person the agent works for, "
            "and no verified login was given.",
            None,
            tables,
        )

    for ts in tables:
        if ts.scope is None:
            continue
        problem = _column_problem(cols, ts.table, ts.scope)
        if problem:
            return done(False, COLUMN_NOT_ALLOWED, f"Refused: {problem}.", person, tables)

    statements: list[Statement] = []
    if person is not None and any(ts.scope is not None for ts in tables):
        statements = person_statements(person, db)
    return done(True, None, None, person, tables, statements)


def person_statements(person: str, db: DatabaseKind) -> list[Statement]:
    """Statements that tell the database who the agent works for (this transaction only)."""
    if db.kind == "supabase":
        return supabase_session_statements(person)
    if db.kind == "postgres_roles":
        if db.role_for is None:
            msg = "postgres_roles needs role_for (person -> database role)"
            raise ValueError(msg)
        return postgres_role_statements(db.role_for(person))
    return [(f"SELECT set_config('{PERSON_SETTING}', %s, true)", (person,))]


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
        "on_behalf_of": dec.person,
        "tables": [
            {
                "table": ts.table,
                "grant_id": ts.grant_id,
                "rows": ts.scope.rows.value if ts.scope else "all",
                "columns": ts.scope.columns if ts.scope else None,
                "scope_digest": ts.scope.digest() if ts.scope else None,
            }
            for ts in dec.tables
        ],
    }
    log.write(record)


# ── Database session ───────────────────────────────────────────────────────


def row_rule_name(grant_id: str, scope: DataScope) -> str:
    """Name of the database row rule compiled for one grant and scope version."""
    clean = "".join(ch for ch in grant_id.lower() if ch.isalnum())[:24]
    return f"rac_{clean}_{scope.digest()}"


_PRIVILEGED_SQL = (
    "SELECT r.rolsuper OR r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user"
)
_RULE_SQL = (
    "SELECT c.relrowsecurity, EXISTS (SELECT 1 FROM pg_policies p "
    "WHERE p.schemaname = n.nspname AND p.tablename = c.relname AND p.policyname = %s) "
    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = %s AND c.relname = %s"
)


class ScopedSession:
    """Run one agent query on a DB-API connection with both locks in place.

    *conn* must connect as the agent's own database role (never an admin role). Each
    ``run`` call is one transaction: the person setting lasts only for that query.
    """

    def __init__(
        self,
        conn: Any,
        graph: Any,
        agent_id: str,
        *,
        login: VerifiedLogin | None = None,
        mapper: PersonMapper | None = None,
        database: DatabaseKind | None = None,
        schema: str = "public",
    ) -> None:
        self.conn = conn
        self.graph = graph
        self.agent_id = agent_id
        self.login = login
        self.mapper = mapper
        self.database = database or DatabaseKind()
        self.schema = schema

    def _refuse(self, dec: ScopeDecision, code: str, message: str) -> ScopeRefusedError:
        refused = dec.model_copy(update={"allowed": False, "code": code, "message": message})
        _log_decision(self.graph, self.agent_id, refused, datetime.now(UTC))
        return ScopeRefusedError(code, message, dec.decision_id)

    def _db_checks(self, cur: Any, dec: ScopeDecision) -> None:
        cur.execute(_PRIVILEGED_SQL)
        row = cur.fetchone()
        if row is None or bool(row[0]):
            raise self._refuse(
                dec,
                PRIVILEGED_CONNECTION,
                "The agent's connection runs as a role that skips row rules.",
            )
        if self.database.kind != "setup_b":
            return  # setup A: the customer's own row rules apply
        for ts in dec.tables:
            if ts.scope is None or ts.scope.rows == RowScope.ALL or ts.grant_id is None:
                continue
            schema, _, table = ts.table.rpartition(".")
            cur.execute(_RULE_SQL, (row_rule_name(ts.grant_id, ts.scope), schema or self.schema, table))
            got = cur.fetchone()
            if got is None or not got[0] or not got[1]:
                raise self._refuse(
                    dec,
                    ROW_SCOPE_NOT_ENFORCED,
                    f"The database rules for {ts.table} are missing or older than the "
                    "permission. Apply the output of 'rac compile --target postgres'.",
                )

    def run(
        self,
        sql: str,
        params: Iterable[Any] | None = None,
        *,
        claimed_person: str | None = None,
    ) -> list[tuple[Any, ...]]:
        # The table check first: a row/column scope only narrows a grant that allows
        # the table. Without this, a table with no grant at all had no scope to check.
        from .guard import parse_sql_resources

        try:
            pairs = parse_sql_resources(sql)
        except ValueError:
            pairs = []  # check_scoped_request refuses and logs SQL_NOT_UNDERSTOOD
        for action, resource in dict.fromkeys(pairs):
            record = self.graph.explain_access(
                self.agent_id, action, resource, on_behalf_of=claimed_person
            )
            if record.decision != "allow":
                code = "APPROVAL_REQUIRED" if record.decision == "approval_required" else "ACCESS_DENIED"
                raise ScopeRefusedError(
                    code, f"{action} on {resource} is not allowed", record.decision_id
                )
        dec = check_scoped_request(
            self.graph,
            self.agent_id,
            sql,
            login=self.login,
            mapper=self.mapper,
            claimed_person=claimed_person,
            database=self.database,
        )
        if not dec.allowed:
            raise ScopeRefusedError(dec.code or "DENIED", dec.message or "Refused", dec.decision_id)
        cur = self.conn.cursor()
        try:
            self._db_checks(cur, dec)
            for stmt, args in dec.statements:
                cur.execute(stmt, args)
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
    "SQL_NOT_UNDERSTOOD",
    "DatabaseKind",
    "ScopeDecision",
    "ScopeRefusedError",
    "ScopedSession",
    "SqlColumns",
    "TableScope",
    "check_scoped_request",
    "person_statements",
    "row_rule_name",
    "sql_columns",
]
