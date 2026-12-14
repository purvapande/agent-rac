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
    SCOPES_CONFLICT,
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
    # The one scope that applies, or None when the whole table applies or several
    # scopes were combined (see *scopes*).
    scope: DataScope | None
    action: str = "read"
    grant_ids: list[str] = Field(default_factory=list)
    # The scopes left after combining every matched grant (scope_merge); None entries
    # mean the whole table. Empty when no grant matched.
    scopes: list[DataScope | None] = Field(default_factory=list)
    # Every grant's scope that covers this table and action, for the database row-rule
    # name (the compiler names its rule from the same set).
    rule_scopes: list[DataScope | None] = Field(default_factory=list)
    columns: list[str] | None = None  # None = every column
    needs_person: bool = False

    @property
    def scoped(self) -> bool:
        """True when a row or column limit applies."""
        return any(s is not None for s in self.scopes)

    @property
    def all_rows(self) -> bool:
        return all(s is None or s.rows == RowScope.ALL for s in self.scopes)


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
    # Names of subqueries, functions and joins in FROM (and ON CONFLICT's "excluded"):
    # qualifiers that are not tables.
    other_names: set[str] = set()
    # Constructs that use columns without naming them (NATURAL JOIN, ON CONSTRAINT).
    implicit: list[str] = []


_NAMED_FROM_ITEMS = ("RangeSubselect", "RangeFunction", "RangeTableFunc", "JoinExpr")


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
            elif key in _NAMED_FROM_ITEMS and isinstance(val, dict):
                alias = val.get("alias")
                if isinstance(alias, dict) and alias.get("aliasname"):
                    other_names.add(str(alias["aliasname"]).lower())
                if key == "JoinExpr":
                    if val.get("isNatural"):
                        implicit.append("a NATURAL JOIN compares every column the tables share")
                    # JOIN ... USING (col) compares that column of both sides.
                    for item in val.get("usingClause") or []:
                        refs.append((None, str(item.get("String", {}).get("sval", "")).lower()))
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


def _table_scope(
    graph: Any, table: str, action: str, records: list[Any], schema: str = "public"
) -> tuple[TableScope, str | None]:
    """The scope for *table* from the grants the table decisions *records* matched.

    The scope is read from the same evaluations that allowed the table (one per
    spelling of its name), never from a second search, so both checks always agree on
    which grants count (grant_filter). Returns the scope and, when the matched scopes
    cannot be combined, the reason.
    """
    from .grants import ExecutionMode
    from .scope_merge import canonical_table, merge_scopes

    matched: list[str] = []
    for record in records:
        subjects = getattr(record, "subjects", None) or []
        # The agent's own grants define the scope; a person's grants only narrow it.
        matched += subjects[0].matched_grants if subjects else list(record.matched_grants or [])
    grants = []
    for gid in dict.fromkeys(matched):
        g = graph.grant_store.get_grant(gid)
        if g is not None and g.execution_mode == ExecutionMode.STANDING:
            grants.append(g)
    if not grants:
        return TableScope(table=table, grant_id=None, scope=None, action=action), None
    scopes = [g.data_scope for g in grants]
    merged = merge_scopes(scopes)
    full = canonical_table(table, schema)

    def same_table(resource: str) -> bool:
        res = resource.strip()
        return res.startswith("table/") and "*" not in res and canonical_table(res, schema) == full

    ts = TableScope(
        table=table,
        grant_id=grants[0].grant_id,
        scope=merged.scopes[0] if len(merged.scopes) == 1 else None,
        action=action,
        grant_ids=[g.grant_id for g in grants],
        scopes=list(merged.scopes),
        rule_scopes=[g.data_scope for g in grants if same_table(g.resource)],
        columns=sorted(merged.columns) if merged.columns is not None else None,
        needs_person=merged.needs_person,
    )
    return ts, (None if merged.exact else merged.reason)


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
    table_check: bool = True,
    schema: str = "public",
) -> ScopeDecision:
    """Check one SQL request against row/column scopes; log and return the decision.

    Runs the ordinary table check (``explain_access``) for every table first and takes
    the scope from the grants it matched: ``ACCESS_DENIED`` / ``APPROVAL_REQUIRED`` when a
    table is not allowed (skipped with *table_check* False, for callers that check the
    tables themselves and only want the scope), ``SCOPES_CONFLICT`` when the matched
    scopes give different columns on different rows. Then
    ``ON_BEHALF_OF_REQUIRED``, ``ON_BEHALF_OF_MISMATCH`` and ``COLUMN_NOT_ALLOWED``.
    (``ROW_SCOPE_NOT_ENFORCED`` and ``PRIVILEGED_CONNECTION`` need the database and are
    checked by ``ScopedSession``.)

    ``orders`` and ``<schema>.orders`` name one table: grants on either spelling are
    combined for the scope (the table check itself is not widened).
    """
    from .guard import parse_sql_resources
    from .scope_merge import table_names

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
        if not allowed or any(ts.scoped for ts in tables):
            _log_decision(graph, agent_id, dec, t)
        return dec

    try:
        pairs = parse_sql_resources(sql)
        cols = sql_columns(sql)
    except ValueError as exc:
        return done(False, SQL_NOT_UNDERSTOOD, f"The query could not be checked: {exc}", None, [])

    tables: list[TableScope] = []
    for action, res in dict.fromkeys(pairs):
        name = res.removeprefix("table/")
        # No on_behalf_of: the person limits rows through the scope; people hold no
        # table grants of their own here.
        record = graph.explain_access(agent_id, action, res, at=t)
        if table_check and record.decision != "allow":
            code = APPROVAL_REQUIRED if record.decision == "approval_required" else ACCESS_DENIED
            return done(
                False,
                code,
                f"{action} on {res} is not allowed (decision {record.decision_id})",
                None,
                tables,
            )
        records = [record]
        for alias in table_names(name, schema):
            if alias != name:
                other = graph.explain_access(agent_id, action, f"table/{alias}", at=t)
                if other.decision == "allow":
                    records.append(other)
        ts, conflict = _table_scope(graph, name, action, records, schema)
        tables.append(ts)
        if conflict:
            return done(False, SCOPES_CONFLICT, f"{res}: {conflict}", None, tables)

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

    needs_person = any(ts.needs_person for ts in tables)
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
        if not ts.scoped:
            continue
        problem = _column_problem(cols, ts.table, ts.columns)
        if problem:
            return done(False, COLUMN_NOT_ALLOWED, f"Refused: {problem}.", person, tables)

    statements: list[Statement] = []
    if person is not None and any(ts.scoped for ts in tables):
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
                "action": ts.action,
                "grant_id": ts.grant_id,
                "grant_ids": ts.grant_ids,
                "rows": ts.scope.rows.value if ts.scope else ("merged" if ts.scoped else "all"),
                "columns": ts.columns,
                "scope_digest": ts.scope.digest() if ts.scope else None,
                "scope_digests": [s.digest() for s in ts.scopes if s is not None],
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


# The compiled row rules checked for each request action (compiler: one rule per
# command; a write may be an INSERT or an UPDATE, so both are checked).
_RULE_COMMANDS = {"read": ("SELECT",), "write": ("INSERT", "UPDATE"), "delete": ("DELETE",)}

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
        from .scope_merge import table_rule_name

        # Setup A: the customer's own row rules limit the rows, so row security must be
        # on for the table. Setup B: rac's compiled rules must also be in place.
        own_rules = self.database.kind != "setup_b"
        for ts in dec.tables:
            if not ts.scoped or ts.all_rows or ts.grant_id is None:
                continue
            schema, _, table = ts.table.rpartition(".")
            names = (
                [None]
                if own_rules
                else [
                    table_rule_name(self.agent_id, cmd, ts.rule_scopes)
                    for cmd in _RULE_COMMANDS.get(ts.action, ("SELECT",))
                ]
            )
            for name in names:
                cur.execute(_RULE_SQL, (name or "", schema or self.schema, table))
                got = cur.fetchone()
                if got is None or not got[0] or (name is not None and not got[1]):
                    raise self._refuse(
                        dec,
                        ROW_SCOPE_NOT_ENFORCED,
                        f"Row security is off for {ts.table}, so its row limit would not apply."
                        if own_rules and got is not None
                        else f"The database rules for {ts.table} are missing or older than "
                        "the permission. Apply the output of 'rac compile --target postgres'.",
                    )

    def run(
        self,
        sql: str,
        params: Iterable[Any] | None = None,
        *,
        claimed_person: str | None = None,
    ) -> list[tuple[Any, ...]]:
        # check_scoped_request runs the table check first and takes the scope from the
        # grants it matched: a scope only narrows a grant that allows the table.
        dec = check_scoped_request(
            self.graph,
            self.agent_id,
            sql,
            login=self.login,
            mapper=self.mapper,
            claimed_person=claimed_person,
            database=self.database,
            schema=self.schema,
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
    "ACCESS_DENIED",
    "APPROVAL_REQUIRED",
    "SCOPES_CONFLICT",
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
