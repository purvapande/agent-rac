"""Prepare a Postgres session for one agent request (the request check's database step).

Call :func:`prepare_session` on the agent's database connection (or cursor) before every
query that Agent RAC governs. It:

1. Refuses a connection that skips row rules (``PRIVILEGED_CONNECTION``): a superuser or a
   role with ``BYPASSRLS``, such as Supabase's ``service_role`` or ``postgres``.
2. Refuses when the row rules ``rac compile`` writes for this agent are missing from the
   database, or are older than the current permission (``ROW_SCOPE_NOT_ENFORCED``).
3. Tells the database who the agent works for, for this transaction only
   (``set_config('rac.on_behalf_of', <person>, true)``). The row rules filter on it.

Every refusal is written to the decision log and raised as ``AccessDeniedError`` with
``.code`` and ``.decision_id``. Use it inside a transaction: the setting ends with it.

Works with any DB-API cursor whose ``execute(sql, params)`` takes ``%s`` placeholders
(psycopg 2/3, pg8000 in format mode).
"""

from __future__ import annotations

from typing import Any

from .guard import AccessDeniedError, _log_refusal
from .row_scope import (
    ON_BEHALF_OF_REQUIRED,
    PRIVILEGED_CONNECTION,
    ROW_SCOPE_NOT_ENFORCED,
    SESSION_SETTING,
)


class ScopeRefusedError(AccessDeniedError):
    """A request refused by the row-scope database checks; ``code`` names the reason."""

    def __init__(self, code: str, message: str, **kw: Any) -> None:
        super().__init__(f"{code}: {message}", **kw)
        self.code = code


def _cursor(conn_or_cursor: Any) -> Any:
    if hasattr(conn_or_cursor, "execute") and hasattr(conn_or_cursor, "fetchone"):
        return conn_or_cursor
    return conn_or_cursor.cursor()


def _refuse(
    graph: Any,
    code: str,
    detail: str,
    *,
    agent_id: str,
    resource: str,
    on_behalf_of: str | None,
) -> ScopeRefusedError:
    did = _log_refusal(
        graph,
        code,
        detail,
        agent_id=agent_id,
        action="read",
        resource=resource,
        on_behalf_of=on_behalf_of,
    )
    return ScopeRefusedError(
        code,
        detail,
        agent_id=agent_id,
        resource=resource,
        on_behalf_of=on_behalf_of,
        decision_id=did,
    )


def check_connection_role(cur: Any) -> tuple[str, bool]:
    """Return ``(role, skips_row_rules)`` for the connection's current role."""
    cur.execute(
        "SELECT current_user::text, rolsuper OR rolbypassrls FROM pg_roles "
        "WHERE rolname = current_user"
    )
    row = cur.fetchone()
    if not row:
        return "", True  # unknown role: fail closed
    return str(row[0]), bool(row[1])


def missing_row_rules(cur: Any, expected: dict[str, list[str]]) -> list[str]:
    """Problems with the applied row rules, as plain sentences (empty when all is in place)."""
    problems: list[str] = []
    for table, names in sorted(expected.items()):
        nsp, _, rel = table.rpartition(".")
        nsp = nsp or "public"
        cur.execute(
            "SELECT c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = %s AND c.relname = %s",
            (nsp, rel),
        )
        row = cur.fetchone()
        if not row:
            problems.append(f"table {table} not found")
            continue
        if not row[0]:
            problems.append(f"row security is off on {table}")
        if not names:
            continue
        cur.execute(
            "SELECT policyname FROM pg_policies WHERE schemaname = %s AND tablename = %s",
            (nsp, rel),
        )
        have = {str(r[0]) for r in cur.fetchall() or []}
        absent = [n for n in names if n not in have]
        if absent:
            problems.append(
                f"row rules for {table} are missing or out of date ({', '.join(absent)}); "
                "run `rac compile --target postgres` and apply the output"
            )
    return problems


def prepare_session(
    conn_or_cursor: Any,
    graph: Any,
    agent_id: str,
    *,
    on_behalf_of: str | None,
    tables: list[str] | None = None,
    schema: str = "public",
    check_rules: bool = True,
) -> None:
    """Run the database checks for *agent_id* and set the person on the session.

    *on_behalf_of* must come from the verified login (see :mod:`agent_rac.identity`).
    *tables* limits the row-rule check to the tables a query touches (``"revenue"`` or
    ``"table/revenue"``); ``None`` checks every scoped table of the agent.
    """
    from .compiler import expected_row_rules

    cur = _cursor(conn_or_cursor)
    resource = "postgres/session"
    role, skips = check_connection_role(cur)
    if skips:
        raise _refuse(
            graph,
            PRIVILEGED_CONNECTION,
            f"The agent's database connection runs as {role or 'an unknown role'}, which "
            "skips row rules. Connect as the agent's own role or a key limited to one user.",
            agent_id=agent_id,
            resource=resource,
            on_behalf_of=on_behalf_of,
        )
    expected = expected_row_rules(graph, agent_id, schema=schema)
    if tables is not None:
        wanted = set()
        for t in tables:
            name = t.split("/", 1)[1] if t.startswith("table/") else t
            wanted.add((name if "." in name else f"{schema}.{name}").lower())
        expected = {k: v for k, v in expected.items() if k in wanted}
    if expected and not (on_behalf_of or "").strip():
        needs_person = False
        for table in expected:
            name = table.split(".", 1)[1] if table.startswith(f"{schema.lower()}.") else table
            scope = graph.scope_for(agent_id, "read", f"table/{name}")
            if scope.requires_person:
                needs_person = True
                break
        if needs_person:
            raise _refuse(
                graph,
                ON_BEHALF_OF_REQUIRED,
                "This permission covers only the rows of the person the agent works for, and "
                "no verified person was given.",
                agent_id=agent_id,
                resource=resource,
                on_behalf_of=on_behalf_of,
            )
    if check_rules and expected:
        problems = missing_row_rules(cur, expected)
        if problems:
            raise _refuse(
                graph,
                ROW_SCOPE_NOT_ENFORCED,
                "; ".join(problems),
                agent_id=agent_id,
                resource=resource,
                on_behalf_of=on_behalf_of,
            )
    cur.execute("SELECT set_config(%s, %s, true)", (SESSION_SETTING, on_behalf_of or ""))


__all__ = [
    "ScopeRefusedError",
    "check_connection_role",
    "missing_row_rules",
    "prepare_session",
]
