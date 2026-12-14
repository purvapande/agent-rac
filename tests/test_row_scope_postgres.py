"""ScopedSession against a real PostgreSQL (skipped without server binaries or psycopg)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

psycopg = pytest.importorskip("psycopg")

from test_compile_row_scope import _Cluster, _pg_bindir

from agent_rac import grants as G
from agent_rac.compiler import compile_postgres_grants
from agent_rac.data_scope import (
    COLUMN_NOT_ALLOWED,
    ON_BEHALF_OF_REQUIRED,
    PRIVILEGED_CONNECTION,
    ROW_SCOPE_NOT_ENFORCED,
)
from agent_rac.graph import PermissionGraph
from agent_rac.identity import VerifiedLogin
from agent_rac.row_scope import ScopedSession, ScopeRefusedError
from agent_rac.scope_merge import table_rule_name

pytestmark = pytest.mark.skipif(
    _pg_bindir() is None, reason="PostgreSQL server binaries not installed"
)

PORT = 54331  # not 54329 (test_compile_row_scope) so the two clusters never clash
AGENT = "agent:upsell"
AGENT_ROLE = "rac_agent_login"
APP_ROLE = "rac_app"
UPSELL = {
    "rows": "person",
    "setup": "B",
    "link": {"column": "account_owner"},
    "columns": ["account", "amount", "account_owner"],
}

_SETUP_SQL = f"""
CREATE TABLE revenue (account text, amount int, account_owner text, margin int);
INSERT INTO revenue VALUES ('acme', 10, 'alice', 1), ('globex', 20, 'bob', 2),
  ('initech', 30, 'alice', 3), ('umbrella', 40, 'bob', 4);
CREATE ROLE {APP_ROLE} LOGIN;
GRANT SELECT ON revenue TO {APP_ROLE};
CREATE POLICY app_all ON revenue FOR SELECT TO {APP_ROLE} USING (true);
CREATE ROLE {AGENT_ROLE} LOGIN;
"""


class _PortCluster(_Cluster):
    """The shared test cluster on its own port."""

    def __init__(self, bindir: Path, port: int) -> None:
        super().__init__(bindir)
        self.port = port

    def start(self) -> None:
        r = self.run(
            str(self.bindir / "initdb"), "-D", str(self.data), "-U", "admin", "--auth=trust"
        )
        if r.returncode != 0:
            pytest.skip(f"initdb failed: {r.stderr[-300:]}")
        opts = f"-c listen_addresses='' -k {self.sock} -p {self.port}"
        log = str(self.root / "server.log")
        r = self.run(
            str(self.bindir / "pg_ctl"), "-D", str(self.data), "-l", log, "-o", opts, "-w", "start"
        )
        if r.returncode != 0:
            pytest.skip(f"pg_ctl start failed: {r.stderr[-300:]}")

    def psql(self, sql: str) -> Any:
        return self.run(
            str(self.bindir / "psql"),
            "-h", str(self.sock), "-p", str(self.port), "-U", "admin", "-d", "postgres",
            "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-f", "-",
            input_text=sql,
        )

    def connect(self, user: str) -> Any:
        return psycopg.connect(
            host=str(self.sock), port=self.port, user=user, dbname="postgres", autocommit=False
        )


def _login(subject: str) -> VerifiedLogin:
    return VerifiedLogin(
        issuer="https://login.example.com",
        subject=subject,
        claims={"sub": subject},
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )


@pytest.fixture
def db(oxigraph_tmp_path: Path) -> Iterator[tuple[_PortCluster, PermissionGraph, G.GrantNode]]:
    pg = PermissionGraph()
    with G.proposer_for(pg, AGENT, "scanner", created_by="human:test") as by:
        p = pg.propose_grant(AGENT, "read", "table/revenue", proposed_by=by, data_scope=UPSELL)
    grant = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    bindir = _pg_bindir()
    assert bindir is not None
    cluster = _PortCluster(bindir, PORT)
    try:
        cluster.start()
        r = cluster.psql(_SETUP_SQL)
        assert r.returncode == 0, r.stderr
        ddl = compile_postgres_grants(pg, AGENT, role_name=AGENT_ROLE)
        r = cluster.psql(ddl)
        assert r.returncode == 0, r.stderr
        yield cluster, pg, grant
    finally:
        cluster.stop()


def test_alice_sees_only_her_rows(db: tuple[_PortCluster, PermissionGraph, G.GrantNode]) -> None:
    cluster, pg, _ = db
    with cluster.connect(AGENT_ROLE) as conn:
        session = ScopedSession(conn, pg, AGENT, login=_login("alice"))
        rows = session.run("SELECT account, amount FROM revenue ORDER BY account")
        assert rows == [("acme", 10), ("initech", 30)]
        bob = ScopedSession(conn, pg, AGENT, login=_login("bob"))
        assert bob.run("SELECT account FROM revenue ORDER BY account") == [
            ("globex",),
            ("umbrella",),
        ]

        # The person setting is local to the transaction: a later raw query sees nothing.
        cur = conn.cursor()
        cur.execute("SELECT current_setting('rac.person', true)")
        assert cur.fetchone()[0] in (None, "")
        cur.execute("SELECT account FROM revenue")
        assert cur.fetchall() == []
        conn.rollback()


def test_hidden_column_refused_before_reaching_db(
    db: tuple[_PortCluster, PermissionGraph, G.GrantNode],
) -> None:
    cluster, pg, _ = db

    class _NoCursor:
        def cursor(self) -> Any:
            raise AssertionError("the database must not be reached")

    session = ScopedSession(_NoCursor(), pg, AGENT, login=_login("alice"))
    with pytest.raises(ScopeRefusedError) as ei:
        session.run("SELECT account, margin FROM revenue")
    assert ei.value.code == COLUMN_NOT_ALLOWED
    assert ei.value.decision_id

    # And the database itself would refuse it too (column privileges, lock 2).
    with cluster.connect(AGENT_ROLE) as conn:
        cur = conn.cursor()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            cur.execute("SELECT margin FROM revenue")
        conn.rollback()


def test_without_login_on_behalf_of_required(
    db: tuple[_PortCluster, PermissionGraph, G.GrantNode],
) -> None:
    cluster, pg, _ = db
    with cluster.connect(AGENT_ROLE) as conn:
        with pytest.raises(ScopeRefusedError) as ei:
            ScopedSession(conn, pg, AGENT).run("SELECT account FROM revenue")
        assert ei.value.code == ON_BEHALF_OF_REQUIRED


def test_dropped_policy_is_row_scope_not_enforced(
    db: tuple[_PortCluster, PermissionGraph, G.GrantNode],
) -> None:
    cluster, pg, grant = db
    assert grant.data_scope is not None
    name = table_rule_name(AGENT, "SELECT", [grant.data_scope])
    r = cluster.psql(f'DROP POLICY "{name}" ON revenue;')
    assert r.returncode == 0, r.stderr
    with cluster.connect(AGENT_ROLE) as conn:
        with pytest.raises(ScopeRefusedError) as ei:
            ScopedSession(conn, pg, AGENT, login=_login("alice")).run(
                "SELECT account FROM revenue"
            )
        assert ei.value.code == ROW_SCOPE_NOT_ENFORCED


def test_row_security_off_is_row_scope_not_enforced(
    db: tuple[_PortCluster, PermissionGraph, G.GrantNode],
) -> None:
    cluster, pg, _ = db
    r = cluster.psql("ALTER TABLE revenue DISABLE ROW LEVEL SECURITY;")
    assert r.returncode == 0, r.stderr
    with cluster.connect(AGENT_ROLE) as conn:
        with pytest.raises(ScopeRefusedError) as ei:
            ScopedSession(conn, pg, AGENT, login=_login("alice")).run(
                "SELECT account FROM revenue"
            )
        assert ei.value.code == ROW_SCOPE_NOT_ENFORCED


def test_superuser_connection_is_privileged(
    db: tuple[_PortCluster, PermissionGraph, G.GrantNode],
) -> None:
    cluster, pg, _ = db
    with cluster.connect("admin") as conn:
        with pytest.raises(ScopeRefusedError) as ei:
            ScopedSession(conn, pg, AGENT, login=_login("alice")).run(
                "SELECT account FROM revenue"
            )
        assert ei.value.code == PRIVILEGED_CONNECTION
        # The refused run rolled back; the connection is still usable.
        cur = conn.cursor()
        cur.execute("SELECT 1")
        assert cur.fetchone() == (1,)
