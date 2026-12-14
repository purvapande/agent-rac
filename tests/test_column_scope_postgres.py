"""ScopedSession against a real PostgreSQL (skipped without server binaries or psycopg)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

psycopg = pytest.importorskip("psycopg")

from agent_rac import grants as G
from agent_rac.column_scope import ScopedSession, ScopeRefusedError
from agent_rac.data_scope import COLUMN_NOT_ALLOWED, PRIVILEGED_CONNECTION
from agent_rac.graph import PermissionGraph


def _pg_bindir() -> Path | None:
    found = shutil.which("initdb")
    if found:
        return Path(found).parent
    for cand in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True):
        if (cand / "initdb").exists() and (cand / "pg_ctl").exists():
            return cand
    return None


pytestmark = pytest.mark.skipif(
    _pg_bindir() is None, reason="PostgreSQL server binaries not installed"
)

PORT = 54331  # its own port so it never clashes with other test clusters
AGENT = "agent:upsell"
AGENT_ROLE = "rac_agent_login"
OWNER_ROLE = "rac_owner_login"
MEMBER_ROLE = "rac_owner_member"
BYPASS_ROLE = "rac_bypass_login"
UPSELL = {"columns": ["account", "amount", "account_owner"]}

# The agent's login sees only alice's rows: the database decides which rows.
_SETUP_SQL = f"""
CREATE ROLE {OWNER_ROLE} LOGIN;
CREATE ROLE {MEMBER_ROLE} LOGIN IN ROLE {OWNER_ROLE};
CREATE ROLE {AGENT_ROLE} LOGIN;
CREATE ROLE {BYPASS_ROLE} LOGIN BYPASSRLS;
CREATE TABLE revenue (account text, amount int, account_owner text, margin int);
ALTER TABLE revenue OWNER TO {OWNER_ROLE};
INSERT INTO revenue VALUES ('acme', 10, 'alice', 1), ('globex', 20, 'bob', 2),
  ('initech', 30, 'alice', 3), ('umbrella', 40, 'bob', 4);
ALTER TABLE revenue ENABLE ROW LEVEL SECURITY;
CREATE POLICY alice_only ON revenue FOR SELECT USING (account_owner = 'alice');
GRANT SELECT (account, amount, account_owner) ON revenue TO {AGENT_ROLE}, {BYPASS_ROLE};
"""


class _Cluster:
    def __init__(self, bindir: Path, port: int) -> None:
        self.bindir = bindir
        self.port = port
        self.root = Path(tempfile.mkdtemp(prefix="rac-pg-", dir="/tmp"))
        self.prefix: list[str] = []
        if os.geteuid() == 0:
            runuser = shutil.which("runuser")
            if runuser is None:
                pytest.skip("running as root without runuser")
            self.prefix = [runuser, "-u", "postgres", "--"]
            shutil.chown(self.root, "postgres")
        self.data = self.root / "data"
        self.sock = self.root

    def run(self, *args: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self.prefix, *args],
            input=input_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def start(self) -> None:
        r = self.run(
            str(self.bindir / "initdb"), "-D", str(self.data), "-U", "admin", "--auth=trust"
        )
        if r.returncode != 0:
            pytest.skip(f"initdb failed: {r.stderr[-300:]}")
        opts = f"-c listen_addresses='' -k {self.sock} -p {self.port}"
        log = str(self.root / "server.log")  # -l: the server must not hold our pipes
        r = self.run(
            str(self.bindir / "pg_ctl"), "-D", str(self.data), "-l", log, "-o", opts, "-w", "start"
        )
        if r.returncode != 0:
            pytest.skip(f"pg_ctl start failed: {r.stderr[-300:]}")

    def stop(self) -> None:
        self.run(str(self.bindir / "pg_ctl"), "-D", str(self.data), "-m", "immediate", "stop")
        time.sleep(0.1)
        shutil.rmtree(self.root, ignore_errors=True)

    def psql(self, sql: str) -> subprocess.CompletedProcess[str]:
        return self.run(
            str(self.bindir / "psql"),
            "-h", str(self.sock), "-p", str(self.port), "-U", "admin", "-d", "postgres",
            "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-f", "-",
            input_text=sql,
        )  # fmt: skip

    def connect(self, user: str) -> Any:
        return psycopg.connect(
            host=str(self.sock), port=self.port, user=user, dbname="postgres", autocommit=False
        )


@pytest.fixture
def db(oxigraph_tmp_path: Path) -> Iterator[tuple[_Cluster, PermissionGraph]]:
    pg = PermissionGraph()
    with G.proposer_for(pg, AGENT, "scanner", created_by="human:test") as by:
        p = pg.propose_grant(AGENT, "read", "table/revenue", proposed_by=by, data_scope=UPSELL)
    pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    bindir = _pg_bindir()
    assert bindir is not None
    cluster = _Cluster(bindir, PORT)
    try:
        cluster.start()
        r = cluster.psql(_SETUP_SQL)
        assert r.returncode == 0, r.stderr
        yield cluster, pg
    finally:
        cluster.stop()


def _refused(cluster: _Cluster, pg: PermissionGraph, user: str) -> ScopeRefusedError:
    with cluster.connect(user) as conn:
        with pytest.raises(ScopeRefusedError) as ei:
            ScopedSession(conn, pg, AGENT).run("SELECT account FROM revenue")
        # The refused run rolled back; the connection is still usable.
        cur = conn.cursor()
        cur.execute("SELECT 1")
        assert cur.fetchone() == (1,)
    return ei.value


def test_agent_login_sees_the_rows_its_login_allows(db: tuple[_Cluster, PermissionGraph]) -> None:
    cluster, pg = db
    with cluster.connect(AGENT_ROLE) as conn:
        rows = ScopedSession(conn, pg, AGENT).run(
            "SELECT account, amount FROM revenue ORDER BY account"
        )
        assert rows == [("acme", 10), ("initech", 30)]


def test_hidden_column_refused_before_reaching_db(db: tuple[_Cluster, PermissionGraph]) -> None:
    cluster, pg = db

    class _NoCursor:
        def cursor(self) -> Any:
            raise AssertionError("the database must not be reached")

    with pytest.raises(ScopeRefusedError) as ei:
        ScopedSession(_NoCursor(), pg, AGENT).run("SELECT account, margin FROM revenue")
    assert ei.value.code == COLUMN_NOT_ALLOWED
    assert ei.value.decision_id

    # The database's own column privileges refuse it too.
    with cluster.connect(AGENT_ROLE) as conn:
        cur = conn.cursor()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            cur.execute("SELECT margin FROM revenue")
        conn.rollback()


@pytest.mark.parametrize("user", ["admin", BYPASS_ROLE, OWNER_ROLE, MEMBER_ROLE])
def test_admin_login_is_refused(db: tuple[_Cluster, PermissionGraph], user: str) -> None:
    cluster, pg = db
    err = _refused(cluster, pg, user)
    assert err.code == PRIVILEGED_CONNECTION
    assert str(err).startswith("Admin login sees all rows.")


def test_owner_login_allowed_when_row_security_is_forced(
    db: tuple[_Cluster, PermissionGraph],
) -> None:
    cluster, pg = db
    r = cluster.psql("ALTER TABLE revenue FORCE ROW LEVEL SECURITY;")
    assert r.returncode == 0, r.stderr
    with cluster.connect(OWNER_ROLE) as conn:
        rows = ScopedSession(conn, pg, AGENT).run("SELECT account FROM revenue ORDER BY account")
        assert rows == [("acme",), ("initech",)]

