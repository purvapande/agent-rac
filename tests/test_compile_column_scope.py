"""compile_postgres_grants: column privileges from table data scopes."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

from agent_rac import grants as G
from agent_rac.compiler import compile_postgres_grants
from agent_rac.data_scope import DataScope
from agent_rac.graph import PermissionGraph

ROLE = "rac_upsell"
AGENT = "agent:upsell"
COLS = {"columns": ["account", "amount"]}


def _approve(
    pg: PermissionGraph,
    action: str,
    resource: str,
    scope: dict[str, Any] | None = None,
    subject: str = AGENT,
) -> G.GrantNode:
    ds = None if scope is None else DataScope.model_validate(scope)
    with G.proposer_for(pg, subject, "scanner", created_by="human:test") as by:
        p = pg.propose_grant(subject, action, resource, proposed_by=by, data_scope=ds)
    return pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=ds)


def _ddl(pg: PermissionGraph) -> str:
    return compile_postgres_grants(pg, AGENT, role_name=ROLE)


# -- column scope -------------------------------------------------------------


def test_listed_columns_give_column_privileges(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", COLS)
    ddl = _ddl(pg)
    assert 'GRANT SELECT ("account", "amount") ON TABLE "public"."revenue" TO "rac_upsell";' in ddl
    assert 'GRANT SELECT ON TABLE "public"."revenue"' not in ddl


def test_all_columns_gives_whole_table(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", {"all_columns": True})
    assert 'GRANT SELECT ON TABLE "public"."revenue" TO "rac_upsell";' in _ddl(pg)


def test_no_scope_gives_whole_table(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue")
    ddl = _ddl(pg)
    assert 'GRANT SELECT ON TABLE "public"."revenue" TO "rac_upsell";' in ddl
    assert "POLICY" not in ddl.replace("DROP POLICY %I", "")


def test_write_tier_gets_insert_and_update_columns(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "write", "table/revenue", COLS)
    ddl = _ddl(pg)
    assert (
        'GRANT SELECT ("account", "amount"), INSERT ("account", "amount"), '
        'UPDATE ("account", "amount") ON TABLE "public"."revenue" TO "rac_upsell";'
    ) in ddl
    assert "DELETE" not in ddl.split("GRANT USAGE")[1].split("Defense-in-depth")[0]


def test_delete_tier_stays_table_level(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "delete", "table/revenue", {"columns": ["account"]})
    ddl = _ddl(pg)
    assert 'GRANT DELETE ON TABLE "public"."revenue" TO "rac_upsell";' in ddl
    assert (
        'GRANT SELECT ("account"), INSERT ("account"), UPDATE ("account") '
        'ON TABLE "public"."revenue"'
    ) in ddl


def test_unscoped_grant_wins_over_column_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue")
    _approve(pg, "write", "table/revenue", {"columns": ["amount"]})
    ddl = _ddl(pg)
    assert 'GRANT SELECT ON TABLE "public"."revenue" TO "rac_upsell";' in ddl
    assert 'GRANT INSERT ("amount"), UPDATE ("amount") ON TABLE "public"."revenue"' in ddl
    assert 'SELECT ("amount")' not in ddl


def test_two_grants_union_their_columns(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/orders", {"columns": ["id"]})
    _approve(pg, "read", "table/orders", {"columns": ["id", "total"]})
    ddl = _ddl(pg)
    assert 'GRANT SELECT ("id", "total") ON TABLE "public"."orders" TO "rac_upsell";' in ddl


def test_qualified_and_unqualified_names_merge(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/orders", {"columns": ["id"]})
    _approve(pg, "read", "table/public.orders", {"columns": ["total"]})
    ddl = _ddl(pg)
    grants = [ln for ln in ddl.splitlines() if ln.startswith("GRANT SELECT")]
    assert grants == ['GRANT SELECT ("id", "total") ON TABLE "public"."orders" TO "rac_upsell";']


def test_no_grant_for_audit_or_system_tables(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/audit_log", COLS)
    ddl = _ddl(pg)
    assert 'ON TABLE "public"."audit_log" TO' not in ddl
    assert "REVOKE INSERT, UPDATE, DELETE, TRUNCATE" in ddl


def test_revokes_and_old_policy_cleanup(oxigraph_tmp_path: Path) -> None:
    ddl = _ddl(PermissionGraph())
    assert "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I" in ddl
    assert "REVOKE ALL PRIVILEGES (%I) ON TABLE %I.%I" in ddl
    assert (
        "FOR p IN SELECT schemaname, tablename, policyname FROM pg_policies "
        "WHERE left(policyname, 4) = 'rac_' AND 'rac_upsell' = ANY(roles) LOOP"
    ) in ddl
    assert "EXECUTE format('DROP POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);" in ddl
    assert "CREATE POLICY" not in ddl
    assert "ROW LEVEL SECURITY" not in ddl


def test_output_is_deterministic(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", COLS)
    _approve(pg, "read", "table/deals", {"all_columns": True})
    assert _ddl(pg) == _ddl(pg)


# -- whole-script snapshot ----------------------------------------------------

_UNSCOPED_SNAPSHOT = """\\set ON_ERROR_STOP on
-- Compiled by Agent RAC for agent:upsell (default-deny PostgreSQL role)
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rac_upsell') THEN
  CREATE ROLE "rac_upsell" NOLOGIN;
END IF; END $$;
DO $$ DECLARE s record; BEGIN
  FOR s IN SELECT nspname FROM pg_namespace WHERE left(nspname, 3) <> 'pg_' AND nspname <> 'information_schema' LOOP
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM "rac_upsell"', s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM "rac_upsell"', s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA %I FROM "rac_upsell"', s.nspname);
    EXECUTE format('REVOKE ALL PRIVILEGES ON SCHEMA %I FROM "rac_upsell"', s.nspname);
  END LOOP;
END $$;
DO $$ DECLARE c record; BEGIN
  FOR c IN SELECT n.nspname AS nsp, t.relname AS rel, a.attname AS col FROM pg_attribute a JOIN pg_class t ON t.oid = a.attrelid JOIN pg_namespace n ON n.oid = t.relnamespace WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL AND left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema' AND EXISTS (SELECT 1 FROM aclexplode(a.attacl) x JOIN pg_roles r ON r.oid = x.grantee WHERE r.rolname = 'rac_upsell') LOOP
    EXECUTE format('REVOKE ALL PRIVILEGES (%I) ON TABLE %I.%I FROM "rac_upsell"', c.col, c.nsp, c.rel);
  END LOOP;
END $$;
{stale}GRANT USAGE ON SCHEMA "public" TO "rac_upsell";
GRANT USAGE ON SCHEMA "sales" TO "rac_upsell";
GRANT SELECT, INSERT, UPDATE ON TABLE "public"."orders" TO "rac_upsell";
GRANT SELECT ON TABLE "sales"."leads" TO "rac_upsell";
-- Defense-in-depth: explicitly ensure "rac_upsell" cannot mutate audit_log if present
DO $$ BEGIN IF to_regclass('public.audit_log') IS NOT NULL THEN REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE "public"."audit_log" FROM "rac_upsell"; END IF; END $$;
"""

# Every compile drops this role's policies left by earlier compiles.
_STALE_BLOCK = """DO $$ DECLARE p record; BEGIN
  FOR p IN SELECT schemaname, tablename, policyname FROM pg_policies WHERE left(policyname, 4) = 'rac_' AND 'rac_upsell' = ANY(roles) LOOP
    EXECUTE format('DROP POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);
  END LOOP;
END $$;
"""



def test_unscoped_output_unchanged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "write", "table/orders")
    _approve(pg, "read", "table/sales.leads")
    _approve(pg, "read", "table/audit_log")
    assert _ddl(pg) == _UNSCOPED_SNAPSHOT.replace("{stale}", _STALE_BLOCK)


# -- optional: apply to a real PostgreSQL -------------------------------------

def _pg_bindir() -> Path | None:
    found = shutil.which("initdb")
    if found:
        return Path(found).parent
    for cand in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True):
        if (cand / "initdb").exists() and (cand / "pg_ctl").exists():
            return cand
    return None


class _Cluster:
    def __init__(self, bindir: Path) -> None:
        self.bindir = bindir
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
        r = self.run(str(self.bindir / "initdb"), "-D", str(self.data), "-U", "admin", "--auth=trust")
        if r.returncode != 0:
            pytest.skip(f"initdb failed: {r.stderr[-300:]}")
        opts = f"-c listen_addresses='' -k {self.sock} -p 54329"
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
        psql = str(self.bindir / "psql")
        return self.run(
            psql, "-h", str(self.sock), "-p", "54329", "-U", "admin", "-d", "postgres",
            "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-f", "-", input_text=sql,
        )


_pg_only = pytest.mark.skipif(_pg_bindir() is None, reason="PostgreSQL server binaries not installed")

_SETUP_SQL = """
CREATE TABLE sales (id int, region text, amount int, secret text);
INSERT INTO sales VALUES (1, 'EU', 10, 's'), (2, 'US', 20, 's');
"""


def _as_agent(sql: str) -> str:
    return f"BEGIN;\nSET LOCAL ROLE rac_upsell;\n{sql}\nCOMMIT;\n"


@pytest.fixture
def cluster() -> Any:
    bindir = _pg_bindir()
    assert bindir is not None
    c = _Cluster(bindir)
    c.start()
    try:
        yield c
    finally:
        c.stop()


@_pg_only
def test_real_columns_union_and_hidden_columns(oxigraph_tmp_path: Path, cluster: _Cluster) -> None:
    assert cluster.psql(_SETUP_SQL).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/sales", {"columns": ["id"]})
    _approve(pg, "read", "table/sales", {"columns": ["amount", "id"]})
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    ok = cluster.psql(_as_agent("SELECT id, amount FROM sales ORDER BY id;"))
    assert ok.returncode == 0, ok.stderr
    assert [ln for ln in ok.stdout.splitlines() if ln] == ["1|10", "2|20"]
    bad = cluster.psql(_as_agent("SELECT secret FROM sales;"))
    assert bad.returncode != 0 and "permission denied" in bad.stderr


@_pg_only
def test_real_recompile_drops_old_policies_and_privileges(
    oxigraph_tmp_path: Path, cluster: _Cluster
) -> None:
    assert cluster.psql(_SETUP_SQL).returncode == 0
    old = (
        "CREATE ROLE rac_upsell NOLOGIN;\n"
        "ALTER TABLE sales ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY rac_old ON sales TO rac_upsell USING (true);\n"
        "GRANT SELECT (secret) ON sales TO rac_upsell;\n"
    )
    assert cluster.psql(old).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/sales", {"columns": ["id"]})
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    pol = "SELECT count(*) FROM pg_policies WHERE 'rac_upsell' = ANY(roles);"
    assert cluster.psql(pol).stdout.strip() == "0"
    bad = cluster.psql(_as_agent("SELECT secret FROM sales;"))
    assert bad.returncode != 0 and "permission denied" in bad.stderr
