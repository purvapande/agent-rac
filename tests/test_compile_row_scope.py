"""compile_postgres_grants: column privileges and row rules from table data scopes."""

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
from agent_rac.row_scope import row_rule_name

ROLE = "rac_upsell"
AGENT = "agent:upsell"
UPSELL = {
    "rows": "person",
    "setup": "B",
    "link": {"column": "account_owner"},
    "columns": ["account", "amount", "account_owner"],
}
LINK_TABLE = {
    "rows": "person",
    "setup": "B",
    "link": {
        "table": "account_team",
        "table_row_column": "account_id",
        "table_person_column": "member",
        "row_key": "id",
    },
    "all_columns": True,
}


def _approve(
    pg: PermissionGraph,
    action: str,
    resource: str,
    scope: dict[str, Any] | None = None,
    subject: str = AGENT,
) -> G.GrantNode:
    with G.proposer_for(pg, subject, "scanner", created_by="human:test") as by:
        p = pg.propose_grant(subject, action, resource, proposed_by=by, data_scope=scope)
    return pg.approve_grant(
        p.grant_id, "human:alice", execution_mode="standing", data_scope=scope
    )


def _ddl(pg: PermissionGraph) -> str:
    return compile_postgres_grants(pg, AGENT, role_name=ROLE)


def _rule(g: G.GrantNode) -> str:
    assert g.data_scope is not None
    return row_rule_name(g.grant_id, g.data_scope)


# ── column scope ───────────────────────────────────────────────────────────


def test_column_scope_gives_column_privileges(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    assert (
        'GRANT SELECT ("account", "account_owner", "amount") ON TABLE "public"."revenue" '
        'TO "rac_upsell";'
    ) in ddl
    assert 'GRANT SELECT ON TABLE "public"."revenue"' not in ddl


def test_write_tier_columns_and_for_all_with_check(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "write", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    assert (
        'GRANT SELECT ("account", "account_owner", "amount"), '
        'INSERT ("account", "account_owner", "amount"), '
        'UPDATE ("account", "account_owner", "amount") ON TABLE "public"."revenue" TO "rac_upsell";'
    ) in ddl
    expr = "(\"account_owner\")::text = NULLIF(current_setting('rac.person', true), '')"
    assert (
        f'CREATE POLICY "{_rule(g)}" ON "public"."revenue" AS PERMISSIVE FOR ALL '
        f'TO "rac_upsell" USING ({expr}) WITH CHECK ({expr});'
    ) in ddl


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


# ── row scope ──────────────────────────────────────────────────────────────


def test_person_link_column_policy(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "read", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    name = _rule(g)
    assert name == row_rule_name(g.grant_id, DataScope.model_validate(UPSELL))
    lines = ddl.splitlines()
    enable = lines.index('ALTER TABLE "public"."revenue" ENABLE ROW LEVEL SECURITY;')
    assert lines[enable - 4].startswith('-- WARNING: enabling row security on "public"."revenue"')
    assert "app's own roles first" in "\n".join(lines[enable - 4 : enable])
    assert lines[enable + 1] == f'DROP POLICY IF EXISTS "{name}" ON "public"."revenue";'
    assert lines[enable + 2] == (
        f'CREATE POLICY "{name}" ON "public"."revenue" AS PERMISSIVE FOR SELECT TO "rac_upsell" '
        "USING ((\"account_owner\")::text = NULLIF(current_setting('rac.person', true), ''));"
    )
    assert "person is NULL" in ddl  # comment: no person setting -> no rows
    assert "FORCE ROW LEVEL SECURITY" not in ddl


def test_person_link_table_exists_and_column_limited_link_grant(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "read", "table/deals", LINK_TABLE)
    ddl = _ddl(pg)
    assert (
        f'CREATE POLICY "{_rule(g)}" ON "public"."deals" AS PERMISSIVE FOR SELECT TO "rac_upsell" '
        'USING (EXISTS (SELECT 1 FROM "public"."account_team" l '
        'WHERE l."account_id" = "public"."deals"."id" AND '
        "(l.\"member\")::text = NULLIF(current_setting('rac.person', true), '')));"
    ) in ddl
    assert (
        'GRANT SELECT ("account_id", "member") ON TABLE "public"."account_team" TO "rac_upsell";'
    ) in ddl
    assert 'GRANT SELECT ON TABLE "public"."account_team"' not in ddl
    assert "with the rights of" in ddl


@pytest.mark.parametrize(
    ("flt", "expr"),
    [
        ({"column": "owner", "op": "=", "value": "O'Brien"}, "(\"owner\")::text = 'O''Brien'"),
        ({"column": "owner", "op": "!=", "value": "O'Brien"}, "(\"owner\")::text <> 'O''Brien'"),
        (
            {"column": "region", "op": "in", "value": ["EU", "O'Brien"]},
            "(\"region\")::text IN ('EU', 'O''Brien')",
        ),
    ],
)
def test_filter_policies(oxigraph_tmp_path: Path, flt: dict[str, Any], expr: str) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "read", "table/revenue", {"rows": "filter", "all_columns": True, "filter": flt})
    ddl = _ddl(pg)
    assert 'ALTER TABLE "public"."revenue" ENABLE ROW LEVEL SECURITY;' in ddl
    assert (
        f'CREATE POLICY "{_rule(g)}" ON "public"."revenue" AS PERMISSIVE FOR SELECT '
        f'TO "rac_upsell" USING ({expr});'
    ) in ddl
    assert 'GRANT SELECT ON TABLE "public"."revenue" TO "rac_upsell";' in ddl


def test_filter_compiled_for_setup_a_too(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    scope = {"rows": "filter", "all_columns": True, "setup": "A", "filter": {"column": "region", "value": "EU"}}
    g = _approve(pg, "read", "table/revenue", scope)
    assert f'CREATE POLICY "{_rule(g)}"' in _ddl(pg)


def test_rows_all_gets_using_true_and_no_enable(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "read", "table/revenue", {"rows": "all", "columns": ["amount"]})
    ddl = _ddl(pg)
    assert (
        f'CREATE POLICY "{_rule(g)}" ON "public"."revenue" AS PERMISSIVE FOR SELECT '
        'TO "rac_upsell" USING (true);'
    ) in ddl
    assert "ENABLE ROW LEVEL SECURITY" not in ddl


def test_unscoped_grant_on_rls_table_keeps_all_rows(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    whole = _approve(pg, "read", "table/revenue")
    _approve(pg, "write", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    name = row_rule_name(whole.grant_id, DataScope(all_columns=True))
    assert f'CREATE POLICY "{name}" ON "public"."revenue" AS PERMISSIVE FOR SELECT' in ddl
    assert f'"{name}" ON "public"."revenue" AS PERMISSIVE FOR SELECT TO "rac_upsell" USING (true);' in ddl


def test_setup_a_person_comment_no_policy(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", {"rows": "person", "setup": "A", "columns": ["amount"]})
    ddl = _ddl(pg)
    assert "database's own user rules (setup A); no rac row rule is created" in ddl
    assert "CREATE POLICY" not in ddl
    assert "ENABLE ROW LEVEL SECURITY" not in ddl
    assert 'GRANT SELECT ("amount") ON TABLE "public"."revenue"' in ddl


def test_no_policy_for_audit_or_system_tables(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/audit_log", UPSELL)
    ddl = _ddl(pg)
    assert "CREATE POLICY" not in ddl
    assert "ENABLE ROW LEVEL SECURITY" not in ddl
    assert 'ON TABLE "public"."audit_log" TO' not in ddl


def test_stale_policy_drop_block_precedes_policies(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "read", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    head = (
        "  FOR p IN SELECT schemaname, tablename, policyname FROM pg_policies "
        "WHERE left(policyname, 4) = 'rac_' AND 'rac_upsell' = ANY(roles) "
        f"AND policyname <> ALL (ARRAY['{_rule(g)}']::name[]) LOOP"
    )
    assert head in ddl
    assert "EXECUTE format('DROP POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);" in ddl
    assert "LIKE 'rac_%'" not in ddl
    assert ddl.index(head) < ddl.index("CREATE POLICY")


def test_policies_sorted_and_deterministic(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", UPSELL)
    _approve(pg, "read", "table/revenue", {"rows": "filter", "all_columns": True, "filter": {"column": "r", "value": "x"}})
    _approve(pg, "read", "table/deals", LINK_TABLE)
    ddl = _ddl(pg)
    assert ddl == _ddl(pg)
    creates = [ln for ln in ddl.splitlines() if ln.startswith("CREATE POLICY")]
    assert len(creates) == 3
    assert creates[0].split(" ON ")[1].startswith('"public"."deals"')
    rev = [ln.split('"')[1] for ln in creates[1:]]
    assert rev == sorted(rev)


# ── unscoped output unchanged ──────────────────────────────────────────────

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

# The one addition for every compile: drop this role's row rules from earlier compiles.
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


# ── optional: apply to a real PostgreSQL ───────────────────────────────────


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


_SETUP_SQL = """
CREATE TABLE revenue (id int, account text, amount int, account_owner text, secret text);
INSERT INTO revenue VALUES (1, 'acme', 10, 'alice', 's1'), (2, 'globex', 20, 'bob', 's2'),
  (3, 'initech', 30, 'alice', 's3'), (4, 'umbrella', 40, '', 's4');
CREATE TABLE deals (id int, name text);
INSERT INTO deals VALUES (1, 'd-acme'), (2, 'd-globex');
CREATE TABLE account_team (account_id int, member text, note text);
INSERT INTO account_team VALUES (1, 'alice', 'n'), (2, 'bob', 'n');
"""


def _as_agent(sql: str, person: str | None) -> str:
    setp = f"SELECT set_config('rac.person', '{person}', true);\n" if person else ""
    return f"BEGIN;\nSET LOCAL ROLE rac_upsell;\n{setp}{sql}\nCOMMIT;\n"


@pytest.mark.skipif(_pg_bindir() is None, reason="PostgreSQL server binaries not installed")
def test_real_postgres_alice_sees_only_her_rows(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", UPSELL)
    _approve(pg, "read", "table/deals", LINK_TABLE)
    ddl = _ddl(pg)

    bindir = _pg_bindir()
    assert bindir is not None
    cluster = _Cluster(bindir)
    cluster.start()
    try:
        r = cluster.psql(_SETUP_SQL)
        assert r.returncode == 0, r.stderr
        r = cluster.psql(ddl)
        assert r.returncode == 0, r.stderr
        # Applying twice is fine (stale drop + DROP IF EXISTS).
        r = cluster.psql(ddl)
        assert r.returncode == 0, r.stderr

        q = "SELECT account FROM revenue ORDER BY account;"
        r = cluster.psql(_as_agent(q, "alice"))
        assert r.returncode == 0, r.stderr
        assert [ln for ln in r.stdout.splitlines() if ln and ln != "alice"] == ["acme", "initech"]

        # No person: no rows (also after the setting was used once in the session).
        r = cluster.psql(_as_agent(q, None))
        assert r.returncode == 0, r.stderr
        assert r.stdout.strip() == ""
        r = cluster.psql(_as_agent(q, "alice") + _as_agent(q, None))
        assert r.returncode == 0, r.stderr
        assert [ln for ln in r.stdout.splitlines() if ln and ln != "alice"] == ["acme", "initech"]

        # Hidden column.
        r = cluster.psql(_as_agent("SELECT secret FROM revenue;", "alice"))
        assert r.returncode != 0 and "permission denied" in r.stderr

        # Link table rows.
        r = cluster.psql(_as_agent("SELECT name FROM deals ORDER BY name;", "bob"))
        assert r.returncode == 0, r.stderr
        assert [ln for ln in r.stdout.splitlines() if ln and ln != "bob"] == ["d-globex"]
        r = cluster.psql(_as_agent("SELECT note FROM account_team;", "bob"))
        assert r.returncode != 0 and "permission denied" in r.stderr

        # A later compile without the scoped grant drops the stale rule.
        pg2_ddl = compile_postgres_grants(PermissionGraph(), "agent:other", role_name=ROLE)
        r = cluster.psql(pg2_ddl)
        assert r.returncode == 0, r.stderr
        r = cluster.psql("SELECT count(*) FROM pg_policies WHERE 'rac_upsell' = ANY(roles);")
        assert r.stdout.strip() == "0"
    finally:
        cluster.stop()
