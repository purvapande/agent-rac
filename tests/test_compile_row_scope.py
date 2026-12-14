"""compile_postgres_grants: column privileges and row rules from table data scopes."""

from __future__ import annotations

import os
import re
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
from agent_rac.scope_merge import table_base_rule_name, table_rule_name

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


def _allow_legacy_conflicts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model a store whose conflicting grants were approved before approval refused them."""
    monkeypatch.setattr(G.GrantStore, "_check_scope_combination", lambda *a, **k: None)


def _ddl(pg: PermissionGraph) -> str:
    return compile_postgres_grants(pg, AGENT, role_name=ROLE)


def _scope(raw: dict[str, Any] | None) -> DataScope | None:
    return None if raw is None else DataScope.model_validate(raw)


def _rule(cmd: str, *scopes: dict[str, Any] | None) -> str:
    """Name of the restrictive rule for *cmd* covering grants with *scopes*."""
    return table_rule_name(AGENT, cmd, [_scope(s) for s in scopes])


def _base(cmd: str) -> str:
    return table_base_rule_name(AGENT, cmd)


def _pair(tbl: str, cmd: str, expr: str, *scopes: dict[str, Any] | None) -> list[str]:
    """The four lines of one command's restrictive rule and permissive companion."""
    using = f"USING ({expr})" if cmd != "INSERT" else ""
    check = f"WITH CHECK ({expr})" if cmd in ("INSERT", "UPDATE") else ""
    clauses = " ".join(c for c in (using, check) if c)
    b_using = "USING (true)" if cmd != "INSERT" else ""
    b_check = "WITH CHECK (true)" if cmd in ("INSERT", "UPDATE") else ""
    b_clauses = " ".join(c for c in (b_using, b_check) if c)
    name, base = _rule(cmd, *scopes), _base(cmd)
    return [
        f'DROP POLICY IF EXISTS "{name}" ON {tbl};',
        f'CREATE POLICY "{name}" ON {tbl} AS RESTRICTIVE FOR {cmd} TO "rac_upsell" {clauses};',
        f'DROP POLICY IF EXISTS "{base}" ON {tbl};',
        f'CREATE POLICY "{base}" ON {tbl} AS PERMISSIVE FOR {cmd} TO "rac_upsell" {b_clauses};',
    ]


def _has_lines(ddl: str, block: list[str]) -> bool:
    lines = ddl.splitlines()
    i = lines.index(block[0]) if block[0] in lines else -1
    return i >= 0 and lines[i : i + len(block)] == block


_OWNER_EXPR = "(\"account_owner\")::text = NULLIF(current_setting('rac.person', true), '')"
_REV = '"public"."revenue"'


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


def test_write_tier_columns_and_one_rule_per_command(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "write", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    assert (
        'GRANT SELECT ("account", "account_owner", "amount"), '
        'INSERT ("account", "account_owner", "amount"), '
        'UPDATE ("account", "account_owner", "amount") ON TABLE "public"."revenue" TO "rac_upsell";'
    ) in ddl
    for cmd in ("SELECT", "INSERT", "UPDATE"):
        assert _has_lines(ddl, _pair(_REV, cmd, _OWNER_EXPR, UPSELL)), cmd
    assert "FOR ALL" not in ddl
    assert "FOR DELETE" not in ddl
    assert "AS PERMISSIVE FOR SELECT TO \"rac_upsell\" USING (true);" in ddl


def test_delete_tier_stays_table_level(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "delete", "table/revenue", {"columns": ["account"]})
    ddl = _ddl(pg)
    assert 'GRANT DELETE ON TABLE "public"."revenue" TO "rac_upsell";' in ddl
    assert (
        'GRANT SELECT ("account"), INSERT ("account"), UPDATE ("account") '
        'ON TABLE "public"."revenue"'
    ) in ddl
    assert _has_lines(ddl, _pair(_REV, "DELETE", "true", {"columns": ["account"]}))


def test_unscoped_grant_wins_over_column_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue")
    _approve(pg, "write", "table/revenue", {"columns": ["amount"]})
    ddl = _ddl(pg)
    assert 'GRANT SELECT ON TABLE "public"."revenue" TO "rac_upsell";' in ddl
    assert 'GRANT INSERT ("amount"), UPDATE ("amount") ON TABLE "public"."revenue"' in ddl
    assert 'SELECT ("amount")' not in ddl


def test_same_rows_merge_columns(oxigraph_tmp_path: Path) -> None:
    # (d) A: all rows, id; C: all rows, id + total -> one rectangle: id, total.
    pg = PermissionGraph()
    _approve(pg, "read", "table/orders", {"columns": ["id"]})
    _approve(pg, "read", "table/orders", {"columns": ["id", "total"]})
    ddl = _ddl(pg)
    assert 'GRANT SELECT ("id", "total") ON TABLE "public"."orders" TO "rac_upsell";' in ddl
    assert "REFUSED" not in ddl


def test_different_columns_on_different_rows_refused(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_legacy_conflicts(monkeypatch)
    # (c) A: all rows, id; B: region = EU, id + ssn -> ssn would show on every row.
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(
        pg,
        "read",
        "table/people",
        {"rows": "filter", "filter": {"column": "region", "value": "EU"}, "columns": ["id", "ssn"]},
    )
    _approve(pg, "read", "table/orders")
    ddl = _ddl(pg)
    assert "-- REFUSED: public.people: These permissions give different columns on different rows." in ddl
    assert '"public"."people" TO' not in ddl
    assert 'ON "public"."people"' not in ddl
    assert "ENABLE ROW LEVEL SECURITY" not in ddl
    assert 'GRANT SELECT ON TABLE "public"."orders" TO "rac_upsell";' in ddl


def test_refusal_checks_write_commands_too(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_legacy_conflicts(monkeypatch)
    pg = PermissionGraph()
    _approve(pg, "write", "table/people", {"columns": ["id"]})
    _approve(
        pg,
        "write",
        "table/people",
        {"rows": "filter", "filter": {"column": "region", "value": "EU"}, "columns": ["id", "ssn"]},
    )
    ddl = _ddl(pg)
    assert "-- REFUSED: public.people:" in ddl
    assert "GRANT SELECT" not in ddl and "GRANT INSERT" not in ddl


# ── row scope ──────────────────────────────────────────────────────────────


def test_person_link_column_policy(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    lines = ddl.splitlines()
    enable = lines.index('ALTER TABLE "public"."revenue" ENABLE ROW LEVEL SECURITY;')
    assert lines[enable - 4].startswith('-- WARNING: enabling row security on "public"."revenue"')
    assert "app's own roles first" in "\n".join(lines[enable - 4 : enable])
    assert lines[enable + 1 : enable + 5] == _pair(_REV, "SELECT", _OWNER_EXPR, UPSELL)
    assert "person is NULL" in ddl  # comment: no person setting -> no rows
    assert "FORCE ROW LEVEL SECURITY" not in ddl
    assert "AS PERMISSIVE FOR SELECT TO \"rac_upsell\" USING (\"" not in ddl


def test_person_link_table_uses_definer_function(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/deals", LINK_TABLE)
    ddl = _ddl(pg)
    fns = re.findall(r'"public"\."(rac_link_[0-9a-f]{16})"\(\)', ddl)
    assert fns, ddl
    fn = f'"public"."{fns[0]}"'
    assert (
        f"CREATE OR REPLACE FUNCTION {fn}() "
        'RETURNS SETOF "public"."account_team"."account_id"%TYPE '
        "LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
        'AS $f$ SELECT l."account_id" FROM "public"."account_team" l '
        "WHERE (l.\"member\")::text = NULLIF(current_setting('rac.person', true), '') $f$;"
    ) in ddl
    assert f"REVOKE ALL ON FUNCTION {fn}() FROM PUBLIC;" in ddl
    assert f'GRANT EXECUTE ON FUNCTION {fn}() TO "rac_upsell";' in ddl
    expr = f'"public"."deals"."id" IN (SELECT {fn}())'
    assert _has_lines(ddl, _pair('"public"."deals"', "SELECT", expr, LINK_TABLE))
    assert "ON TABLE \"public\".\"account_team\"" not in ddl
    assert "with the rights of whoever applies this script" in ddl
    # Order: after the routines revoke, before the rules that call it.
    revoke = ddl.index("REVOKE ALL PRIVILEGES ON ALL ROUTINES")
    assert revoke < ddl.index("CREATE OR REPLACE FUNCTION") < ddl.index("CREATE POLICY")
    assert ddl.index("CREATE OR REPLACE FUNCTION") < ddl.index("GRANT EXECUTE ON FUNCTION")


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
    scope = {"rows": "filter", "all_columns": True, "filter": flt}
    _approve(pg, "read", "table/revenue", scope)
    ddl = _ddl(pg)
    assert 'ALTER TABLE "public"."revenue" ENABLE ROW LEVEL SECURITY;' in ddl
    assert _has_lines(ddl, _pair(_REV, "SELECT", expr, scope))
    assert 'GRANT SELECT ON TABLE "public"."revenue" TO "rac_upsell";' in ddl


def test_filter_compiled_for_setup_a_too(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    scope = {"rows": "filter", "all_columns": True, "setup": "A", "filter": {"column": "region", "value": "EU"}}
    _approve(pg, "read", "table/revenue", scope)
    assert f'CREATE POLICY "{_rule("SELECT", scope)}"' in _ddl(pg)


def test_rows_all_gets_using_true_and_no_enable(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    scope = {"rows": "all", "columns": ["amount"]}
    _approve(pg, "read", "table/revenue", scope)
    ddl = _ddl(pg)
    assert _has_lines(ddl, _pair(_REV, "SELECT", "true", scope))
    assert "ENABLE ROW LEVEL SECURITY" not in ddl


def test_unscoped_grant_on_rls_table_keeps_all_rows(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue")
    _approve(pg, "write", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    # SELECT is covered by the whole-table grant too: every row.
    assert _has_lines(ddl, _pair(_REV, "SELECT", "true", None, UPSELL))
    # Writes only by the person-scoped grant.
    assert _has_lines(ddl, _pair(_REV, "UPDATE", _OWNER_EXPR, UPSELL))
    assert _has_lines(ddl, _pair(_REV, "INSERT", _OWNER_EXPR, UPSELL))


def test_read_and_write_rows_combine_per_command(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    eu = {"rows": "filter", "filter": {"column": "region", "value": "EU"}, "all_columns": True}
    us = {"rows": "filter", "filter": {"column": "region", "value": "US"}, "all_columns": True}
    _approve(pg, "read", "table/revenue", eu)
    _approve(pg, "write", "table/revenue", us)
    ddl = _ddl(pg)
    both = "((\"region\")::text = 'EU') OR ((\"region\")::text = 'US')"
    assert _has_lines(ddl, _pair(_REV, "SELECT", both, eu, us))
    assert _has_lines(ddl, _pair(_REV, "UPDATE", "(\"region\")::text = 'US'", us))
    assert _rule("SELECT", eu, us) != _rule("UPDATE", us)


def test_setup_a_person_comment_no_policy(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", {"rows": "person", "setup": "A", "columns": ["amount"]})
    ddl = _ddl(pg)
    assert "database's own user rules (setup A); no rac row rule is created" in ddl
    assert "CREATE POLICY" not in ddl
    assert "ENABLE ROW LEVEL SECURITY" not in ddl
    assert 'GRANT SELECT ("amount") ON TABLE "public"."revenue"' in ddl


def test_setup_a_shares_command_with_filter_warns(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    setup_a = {"rows": "person", "setup": "A", "columns": ["amount"]}
    eu = {"rows": "filter", "filter": {"column": "region", "value": "EU"}, "columns": ["amount"]}
    _approve(pg, "read", "table/revenue", setup_a)
    _approve(pg, "write", "table/revenue", eu)
    ddl = _ddl(pg)
    assert "(setup A); no rac row rule is created" in ddl
    assert '-- WARNING: "public"."revenue" SELECT: a setup A permission covers this command' in ddl
    assert "FOR SELECT" not in ddl
    eu_expr = "(\"region\")::text = 'EU'"
    assert _has_lines(ddl, _pair(_REV, "UPDATE", eu_expr, eu))
    assert _has_lines(ddl, _pair(_REV, "INSERT", eu_expr, eu))


def test_no_policy_for_audit_or_system_tables(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/audit_log", UPSELL)
    ddl = _ddl(pg)
    assert "CREATE POLICY" not in ddl
    assert "ENABLE ROW LEVEL SECURITY" not in ddl
    assert 'ON TABLE "public"."audit_log" TO' not in ddl


def test_stale_policy_drop_block_precedes_policies(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", UPSELL)
    ddl = _ddl(pg)
    keys = sorted([f"public.revenue.{_rule('SELECT', UPSELL)}", f"public.revenue.{_base('SELECT')}"])
    head = (
        "  FOR p IN SELECT schemaname, tablename, policyname FROM pg_policies "
        "WHERE left(policyname, 4) = 'rac_' AND 'rac_upsell' = ANY(roles) "
        "AND concat_ws('.', schemaname, tablename, policyname) <> ALL "
        f"(ARRAY['{keys[0]}', '{keys[1]}']::text[]) LOOP"
    )
    assert head in ddl
    assert "EXECUTE format('DROP POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);" in ddl
    assert "LIKE 'rac_%'" not in ddl
    assert ddl.index(head) < ddl.index("CREATE POLICY")


def test_policies_sorted_and_deterministic(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/revenue", UPSELL)
    _approve(pg, "read", "table/revenue", {"rows": "filter", "columns": UPSELL["columns"], "filter": {"column": "r", "value": "x"}})
    _approve(pg, "read", "table/deals", LINK_TABLE)
    ddl = _ddl(pg)
    assert ddl == _ddl(pg)
    creates = [ln for ln in ddl.splitlines() if ln.startswith("CREATE POLICY")]
    assert len(creates) == 4  # one restrictive + one permissive per table
    assert creates[0].split(" ON ")[1].startswith('"public"."deals"')
    assert creates[2].split(" ON ")[1].startswith('"public"."revenue"')
    assert "OR" in creates[2]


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


# ── real PostgreSQL: merged per-command rules ──────────────────────────────

_pg_only = pytest.mark.skipif(_pg_bindir() is None, reason="PostgreSQL server binaries not installed")

_EU = {"rows": "filter", "filter": {"column": "region", "value": "EU"}, "all_columns": True}
_US = {"rows": "filter", "filter": {"column": "region", "value": "US"}, "all_columns": True}

_REGION_SQL = """
CREATE TABLE sales (id int, region text, amount int);
INSERT INTO sales VALUES (1, 'EU', 10), (2, 'US', 20), (3, 'APAC', 30), (4, 'EU', 40);
"""


def _out(r: subprocess.CompletedProcess[str]) -> list[str]:
    assert r.returncode == 0, r.stderr
    # set_config() prints the person; drop it.
    return [ln for ln in r.stdout.splitlines() if ln and ln not in ("alice", "bob")]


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
def test_real_customer_permissive_policy_does_not_widen_filter(
    oxigraph_tmp_path: Path, cluster: _Cluster
) -> None:
    # (a) A customer rule for everyone (TO public USING (true)) used to OR with ours.
    setup = _REGION_SQL + (
        "ALTER TABLE sales ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY customer_all ON sales TO public USING (true) WITH CHECK (true);\n"
    )
    assert cluster.psql(setup).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/sales", _EU)
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    q = "SELECT id FROM sales ORDER BY id;"
    assert _out(cluster.psql(_as_agent(q, None))) == ["1", "4"]


@_pg_only
def test_real_read_and_write_grants_on_different_rows(
    oxigraph_tmp_path: Path, cluster: _Cluster
) -> None:
    # (b) read EU + write US: SELECT sees both, UPDATE/INSERT only US.
    assert cluster.psql(_REGION_SQL).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/sales", _EU)
    _approve(pg, "write", "table/sales", _US)
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    assert _out(cluster.psql(_as_agent("SELECT id FROM sales ORDER BY id;", None))) == ["1", "2", "4"]
    upd = "UPDATE sales SET amount = amount + 1 RETURNING id;"
    assert _out(cluster.psql(_as_agent(upd, None))) == ["2"]
    bad = cluster.psql(_as_agent("INSERT INTO sales VALUES (5, 'EU', 1);", None))
    assert bad.returncode != 0 and "row-level security" in bad.stderr
    ok = cluster.psql(_as_agent("INSERT INTO sales VALUES (6, 'US', 1);", None))
    assert ok.returncode == 0, ok.stderr
    # Moving a US row to EU fails the write check.
    bad = cluster.psql(_as_agent("UPDATE sales SET region = 'EU' WHERE id = 2;", None))
    assert bad.returncode != 0 and "row-level security" in bad.stderr
    # No delete right at all.
    bad = cluster.psql(_as_agent("DELETE FROM sales;", None))
    assert bad.returncode != 0 and "permission denied" in bad.stderr


@_pg_only
def test_real_refused_table_gets_nothing(
    oxigraph_tmp_path: Path, cluster: _Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_legacy_conflicts(monkeypatch)
    # (c) on a real database: the refused table stays unreadable.
    assert cluster.psql(_REGION_SQL).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/sales", {"columns": ["id"]})
    _approve(
        pg,
        "read",
        "table/sales",
        {"rows": "filter", "filter": {"column": "region", "value": "EU"}, "columns": ["id", "amount"]},
    )
    ddl = _ddl(pg)
    assert "-- REFUSED: public.sales:" in ddl
    r = cluster.psql(ddl)
    assert r.returncode == 0, r.stderr
    bad = cluster.psql(_as_agent("SELECT id FROM sales;", None))
    assert bad.returncode != 0 and "permission denied" in bad.stderr


@_pg_only
def test_real_same_rows_columns_merge(oxigraph_tmp_path: Path, cluster: _Cluster) -> None:
    # (d) A (all rows, id) + C (all rows, id, amount): id and amount on every row.
    assert cluster.psql(_REGION_SQL).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/sales", {"columns": ["id"]})
    _approve(pg, "read", "table/sales", {"columns": ["amount", "id"]})
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    got = _out(cluster.psql(_as_agent("SELECT id, amount FROM sales ORDER BY id;", None)))
    assert got == ["1|10", "2|20", "3|30", "4|40"]
    bad = cluster.psql(_as_agent("SELECT region FROM sales;", None))
    assert bad.returncode != 0 and "permission denied" in bad.stderr


@_pg_only
def test_real_link_table_hidden_behind_function(oxigraph_tmp_path: Path, cluster: _Cluster) -> None:
    # (e) the agent cannot read the link table, only its own linked rows.
    assert cluster.psql(_SETUP_SQL).returncode == 0
    pg = PermissionGraph()
    _approve(pg, "read", "table/deals", LINK_TABLE)
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    for q in ("SELECT * FROM account_team;", "SELECT account_id, member FROM account_team;"):
        bad = cluster.psql(_as_agent(q, "bob"))
        assert bad.returncode != 0 and "permission denied" in bad.stderr
    q = "SELECT name FROM deals ORDER BY name;"
    assert _out(cluster.psql(_as_agent(q, "bob"))) == ["d-globex"]
    assert _out(cluster.psql(_as_agent(q, "alice"))) == ["d-acme"]
    assert _out(cluster.psql(_as_agent(q, None))) == []
    # Other roles cannot call the function.
    fn = re.findall(r'"public"\."(rac_link_[0-9a-f]{16})"', _ddl(pg))[0]
    r = cluster.psql(f"SELECT has_function_privilege('public', 'public.{fn}()', 'EXECUTE');")
    assert r.stdout.strip() == "f"


@_pg_only
def test_real_recompile_drops_stale_rule(oxigraph_tmp_path: Path, cluster: _Cluster) -> None:
    # (f) a changed grant set changes the rule name; the old rule is dropped.
    assert cluster.psql(_REGION_SQL).returncode == 0
    pg = PermissionGraph()
    eu = _approve(pg, "read", "table/sales", _EU)
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    old = _rule("SELECT", _EU)
    pol = "SELECT policyname FROM pg_policies WHERE 'rac_upsell' = ANY(roles) ORDER BY 1;"
    assert cluster.psql(pol).stdout.split() == sorted([old, _base("SELECT")])

    _approve(pg, "read", "table/sales", _US)
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    new = _rule("SELECT", _EU, _US)
    assert new != old
    assert cluster.psql(pol).stdout.split() == sorted([new, _base("SELECT")])
    q = "SELECT id FROM sales ORDER BY id;"
    assert _out(cluster.psql(_as_agent(q, None))) == ["1", "2", "4"]

    pg.revoke_grant(eu.grant_id, "human:alice")
    r = cluster.psql(_ddl(pg))
    assert r.returncode == 0, r.stderr
    assert cluster.psql(pol).stdout.split() == sorted([_rule("SELECT", _US), _base("SELECT")])
    assert _out(cluster.psql(_as_agent(q, None))) == ["2"]
