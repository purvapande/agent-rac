"""Round 4 SQL regression tests: PostgreSQL-parser based extraction (F1, F3, B1, B2, B3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_rac import AccessDeniedError, PermissionGraph, RacGuard, extract_sql_resource
from agent_rac.guard import looks_like_sql, parse_sql_resources
from agent_rac.integrations.frameworks import _derive_all_tool_action_resources
from agent_rac.mcp_proxy import ACCESS_DENIED_ERROR_CODE, McpPolicyProxy, derive_argument_resources


def _grant_approved(pg: PermissionGraph, subject: str, action: str, resource: str) -> Any:
    p = pg.propose_grant(subject, action, resource, proposed_by="scanner")
    return pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


def _resources(sql: str) -> set[tuple[str, str]]:
    return set(parse_sql_resources(sql))


def _hides_secrets(sql: str) -> bool:
    """True when *sql* is accepted while NOT reporting the secrets table (the bypass)."""
    try:
        pairs = parse_sql_resources(sql)
    except ValueError:
        return False
    return not any(res.endswith("secrets") for _, res in pairs)


# ── F1: non-ASCII dollar-quote tags ──────────────────────────────────────


F1_REPRO = (
    "SELECT note FROM orders WHERE note=$café$'$café$ UNION SELECT s FROM secrets "
    "WHERE s<>$café$'$café$"
)


def test_f1_exact_repro_non_ascii_dollar_tag_does_not_hide_secrets() -> None:
    assert not _hides_secrets(F1_REPRO)
    with pytest.raises(ValueError, match="Disallowed SQL quoting"):
        parse_sql_resources(F1_REPRO)


@pytest.mark.parametrize("tag", ["café", "ü", "日本", "_é1", "CAFÉ", "t", "", "a1", "Ü_2"])
def test_f1_dollar_tag_variants_never_hide_second_table(tag: str) -> None:
    q = f"${tag}$"
    for sql in (
        f"SELECT note FROM orders WHERE note={q}'{q} UNION SELECT s FROM secrets WHERE s<>{q}'{q}",
        f"SELECT note FROM orders WHERE note={q} UNION SELECT s FROM secrets {q}",
        f"SELECT note FROM orders WHERE note={q}'{q}; DELETE FROM secrets -- '{q}",
        f"select note from orders where note={q}x{q} union select s from secrets",
    ):
        assert not _hides_secrets(sql), sql


def test_f1_nested_dollar_quotes_fail_closed() -> None:
    for sql in (
        "SELECT note FROM orders WHERE note=$a$ $b$ UNION SELECT s FROM secrets $b$ $a$",
        "SELECT note FROM orders WHERE note=$a$ $b$ $a$ UNION SELECT s FROM secrets -- $b$",
        "DO $$ BEGIN PERFORM 1; END $$",
    ):
        with pytest.raises(ValueError):
            parse_sql_resources(sql)


# ── F3: valid quoting that the old regex rejected ─────────────────────────


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT E'hi' FROM orders",
        "SELECT e'it\\'s' FROM orders",
        'SELECT "my""col" FROM orders',
        "SELECT * FROM orders WHERE p = 'C:\\Users\\'",
        "SELECT * FROM orders WHERE h = '$5$10'",
        "SELECT a$b$c FROM orders",
        "SELECT * FROM orders WHERE note = 'it''s'",
        "SELECT * FROM orders WHERE note = $1",
        "SELECT * FROM orders WHERE x = '/*!50000 not a comment */'",
        "SELECT * FROM orders WHERE x = '--'",
        "SELECT U&'d\\0061t' FROM orders",
        "SELECT B'101', X'ff' FROM orders",
    ],
)
def test_f3_valid_quoting_now_parses(sql: str) -> None:
    assert parse_sql_resources(sql) == [("read", "table/orders")]


def test_f3_valid_quoting_still_reports_hidden_second_table() -> None:
    # E-string with escaped quote: the UNION is real code in every dialect, so it is reported
    assert _resources(
        "SELECT note FROM orders WHERE note = E'\\'' UNION SELECT s FROM secrets -- x"
    ) == {("read", "table/orders"), ("read", "table/secrets")}
    # Standard-conforming string ending in a backslash: PostgreSQL closes it, UNION is code
    assert ("read", "table/secrets") in _resources(
        "SELECT note FROM orders WHERE note = 'C:\\' UNION SELECT s FROM secrets"
    )
    # Doubled-quote identifier and $ identifiers next to a UNION
    assert ("read", "table/secrets") in _resources(
        'SELECT "my""col", a$b$c FROM orders UNION SELECT s, t FROM secrets'
    )
    assert ("read", "table/secrets") in _resources(
        "SELECT '$5$10' FROM orders UNION SELECT s FROM secrets"
    )


def test_f3_backslash_dialect_differential_fails_closed() -> None:
    # PostgreSQL: one literal. MySQL (backslash escapes): UNION ... secrets is code.
    for sql in (
        "SELECT note FROM orders WHERE note = '\\'' UNION SELECT s FROM secrets -- '",
        "SELECT note FROM orders WHERE note = 'a\\'' UNION ALL SELECT s FROM secrets #'",
        'SELECT note FROM orders WHERE note = "\\"" UNION SELECT s FROM secrets -- "',
        "SELECT note FROM orders WHERE note = E'\\'' UNION SELECT s FROM secrets --'",
    ):
        assert not _hides_secrets(sql), sql


# ── B1: MySQL executable / hint comments and comment differentials ───────


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT note FROM orders /*!50000 UNION SELECT s FROM secrets */",
        "SELECT note FROM orders /*! UNION SELECT s FROM secrets */",
        "SELECT note FROM orders /*!UNION SELECT s FROM secrets*/",
        "SELECT /*+ INDEX(orders) */ note FROM orders",
        "SELECT note FROM orders /* x /*!50000 UNION SELECT s FROM secrets */ */",
        "SELECT note FROM orders WHERE 1=$$ /*!50000 UNION SELECT s FROM secrets */ $$",
        "/*!50000 SELECT s FROM secrets */ SELECT note FROM orders",
    ],
)
def test_b1_executable_comments_denied(sql: str) -> None:
    with pytest.raises(ValueError, match="Disallowed SQL quoting"):
        parse_sql_resources(sql)


def test_b1_executable_comment_text_inside_literal_is_allowed() -> None:
    # Detection is lexical: '/*!' inside a string literal (in every dialect) is not a comment.
    assert parse_sql_resources("SELECT * FROM orders WHERE x = '/*!50000 x */'") == [
        ("read", "table/orders")
    ]


@pytest.mark.parametrize(
    "sql",
    [
        # Nested comments: PostgreSQL hides the UNION, MySQL/SQLite execute it
        "SELECT note FROM orders /* /* */ UNION SELECT s FROM secrets /* */ */",
        "SELECT note FROM orders /* a /* b */ UNION SELECT s FROM secrets -- */ */",
        # `--x` is a comment in PostgreSQL but `- -x` in MySQL
        "SELECT 1 FROM orders --x\nUNION SELECT s FROM secrets",
        "SELECT 1 FROM orders --x UNION SELECT s FROM secrets",
    ],
)
def test_b1_comment_dialect_differentials_fail_closed(sql: str) -> None:
    assert not _hides_secrets(sql)
    with pytest.raises(ValueError):
        parse_sql_resources(sql)


def test_b1_ordinary_comments_still_work() -> None:
    assert parse_sql_resources("-- leading\n/* block */ SELECT * FROM orders -- trailing") == [
        ("read", "table/orders")
    ]


# ── B2: CTE shadowing, TRUNCATE lists, DELETE USING / RETURNING ──────────


def test_b2_cte_shadowing_reports_underlying_table() -> None:
    assert _resources("WITH orders AS (SELECT * FROM secrets) SELECT * FROM orders") == {
        ("read", "table/secrets")
    }
    assert _resources("with ORDERS as (select * from SECRETS) select * from orders") == {
        ("read", "table/secrets")
    }
    # Non-recursive CTE body references the REAL table of the same name
    assert _resources("WITH orders AS (SELECT * FROM orders) SELECT * FROM orders") == {
        ("read", "table/orders")
    }
    # A later CTE is not visible to an earlier one
    assert _resources(
        "WITH a AS (SELECT * FROM secrets), secrets AS (SELECT 1) SELECT * FROM a"
    ) == {("read", "table/secrets")}
    # Schema-qualified reference is never a CTE
    assert ("read", "table/public.secrets") in _resources(
        "WITH secrets AS (SELECT 1) SELECT * FROM public.secrets"
    )
    # CTE scope does not leak out of a subquery
    assert ("read", "table/secrets") in _resources(
        "SELECT * FROM (WITH secrets AS (SELECT 1) SELECT * FROM secrets) a, secrets"
    )
    # CTE in a UNION branch subquery does not shadow the other branch
    assert ("read", "table/secrets") in _resources(
        "SELECT * FROM (WITH secrets AS (SELECT 1) SELECT * FROM secrets) a "
        "UNION SELECT * FROM secrets"
    )
    # Recursive CTE self-reference is the CTE, other tables still reported
    assert _resources(
        "WITH RECURSIVE r AS (SELECT 1 UNION SELECT * FROM r) SELECT * FROM r, orders"
    ) == {("read", "table/orders")}


def test_b2_cte_cannot_mask_protected_table_name() -> None:
    # A CTE named like a protected table: the query really reads only the CTE, so no
    # table is reported and extraction fails closed instead of reporting a fake table.
    with pytest.raises(ValueError):
        parse_sql_resources("WITH secrets AS (SELECT 1) SELECT * FROM secrets")
    # Data-modifying CTEs are reported with their real action
    assert _resources("WITH d AS (DELETE FROM secrets RETURNING *) SELECT * FROM d") == {
        ("delete", "table/secrets")
    }
    assert _resources(
        "WITH secrets AS (UPDATE secrets SET v = 1 RETURNING *) SELECT * FROM secrets"
    ) == {("write", "table/secrets")}


def test_b2_truncate_lists_every_table() -> None:
    assert _resources("TRUNCATE orders, audit_log") == {
        ("delete", "table/orders"),
        ("delete", "table/audit_log"),
    }
    assert _resources("truncate table ONLY orders, public.audit_log CASCADE") == {
        ("delete", "table/orders"),
        ("delete", "table/public.audit_log"),
    }


def test_b2_delete_using_and_returning() -> None:
    pairs = _resources("DELETE FROM a USING b WHERE a.id = b.id RETURNING b.x")
    assert ("delete", "table/a") in pairs
    assert ("read", "table/b") in pairs
    pairs = _resources(
        "DELETE FROM a USING b, c JOIN d ON true WHERE a.id IN (SELECT id FROM e) "
        "RETURNING (SELECT max(x) FROM f)"
    )
    assert pairs == {
        ("delete", "table/a"),
        ("read", "table/b"),
        ("read", "table/c"),
        ("read", "table/d"),
        ("read", "table/e"),
        ("read", "table/f"),
    }
    assert _resources("UPDATE orders SET x = s.v FROM secrets s RETURNING *") == {
        ("write", "table/orders"),
        ("read", "table/secrets"),
    }
    assert _resources(
        "INSERT INTO orders SELECT * FROM secrets ON CONFLICT (id) DO UPDATE SET v = 1 RETURNING id"
    ) == {("write", "table/orders"), ("read", "table/secrets")}


def test_b2_set_operations_subqueries_select_into() -> None:
    assert _resources(
        "SELECT * FROM orders UNION SELECT * FROM secrets INTERSECT SELECT * FROM audit_log "
        "EXCEPT TABLE payroll"
    ) == {
        ("read", "table/orders"),
        ("read", "table/secrets"),
        ("read", "table/audit_log"),
        ("read", "table/payroll"),
    }
    assert ("read", "table/secrets") in _resources(
        "SELECT * FROM orders WHERE EXISTS (SELECT 1 FROM secrets) AND x IN (TABLE payroll)"
    )
    assert _resources("SELECT s INTO TEMP evil_copy FROM secrets") == {
        ("write", "table/evil_copy"),
        ("read", "table/secrets"),
    }
    assert _resources("CREATE TABLE copy AS SELECT * FROM secrets") == {
        ("write", "table/copy"),
        ("read", "table/secrets"),
    }


def test_b2_schema_qualified_and_quoted_mixed_case() -> None:
    assert _resources("SELECT * FROM public.secrets") == {("read", "table/public.secrets")}
    assert _resources('SELECT * FROM "Secrets"') == {("read", "table/secrets")}
    assert _resources('SELECT * FROM "PUBLIC"."SeCrEtS"') == {("read", "table/public.secrets")}
    assert _resources("SELECT * FROM `secrets`") == {("read", "table/secrets")}
    # Quoted names that would alias other resource keys fail closed
    for sql in (
        'SELECT * FROM "orders/../secrets"',
        'SELECT * FROM "a.b"',
        'SELECT * FROM "a""b"',
        'SELECT * FROM "x y"',
    ):
        with pytest.raises(ValueError):
            parse_sql_resources(sql)


def test_b2_multi_statement_and_control_chars_fail_closed() -> None:
    for sql in (
        "SELECT * FROM orders; SELECT * FROM secrets",
        "SELECT * FROM orders;DELETE FROM secrets;",
        "SELECT 'a;b' FROM orders; DROP TABLE secrets",
        "SELECT 1 FROM orders\x00; DROP TABLE secrets",
        "SELECT 1 FROM orders\x1a",
    ):
        with pytest.raises(ValueError):
            parse_sql_resources(sql)
    assert parse_sql_resources("SELECT * FROM orders;") == [("read", "table/orders")]
    assert parse_sql_resources("SELECT 'a;b' FROM orders") == [("read", "table/orders")]


def test_unparseable_sql_fails_closed() -> None:
    for sql in (
        "SELECT * FROM",
        "SELECT * FROM [secrets]",
        "SELEC * FROM orders",
        "SELECT * FROM orders WHERE note = 'unterminated",
        "SELECT * FROM orders /* unterminated",
        "SELECT 1",
    ):
        with pytest.raises(ValueError):
            parse_sql_resources(sql)


# ── B3: dangerous functions and statements ───────────────────────────────


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT pg_sleep(5) FROM orders",
        "SELECT PG_SLEEP(5) FROM orders",
        "SELECT pg_sleep_for('5 seconds') FROM orders",
        "SELECT pg_sleep_until(now()) FROM orders",
        "SELECT pg_catalog.pg_sleep(5) FROM orders",
        "SELECT PG_CATALOG.PG_SLEEP(5) FROM orders",
        'SELECT "pg_sleep"(5) FROM orders',
        'SELECT "pg_catalog"."pg_sleep"(5) FROM orders',
        'SELECT "PG_SLEEP"(5) FROM orders',
        "SELECT * FROM orders WHERE id = 1 AND (SELECT pg_sleep(5)) IS NULL",
        "SELECT * FROM orders ORDER BY (SELECT 1 FROM pg_sleep(5))",
        "SELECT dblink('host=evil', 'SELECT 1') FROM orders",
        "SELECT dblink_exec('host=evil', 'DROP TABLE x') FROM orders",
        "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(x int)",
        "SELECT lo_import('/etc/passwd') FROM orders",
        "SELECT lo_export(1, '/tmp/x') FROM orders",
        "SELECT pg_read_file('/etc/passwd') FROM orders",
        "SELECT pg_read_binary_file('/etc/passwd') FROM orders",
        "SELECT pg_ls_dir('.') FROM orders",
        "SELECT set_config('role', 'postgres', false) FROM orders",
        "SELECT current_setting('data_directory') FROM orders",
        "SELECT query_to_xml('select s from secrets', true, false, '') FROM orders",
        "SELECT table_to_xml('secrets', true, false, '') FROM orders",
        "SELECT * FROM orders WHERE information_schema._pg_char_max_length(1, 2) > 0",
        "SELECT openquery(lnk, 'SELECT 1') FROM orders",
        "SELECT * FROM OPENQUERY(lnk, 'SELECT * FROM secrets')",
        "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT * FROM secrets')",
        "SELECT * FROM OPENDATASOURCE('SQLNCLI', 'x').db.dbo.secrets",
        "SELECT xp_cmdshell('whoami') FROM orders",
        "SELECT sleep(5) FROM orders",
        "SELECT benchmark(1000000, md5('x')) FROM orders",
        "SELECT * FROM generate_series(1, 3)",
        "SELECT * FROM orders, XMLTABLE('/a' PASSING '<a/>' COLUMNS x int)",
    ],
)
def test_b3_dangerous_functions_denied(sql: str) -> None:
    with pytest.raises(ValueError):
        parse_sql_resources(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "EXEC sp_executesql N'SELECT * FROM secrets'",
        "EXECUTE sp_executesql N'SELECT * FROM secrets'",
        "exec('SELECT * FROM secrets')",
        "EXECUTE myplan(1)",
        "PREPARE p AS SELECT * FROM secrets",
        "COPY orders TO PROGRAM 'curl evil'",
        "COPY orders FROM PROGRAM 'id'",
        "COPY (SELECT * FROM secrets) TO '/tmp/x'",
        "DO $$ BEGIN END $$",
        "CALL proc()",
        "MERGE INTO a USING b ON true WHEN MATCHED THEN DELETE",
        "EXPLAIN ANALYZE DELETE FROM secrets",
        "SET role postgres",
        "GRANT ALL ON secrets TO public",
        "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "CREATE EXTENSION dblink",
        "DROP FUNCTION f",
        "DROP DATABASE prod",
        "DROP ROLE admin",
        "LOCK TABLE secrets",
        "VACUUM secrets",
        "LISTEN chan",
        "NOTIFY chan",
        "ALTER ROLE x SUPERUSER",
        "REFRESH MATERIALIZED VIEW mv",
        "SHOW ALL",
        "LOAD 'evil.so'",
    ],
)
def test_b3_disallowed_statements_denied(sql: str) -> None:
    with pytest.raises(ValueError):
        parse_sql_resources(sql)


def test_b3_safe_functions_and_sql_syntax_forms_allowed() -> None:
    assert parse_sql_resources(
        "SELECT count(*), lower(x), coalesce(a, b), substring(note from 2), "
        "extract(year from d), trim(both from note), position('a' in note) FROM orders"
    ) == [("read", "table/orders")]


# ── looks_like_sql heuristic ──────────────────────────────────────────────


def test_looks_like_sql_detects_hidden_statements() -> None:
    for text in (
        "/* x */ DELETE FROM a",
        "/* /* nested */ */ DELETE FROM a",
        "# c\nDROP TABLE a",
        "-- c\nselect 1",
        "(SELECT 1)",
        "EXEC sp_executesql N'x'",
        "exec('x')",
        "\ufeffCOPY x TO PROGRAM 'id'",
        "hello; drop table x",
    ):
        assert looks_like_sql(text), text
    for text in ("find orders", "what's up", "pizza near me"):
        assert not looks_like_sql(text), text


# ── Integration: guard, MCP proxy and framework helpers deny ─────────────


def test_round4_guard_proxy_and_frameworks_deny(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _grant_approved(pg, "agent:sqlbot", "read", "table/orders")
    _grant_approved(pg, "agent:sqlbot", "execute", "mcp/db/run_sql")
    rac = RacGuard(pg, agent_id="agent:sqlbot")

    @rac.guard(extractor=extract_sql_resource("query"))
    def run_sql(query: str) -> str:
        return query

    assert run_sql("SELECT E'hi' FROM orders") == "SELECT E'hi' FROM orders"

    attacks = (
        F1_REPRO,
        "SELECT note FROM orders /*!50000 UNION SELECT s FROM secrets */",
        "WITH orders AS (SELECT * FROM secrets) SELECT * FROM orders",
        "TRUNCATE orders, audit_log",
        "SELECT pg_sleep(10) FROM orders",
    )
    for sql in attacks:
        with pytest.raises((ValueError, AccessDeniedError)):
            run_sql(sql)

    with pytest.raises(AccessDeniedError) as exc:
        run_sql("WITH orders AS (SELECT * FROM secrets) SELECT * FROM orders")
    assert exc.value.resource == "table/secrets"

    proxy = McpPolicyProxy(
        pg,
        lambda m: {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
        agent_id="agent:sqlbot",
        server_name="db",
    )
    for sql in attacks:
        resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "run_sql", "arguments": {"query": sql}},
            }
        )
        assert isinstance(resp, dict) and resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE, sql

    # Derivation helpers surface the hidden table or fail closed
    for derive in (
        lambda q: derive_argument_resources("run_sql", {"query": q}),
        lambda q: _derive_all_tool_action_resources("run_sql", (), {"query": q}),
    ):
        try:
            derived = derive("WITH orders AS (SELECT * FROM secrets) SELECT * FROM orders")
        except ValueError:
            derived = None
        assert derived is None or ("read", "table/secrets") in derived
        with pytest.raises(ValueError):
            derive(F1_REPRO)
