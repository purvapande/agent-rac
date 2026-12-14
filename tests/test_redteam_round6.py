"""Red-team round 6: scope on supersede, whole-row references, table name spellings,
non-canonical IP literals (tests/test_oidc_ip_literals.py), and database checks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_rac.compiler import compile_postgres_grants
from agent_rac.data_scope import (
    COLUMN_NOT_ALLOWED,
    ROW_SCOPE_NOT_ENFORCED,
    SCOPES_CONFLICT,
    DataScope,
    RowFilter,
    RowScope,
)
from agent_rac.grants import DataScopeError, GrantStore
from agent_rac.graph import PermissionGraph
from agent_rac.identity import VerifiedLogin
from agent_rac.row_scope import (
    DatabaseKind,
    ScopedSession,
    ScopeRefusedError,
    check_scoped_request,
)
from agent_rac.scope_merge import table_rule_name
from agent_rac.signing import Ed25519Signer, generate_approver_keypair

AGENT = "agent:bot"
EU = DataScope(rows=RowScope.FILTER, filter=RowFilter(column="region", op="=", value="EU"), columns=["id"])


def _grant(pg: PermissionGraph, action: str, resource: str, scope: DataScope | None, **kw: Any):
    p = pg.propose_grant(AGENT, action, resource, proposed_by="scanner")
    return pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=scope, **kw)


# ── S1: superseding keeps the scope ────────────────────────────────────────


def test_supersede_keeps_scope(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    g = _grant(pg, "read", "table/orders", EU)
    new = pg.edit_and_supersede_grant(g.grant_id, "human:alice", execution_mode="standing", ttl_seconds=7200)
    assert new.data_scope == EU
    dec = check_scoped_request(pg, AGENT, "SELECT ssn FROM orders")
    assert not dec.allowed and dec.code == COLUMN_NOT_ALLOWED


def test_supersede_with_new_scope_and_signature(tmp_path: Path) -> None:
    priv, pub, _ = generate_approver_keypair()
    pg = PermissionGraph(
        store_path=tmp_path / "s",
        trusted_approver_keys=[pub],
        approval_signer=Ed25519Signer(priv),
        revocation_watermark_path=tmp_path / "wm",
    )
    g = _grant(pg, "read", "table/orders", EU)
    wider = DataScope(rows=RowScope.ALL, columns=["id", "region"])
    new = pg.edit_and_supersede_grant(g.grant_id, "human:alice", execution_mode="standing", data_scope=wider)
    assert new.data_scope == wider
    assert not new.tampered
    assert check_scoped_request(pg, AGENT, "SELECT region FROM orders").allowed


def test_supersede_runs_combination_check(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "read", "table/orders", DataScope(rows=RowScope.ALL, columns=["id"]))
    g2 = _grant(pg, "read", "table/orders", DataScope(rows=RowScope.ALL, columns=["id", "region"]))
    # Same rows, so the two combine; changing the second to other rows and columns does not.
    other = DataScope(rows=RowScope.FILTER, filter=RowFilter(column="region", op="=", value="EU"), columns=["id", "ssn"])
    with pytest.raises(DataScopeError) as exc:
        pg.edit_and_supersede_grant(g2.grant_id, "human:alice", execution_mode="standing", data_scope=other)
    assert exc.value.code == SCOPES_CONFLICT


# ── S2: whole-row and unknown qualifiers ───────────────────────────────────


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT public.orders FROM orders",
        "SELECT (public.orders).* FROM orders",
        "SELECT to_json(public.orders) FROM orders",
        "SELECT row_to_json(public.orders) FROM public.orders",
        "SELECT x.ssn FROM orders",
    ],
)
def test_whole_row_and_unknown_qualifiers_refused(tmp_path: Path, sql: str) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "read", "table/orders", DataScope(rows=RowScope.ALL, columns=["id"]))
    _grant(pg, "read", "table/public.orders", DataScope(rows=RowScope.ALL, columns=["id"]))
    dec = check_scoped_request(pg, AGENT, sql)
    assert not dec.allowed and dec.code == COLUMN_NOT_ALLOWED


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT o.id FROM orders o",
        "SELECT public.orders.id FROM orders",
        "SELECT s.id FROM (SELECT id FROM orders) s",
        "WITH c AS (SELECT id FROM orders) SELECT c.id FROM c",
    ],
)
def test_named_columns_still_allowed(tmp_path: Path, sql: str) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "read", "table/orders", DataScope(rows=RowScope.ALL, columns=["id"]))
    assert check_scoped_request(pg, AGENT, sql).allowed


# ── S3: "orders" and "public.orders" are one table ─────────────────────────


def _two_spellings(pg: PermissionGraph) -> None:
    _grant(pg, "read", "table/orders", DataScope(rows=RowScope.ALL, columns=["id"]))
    _grant(
        pg,
        "read",
        "table/public.orders",
        DataScope(rows=RowScope.FILTER, filter=RowFilter(column="region", op="=", value="EU"), columns=["id", "ssn"]),
    )


def test_approval_refuses_across_spellings(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    with pytest.raises(DataScopeError) as exc:
        _two_spellings(pg)
    assert exc.value.code == SCOPES_CONFLICT


def test_compiler_and_runtime_refuse_legacy_spellings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(GrantStore, "_check_scope_combination", lambda *a, **k: None)
    pg = PermissionGraph(store_path=tmp_path / "s")
    _two_spellings(pg)
    ddl = compile_postgres_grants(pg, AGENT)
    assert "-- REFUSED: public.orders:" in ddl
    assert '"ssn"' not in ddl
    for sql in ("SELECT ssn FROM public.orders", "SELECT id FROM orders"):
        dec = check_scoped_request(pg, AGENT, sql)
        assert not dec.allowed and dec.code == SCOPES_CONFLICT, sql


# ── S5: database checks ────────────────────────────────────────────────────


class _Cur:
    def __init__(self, rls_on: bool, policies: set[str]) -> None:
        self.description = [("id",)]
        self.rls_on, self.policies, self.checked = rls_on, policies, []
        self._row: Any = None

    def execute(self, sql: str, params: Any = None) -> None:
        if "rolsuper" in sql:
            self._row = (False,)
        elif "relrowsecurity" in sql:
            self.checked.append(params[0])
            self._row = (self.rls_on, params[0] in self.policies)
        else:
            self._row = (1,)

    def fetchone(self) -> Any:
        return self._row

    def fetchall(self) -> list[Any]:
        return [(1,)]

    def close(self) -> None:
        pass


class _Conn:
    def __init__(self, cur: _Cur) -> None:
        self.cur = cur

    def cursor(self) -> _Cur:
        return self.cur

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass


def _login() -> VerifiedLogin:
    return VerifiedLogin(
        issuer="https://idp.example.com",
        subject="alice",
        claims={"sub": "alice"},
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )


def test_setup_a_requires_row_security(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "read", "table/orders", DataScope(rows=RowScope.PERSON, setup="A", columns=["id"]))
    cur = _Cur(rls_on=False, policies=set())
    session = ScopedSession(_Conn(cur), pg, AGENT, login=_login(), database=DatabaseKind(kind="supabase"))
    with pytest.raises(ScopeRefusedError) as exc:
        session.run("SELECT id FROM orders")
    assert exc.value.code == ROW_SCOPE_NOT_ENFORCED
    cur.rls_on = True
    assert session.run("SELECT id FROM orders") == [(1,)]


def test_write_checks_insert_and_update_rules(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    scope = DataScope(rows=RowScope.FILTER, filter=RowFilter(column="region", op="=", value="EU"), columns=["id", "region"])
    _grant(pg, "write", "table/orders", scope)
    update = table_rule_name(AGENT, "UPDATE", [scope])
    insert = table_rule_name(AGENT, "INSERT", [scope])
    cur = _Cur(rls_on=True, policies={update})
    session = ScopedSession(_Conn(cur), pg, AGENT)
    with pytest.raises(ScopeRefusedError) as exc:
        session.run("INSERT INTO orders (id, region) VALUES (1, 'EU')")
    assert exc.value.code == ROW_SCOPE_NOT_ENFORCED
    cur.policies.add(insert)
    session.run("INSERT INTO orders (id, region) VALUES (1, 'EU')")
    assert {insert, update} <= set(cur.checked)
