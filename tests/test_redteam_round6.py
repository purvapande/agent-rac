"""Red-team round 6: scope on supersede, whole-row references, table name spellings,
and the database login check."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_rac.column_scope import ScopedSession, ScopeRefusedError, check_scoped_request
from agent_rac.data_scope import COLUMN_NOT_ALLOWED, PRIVILEGED_CONNECTION, DataScope
from agent_rac.graph import PermissionGraph
from agent_rac.signing import Ed25519Signer, generate_approver_keypair

AGENT = "agent:bot"
ID_ONLY = DataScope(columns=["id"])


def _grant(pg: PermissionGraph, action: str, resource: str, scope: DataScope | None, **kw: Any):
    p = pg.propose_grant(AGENT, action, resource, proposed_by="scanner")
    return pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=scope, **kw)


# ── S1: superseding keeps the scope ────────────────────────────────────────


def test_supersede_keeps_scope(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    g = _grant(pg, "read", "table/orders", ID_ONLY)
    new = pg.edit_and_supersede_grant(g.grant_id, "human:alice", execution_mode="standing", ttl_seconds=7200)
    assert new.data_scope == ID_ONLY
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
    g = _grant(pg, "read", "table/orders", ID_ONLY)
    wider = DataScope(columns=["id", "region"])
    new = pg.edit_and_supersede_grant(g.grant_id, "human:alice", execution_mode="standing", data_scope=wider)
    assert new.data_scope == wider
    assert not new.tampered
    assert check_scoped_request(pg, AGENT, "SELECT region FROM orders").allowed


def test_supersede_to_wider_columns_is_accepted(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "read", "table/orders", DataScope(columns=["id"]))
    g2 = _grant(pg, "read", "table/orders", DataScope(columns=["id", "region"]))
    other = DataScope(columns=["id", "ssn"])
    new = pg.edit_and_supersede_grant(
        g2.grant_id, "human:alice", execution_mode="standing", data_scope=other
    )
    assert new.data_scope == other
    assert check_scoped_request(pg, AGENT, "SELECT ssn FROM orders").allowed
    assert check_scoped_request(pg, AGENT, "SELECT region FROM orders").code == COLUMN_NOT_ALLOWED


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
    _grant(pg, "read", "table/orders", DataScope(columns=["id"]))
    _grant(pg, "read", "table/public.orders", DataScope(columns=["id"]))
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
    _grant(pg, "read", "table/orders", DataScope(columns=["id"]))
    assert check_scoped_request(pg, AGENT, sql).allowed


# ── S3: "orders" and "public.orders" are one table ─────────────────────────


def _two_spellings(pg: PermissionGraph) -> None:
    _grant(pg, "read", "table/orders", DataScope(columns=["id"]))
    _grant(pg, "read", "table/public.orders", DataScope(columns=["id", "region"]))


@pytest.mark.parametrize("table", ["orders", "public.orders"])
def test_spellings_combine_their_columns(tmp_path: Path, table: str) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _two_spellings(pg)
    dec = check_scoped_request(pg, AGENT, f"SELECT id, region FROM {table}")
    assert dec.allowed, dec.message
    assert dec.tables[0].columns == ["id", "region"]
    assert len(dec.tables[0].grant_ids) == 2
    refused = check_scoped_request(pg, AGENT, f"SELECT ssn FROM {table}")
    assert not refused.allowed and refused.code == COLUMN_NOT_ALLOWED


def test_other_schema_is_not_the_same_table(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "read", "table/orders", DataScope(columns=["id"]))
    dec = check_scoped_request(pg, AGENT, "SELECT id FROM sales.orders")
    assert not dec.allowed and dec.code == "ACCESS_DENIED"


# ── S5: database login check ───────────────────────────────────────────────


class _Cur:
    def __init__(self, owned: set[str]) -> None:
        self.description = [("id",)]
        self.owned, self.checked = owned, []
        self._row: Any = None

    def execute(self, sql: str, params: Any = None) -> None:
        if "rolsuper" in sql:
            self._row = (False,)
        elif "relforcerowsecurity" in sql:
            self.checked.append(params)
            self._row = (params[1] in self.owned,)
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


def test_owner_check_covers_every_table_touched(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    _grant(pg, "write", "table/orders", DataScope(columns=["id", "region"]))
    _grant(pg, "read", "table/regions", None)
    cur = _Cur(owned={"regions"})
    session = ScopedSession(_Conn(cur), pg, AGENT)
    sql = "INSERT INTO orders (id, region) SELECT 1, r.name FROM regions r"
    with pytest.raises(ScopeRefusedError) as exc:
        session.run(sql)
    assert exc.value.code == PRIVILEGED_CONNECTION
    assert ("public", "orders") in cur.checked and ("public", "regions") in cur.checked
    cur.owned.clear()
    assert session.run(sql) == [(1,)]
