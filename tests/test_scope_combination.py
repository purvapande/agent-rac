"""D1/D2: one grant filter, and the rule for several scopes on one table."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_rac import grants as G
from agent_rac.compiler import _active_verified_grants
from agent_rac.data_scope import COLUMN_NOT_ALLOWED, SCOPES_CONFLICT, DataScope
from agent_rac.graph import PermissionGraph
from agent_rac.row_scope import check_scoped_request
from agent_rac.scope_merge import merge_scopes, rows_digest

AGENT = "agent:upsell"
EU = {"rows": "filter", "filter": {"column": "region", "value": "EU"}}
US = {"rows": "filter", "filter": {"column": "region", "value": "US"}}


def _approve(
    pg: PermissionGraph,
    action: str,
    resource: str,
    scope: dict[str, Any] | None,
    **kw: Any,
) -> G.GrantNode:
    with G.proposer_for(pg, AGENT, "scanner", created_by="human:test") as by:
        p = pg.propose_grant(AGENT, action, resource, proposed_by=by, data_scope=scope)
    return pg.approve_grant(
        p.grant_id, "human:alice", execution_mode=kw.pop("mode", "standing"), data_scope=scope, **kw
    )


# ── scope_merge ───────────────────────────────────────────────────────────


def _s(**kw: Any) -> DataScope:
    return DataScope.model_validate(kw)


def test_merge_cases() -> None:
    a = _s(columns=["id"])
    b = _s(**EU, columns=["id", "ssn"])
    c = _s(columns=["id", "total"])
    d = _s(**US, columns=["id", "ssn"])
    assert not merge_scopes([a, b]).exact  # F: different rows and columns
    assert merge_scopes([a, c]).columns == {"id", "total"}  # same rows
    m = merge_scopes([b, d])  # same columns, rows add up
    assert m.exact and len(m.rows) == 2
    assert merge_scopes([_s(columns=["id"], **EU), c]).exact  # contained
    assert merge_scopes([a, b, _s(all_columns=True)]).exact  # all dominates
    assert merge_scopes([b, None]).scopes == (None,)  # whole table dominates
    assert rows_digest([a, b]) == rows_digest([None])


# ── approval ──────────────────────────────────────────────────────────────


def test_approval_refuses_different_columns_on_different_rows(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    with pytest.raises(G.DataScopeError) as exc:
        _approve(pg, "read", "table/people", {**EU, "columns": ["id", "ssn"]})
    assert exc.value.code == SCOPES_CONFLICT


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ({**EU, "columns": ["id"]}, {**US, "columns": ["id"]}),  # same columns
        ({"columns": ["id"]}, {"columns": ["id", "total"]}),  # same rows
        ({**EU, "columns": ["id"]}, {"columns": ["id", "total"]}),  # contained
    ],
)
def test_approval_accepts_clean_combinations(
    oxigraph_tmp_path: Path, first: dict[str, Any], second: dict[str, Any]
) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", first)
    _approve(pg, "read", "table/people", second)


def test_approval_ignores_other_tables_ended_and_approval_required(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    now = datetime.now(UTC)
    _approve(
        pg,
        "read",
        "table/people",
        {"columns": ["id"]},
        effective_from=now - timedelta(days=2),
        effective_until=now - timedelta(days=1),
    )
    _approve(pg, "read", "table/other", {"columns": ["id"]})
    _approve(pg, "read", "table/people", {"columns": ["id"]}, mode="require_human_approval")
    _approve(pg, "read", "table/people", {**EU, "columns": ["id", "ssn"]})


def test_approval_checks_write_group(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "write", "table/people", {"columns": ["id"]})
    with pytest.raises(G.DataScopeError):
        _approve(pg, "write", "table/people", {**EU, "columns": ["id", "ssn"]})


# ── runtime check uses the decision's grants, merged ───────────────────────


def test_runtime_merges_columns_of_matched_grants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(pg, "read", "table/people", {"columns": ["id", "total"]})
    assert check_scoped_request(pg, AGENT, "SELECT id, total FROM people").allowed
    dec = check_scoped_request(pg, AGENT, "SELECT ssn FROM people")
    assert dec.code == COLUMN_NOT_ALLOWED


def test_runtime_refuses_legacy_conflict(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(G.GrantStore, "_check_scope_combination", lambda *a, **k: None)
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(pg, "read", "table/people", {**EU, "columns": ["id", "ssn"]})
    dec = check_scoped_request(pg, AGENT, "SELECT id FROM people")
    assert not dec.allowed and dec.code == SCOPES_CONFLICT


def test_runtime_refuses_without_table_grant(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    dec = check_scoped_request(pg, AGENT, "SELECT secret FROM vault")
    assert not dec.allowed and dec.code == "ACCESS_DENIED"


def test_runtime_approval_required_is_not_allowed(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]}, mode="require_human_approval")
    dec = check_scoped_request(pg, AGENT, "SELECT id FROM people")
    assert dec.code == "APPROVAL_REQUIRED"


# ── the compiler and the decision count the same grants ────────────────────


def test_compiler_skips_revoked_and_expired_like_the_decision(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    now = datetime.now(UTC)
    live = _approve(pg, "read", "table/a", {"columns": ["id"]})
    gone = _approve(pg, "read", "table/b", {"columns": ["id"]})
    pg.revoke_grant(gone.grant_id, "human:alice")
    _approve(
        pg,
        "read",
        "table/c",
        {"columns": ["id"]},
        effective_from=now - timedelta(days=2),
        effective_until=now - timedelta(days=1),
    )
    ids = {g.grant_id for g in _active_verified_grants(pg, AGENT)}
    assert ids == {live.grant_id}
    for table, expect in (("a", "allow"), ("b", "deny"), ("c", "deny")):
        assert pg.evaluate_access(AGENT, "read", f"table/{table}") == expect
