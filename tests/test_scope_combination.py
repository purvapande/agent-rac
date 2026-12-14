"""One grant filter, and how several column scopes on one table combine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from agent_rac import grants as G
from agent_rac.column_scope import check_scoped_request
from agent_rac.compiler import _active_verified_grants
from agent_rac.data_scope import COLUMN_NOT_ALLOWED, DataScope, merge_columns
from agent_rac.graph import PermissionGraph

AGENT = "agent:upsell"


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


# ── merge_columns ─────────────────────────────────────────────────────────


def test_merge_cases() -> None:
    a = DataScope(columns=["id"])
    b = DataScope(columns=["id", "ssn"])
    c = DataScope(columns=["id", "total"])
    assert merge_columns([a, c]) == DataScope(columns=["id", "total"])  # union
    assert merge_columns([a, b, c]) == DataScope(columns=["id", "ssn", "total"])
    assert merge_columns([a, DataScope(all_columns=True)]) == DataScope(all_columns=True)
    assert merge_columns([b, None]) is None  # whole table wins
    assert merge_columns([]) is None


# ── approval ──────────────────────────────────────────────────────────────


def test_approval_accepts_any_column_combination(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(pg, "read", "table/people", {"columns": ["id", "ssn"]})
    _approve(pg, "write", "table/people", {"columns": ["total"]})


# ── runtime check uses the decision's grants, merged ───────────────────────


def test_runtime_merges_columns_of_matched_grants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(pg, "read", "table/people", {"columns": ["id", "total"]})
    dec = check_scoped_request(pg, AGENT, "SELECT id, total FROM people")
    assert dec.allowed
    assert dec.tables[0].columns == ["id", "total"]
    assert len(dec.tables[0].grant_ids) == 2
    assert check_scoped_request(pg, AGENT, "SELECT ssn FROM people").code == COLUMN_NOT_ALLOWED


def test_runtime_whole_table_grant_allows_every_column(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(pg, "read", "table/people", None)
    assert check_scoped_request(pg, AGENT, "SELECT ssn FROM people").allowed


def test_runtime_ignores_ended_grants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    now = datetime.now(UTC)
    _approve(pg, "read", "table/people", {"columns": ["id"]})
    _approve(
        pg,
        "read",
        "table/people",
        {"columns": ["id", "ssn"]},
        effective_from=now - timedelta(days=2),
        effective_until=now - timedelta(days=1),
    )
    assert check_scoped_request(pg, AGENT, "SELECT id FROM people").allowed
    assert check_scoped_request(pg, AGENT, "SELECT ssn FROM people").code == COLUMN_NOT_ALLOWED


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
