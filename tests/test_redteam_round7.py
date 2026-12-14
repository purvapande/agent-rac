"""Red-team round 7: columns used without being named, subquery names that shadow a
schema, and screening on supersede (protected hosts: tests/test_permission_system_hosts.py)."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_rac.data_scope import COLUMN_NOT_ALLOWED, DataScope, RowFilter, RowScope
from agent_rac.graph import PermissionGraph
from agent_rac.row_scope import check_scoped_request
from agent_rac.ui_server import create_ui_server

AGENT = "agent:bot"


@pytest.fixture
def scoped(tmp_path: Path) -> PermissionGraph:
    pg = PermissionGraph(store_path=tmp_path / "s")
    p = pg.propose_grant(AGENT, "write", "table/orders", proposed_by="scanner")
    pg.approve_grant(
        p.grant_id,
        "human:alice",
        execution_mode="standing",
        data_scope=DataScope(rows=RowScope.ALL, columns=["id"]),
    )
    return pg


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT o.id FROM orders o NATURAL JOIN (VALUES ('123-45-6789')) AS probe(ssn)",
        "SELECT o.id FROM orders o JOIN (VALUES ('123-45-6789')) AS probe(ssn) USING (ssn)",
        "INSERT INTO orders (id) VALUES (1) ON CONFLICT (ssn) DO NOTHING",
        "INSERT INTO orders (id) VALUES (1) ON CONFLICT ON CONSTRAINT orders_ssn_key DO NOTHING",
        "SELECT public.orders FROM orders, (SELECT 1) AS public",
    ],
)
def test_columns_used_without_naming_them_refused(scoped: PermissionGraph, sql: str) -> None:
    dec = check_scoped_request(scoped, AGENT, sql)
    assert not dec.allowed and dec.code == COLUMN_NOT_ALLOWED


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO orders (id) VALUES (1) ON CONFLICT (id) DO NOTHING",
        "SELECT o.id FROM orders o JOIN (VALUES (1)) AS p(id) USING (id)",
    ],
)
def test_listed_columns_in_join_and_conflict_allowed(scoped: PermissionGraph, sql: str) -> None:
    assert check_scoped_request(scoped, AGENT, sql).allowed


# ── Supersede: screening and scope ─────────────────────────────────────────


def _proposer(pg: PermissionGraph, subject: str) -> str:
    return pg.start_onboarding_session(subject, created_by="human:test").agent_id


def _flagged(pg: PermissionGraph) -> Any:
    g = pg.propose_grant("agent:a", "delete", "table/orders", proposed_by=_proposer(pg, "agent:a"))
    assert g.recommendation == "reject"
    return g


def test_supersede_to_permission_system_refused(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    g = pg.propose_grant("agent:a", "read", "table/orders", proposed_by="scanner")
    with pytest.raises(PermissionError):
        pg.edit_and_supersede_grant(
            g.grant_id, "human:alice", resource="permissions/grants", execution_mode="standing"
        )


def test_supersede_of_flagged_proposal_is_logged(tmp_path: Path) -> None:
    pg = PermissionGraph(store_path=tmp_path / "s")
    g = _flagged(pg)
    new = pg.edit_and_supersede_grant(
        g.grant_id, "human:alice", execution_mode="standing", acknowledge_recommendation=True
    )
    overrides = [r for r in pg.decision_log.records() if r.get("record_type") == "approval_override"]
    assert overrides and overrides[-1]["grant_id"] == new.grant_id
    assert overrides[-1]["supersedes"] == g.grant_id and overrides[-1]["acknowledged"] is True


@pytest.fixture
def ui(tmp_path: Path) -> Any:
    graph = PermissionGraph(store_path=tmp_path / "s")
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with httpx.Client(base_url=base, headers={"X-RAC-Token": server.auth_token}, timeout=5.0) as c:
            yield c, graph
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_dashboard_supersede_needs_acknowledgement(ui: Any) -> None:
    client, graph = ui
    g = _flagged(graph)
    first = client.post(f"/api/grants/{g.grant_id}/supersede", json={"execution_mode": "standing"})
    assert first.status_code == 409 and first.json()["code"] == "acknowledge_required"
    ok = client.post(
        f"/api/grants/{g.grant_id}/supersede",
        json={"execution_mode": "standing", "acknowledge_recommendation": True},
    )
    assert ok.status_code == 200, ok.text


def test_dashboard_supersede_passes_data_scope(ui: Any) -> None:
    client, graph = ui
    g = graph.propose_grant("agent:a", "read", "table/orders", proposed_by=_proposer(graph, "agent:a"))
    scope = DataScope(rows=RowScope.FILTER, filter=RowFilter(column="region", op="=", value="EU"), columns=["id"])
    r = client.post(
        f"/api/grants/{g.grant_id}/supersede",
        json={"execution_mode": "standing", "data_scope": scope.model_dump(mode="json")},
    )
    assert r.status_code == 200, r.text
    assert graph.get_grant(r.json()["grant_id"]).data_scope == scope
