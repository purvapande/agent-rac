"""Column scope through the local UI server (propose, approve, dashboard controls)."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.ui_server import create_ui_server

_HTML = Path(__file__).resolve().parent.parent / "src" / "agent_rac" / "ui_static" / "index.html"

_COLUMNS = {"columns": ["id", "status"]}


@pytest.fixture
def client(oxigraph_tmp_path: Path) -> Iterator[httpx.Client]:
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=5.0,
        ) as c:
            yield c
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _propose(client: httpx.Client, scope: dict | None, resource: str = "table/orders"):
    body: dict = {
        "subject": "agent:bot",
        "action": "read",
        "resource": resource,
        "execution_mode": "standing",
    }
    if scope is not None:
        body["data_scope"] = scope
    return client.post("/api/grants/propose", json=body)


def _approve(client: httpx.Client, grant_id: str, scope: dict | None = None):
    body: dict = {"execution_mode": "standing"}
    if scope is not None:
        body["data_scope"] = scope
    return client.post(f"/api/grants/{grant_id}/approve", json=body)


def test_propose_with_scope_returns_scope_and_summary(client: httpx.Client) -> None:
    r = _propose(client, _COLUMNS)
    assert r.status_code == 201
    g = r.json()
    assert g["requested_data_scope"]["columns"] == ["id", "status"]
    assert "rows" not in g["requested_data_scope"]
    assert g["data_scope"] is None
    assert "agent:bot may read table/orders" in g["scope_summary"]
    assert "id, status" in g["scope_summary"]

    listed = client.get("/api/grants").json()["grants"]
    assert listed[0]["scope_summary"] == g["scope_summary"]


def test_propose_without_scope_is_whole_table(client: httpx.Client) -> None:
    g = _propose(client, None).json()
    assert g["requested_data_scope"] is None
    assert "whole table" in g["scope_summary"]


def test_approve_with_final_scope_sets_data_scope(client: httpx.Client) -> None:
    gid = _propose(client, _COLUMNS).json()["grant_id"]
    r = _approve(client, gid, {"columns": ["id"]})
    assert r.status_code == 200
    g = r.json()
    assert g["data_scope"]["columns"] == ["id"]
    assert g["requested_data_scope"]["columns"] == ["id", "status"]


def test_approve_all_columns_on_purpose(client: httpx.Client) -> None:
    gid = _propose(client, _COLUMNS).json()["grant_id"]
    r = _approve(client, gid, {"all_columns": True})
    assert r.status_code == 200
    assert r.json()["data_scope"]["all_columns"] is True


def test_invalid_scope_is_a_400(client: httpx.Client) -> None:
    r = _propose(client, {"columns": ["a;b"]})
    assert r.status_code == 400
    assert r.json()["code"] == "DATA_SCOPE_INVALID"

    gid = _propose(client, _COLUMNS).json()["grant_id"]
    r2 = _approve(client, gid, {"columns": ["a;b"]})
    assert r2.status_code == 400
    assert r2.json()["code"] == "DATA_SCOPE_INVALID"


def test_approve_with_rows_key_is_refused(client: httpx.Client) -> None:
    gid = _propose(client, _COLUMNS).json()["grant_id"]
    r = _approve(client, gid, {"rows": "all", "columns": ["id"]})
    assert r.status_code == 400
    assert r.json()["code"] == "DATA_SCOPE_INVALID"


def test_scope_on_non_table_resource_is_a_400(client: httpx.Client) -> None:
    r = _propose(client, {"columns": ["id"]}, resource="file/reports/q4.csv")
    assert r.status_code == 400
    assert r.json()["code"] == "DATA_SCOPE_INVALID"


def test_dashboard_has_column_scope_controls_only() -> None:
    html = _HTML.read_text(encoding="utf-8")
    for needle in (
        "Only these columns. Every other column stays hidden, including columns added later.",
        "All columns, on purpose",
        "scope_summary",
        "data_scope",
    ):
        assert needle in html, needle
    for gone in ('-rows"', "setup-a", "setup-b", "link-column", "filter-column", "-person-box"):
        assert gone not in html, gone
