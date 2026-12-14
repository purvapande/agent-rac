"""Regression tests for the round-5 red-team findings (code fixes only)."""

from __future__ import annotations

import pathlib
from typing import Any, ClassVar

import pytest

from agent_rac import PermissionGraph
from agent_rac.data_scope import DataScope, RowScope
from agent_rac.grants import DataScopeError
from agent_rac.identity import IdentityError, OidcLoginConfig, _is_allowed_url
from agent_rac.mcp_discovery import McpDiscoveryError, McpServerConfig, list_server_tools
from agent_rac.paths import canonical_code_path
from agent_rac.row_scope import ScopedSession, ScopeRefusedError, check_scoped_request


@pytest.fixture
def pg(tmp_path: pathlib.Path) -> PermissionGraph:
    return PermissionGraph(store_path=tmp_path / "s")


def _grant(pg: PermissionGraph, agent: str, action: str, res: str, **kw: Any) -> None:
    p = pg.propose_grant(agent, action, res, proposed_by="scanner")
    pg.approve_grant(p.grant_id, "human:alice", **kw)


class _Cur:
    description: ClassVar[list[tuple[str]]] = [("s",)]

    def __init__(self) -> None:
        self.ran: list[str] = []

    def execute(self, sql: str, params: Any = None) -> None:
        self.ran.append(sql)

    def fetchone(self) -> tuple[bool]:
        return (False,)

    def fetchall(self) -> list[tuple[str]]:
        return [("TOPSECRET",)]

    def close(self) -> None:
        pass


class _Conn:
    def __init__(self) -> None:
        self.cur = _Cur()

    def cursor(self) -> _Cur:
        return self.cur

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass


def test_r1_scoped_session_runs_the_table_check_first(pg: PermissionGraph) -> None:
    conn = _Conn()
    with pytest.raises(ScopeRefusedError) as exc:
        ScopedSession(conn, pg, "agent:bot").run("SELECT * FROM secrets")
    assert exc.value.code == "ACCESS_DENIED"
    assert conn.cur.ran == []  # nothing reached the database


def test_r1_approval_required_grant_is_not_run(pg: PermissionGraph) -> None:
    _grant(
        pg,
        "agent:c",
        "read",
        "table/orders",
        execution_mode="require_human_approval",
        data_scope=DataScope(rows=RowScope.ALL, all_columns=True),
    )
    with pytest.raises(ScopeRefusedError) as exc:
        ScopedSession(_Conn(), pg, "agent:c").run("SELECT ssn FROM orders")
    assert exc.value.code == "APPROVAL_REQUIRED"


def test_r1_allowed_query_still_runs(pg: PermissionGraph) -> None:
    _grant(
        pg,
        "agent:c",
        "read",
        "table/orders",
        execution_mode="standing",
        data_scope=DataScope(rows=RowScope.ALL, columns=["id"]),
    )
    assert ScopedSession(_Conn(), pg, "agent:c").run("SELECT id FROM orders") == [("TOPSECRET",)]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT public.orders.ssn FROM orders",
        "SELECT db.public.orders.ssn FROM orders",
        "SELECT public.orders.ssn FROM public.orders",
        "SELECT x.y.ssn FROM orders",
        "INSERT INTO orders (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET ssn = 'x'",
    ],
)
def test_r2_column_scope_bypasses_refused(pg: PermissionGraph, sql: str) -> None:
    _grant(
        pg,
        "agent:w",
        "write",
        "table/orders",
        execution_mode="standing",
        data_scope=DataScope(rows=RowScope.ALL, columns=["id"]),
    )
    _grant(
        pg,
        "agent:w",
        "write",
        "table/public.orders",
        execution_mode="standing",
        data_scope=DataScope(rows=RowScope.ALL, columns=["id"]),
    )
    assert check_scoped_request(pg, "agent:w", sql).allowed is False


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT public.orders.id FROM orders",
        "INSERT INTO orders (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET id = excluded.id",
    ],
)
def test_r2_listed_columns_still_allowed(pg: PermissionGraph, sql: str) -> None:
    _grant(
        pg,
        "agent:w",
        "write",
        "table/orders",
        execution_mode="standing",
        data_scope=DataScope(rows=RowScope.ALL, columns=["id"]),
    )
    assert check_scoped_request(pg, "agent:w", sql).allowed is True


def test_r3_requested_all_columns_needs_explicit_approval(pg: PermissionGraph) -> None:
    p = pg.propose_grant(
        "agent:req",
        "read",
        "table/customers",
        proposed_by="scanner",
        data_scope=DataScope(rows=RowScope.ALL, all_columns=True),
    )
    with pytest.raises(DataScopeError):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    g = pg.approve_grant(
        p.grant_id,
        "human:alice",
        execution_mode="standing",
        data_scope=DataScope(rows=RowScope.ALL, all_columns=True),
    )
    assert g.data_scope is not None and g.data_scope.all_columns


def test_r3_requested_column_list_is_still_inherited(pg: PermissionGraph) -> None:
    p = pg.propose_grant(
        "agent:req",
        "read",
        "table/customers",
        proposed_by="scanner",
        data_scope=DataScope(rows=RowScope.ALL, columns=["id"]),
    )
    g = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert g.data_scope is not None and g.data_scope.columns == ["id"]


def test_r4_project_http_server_cannot_reach_metadata() -> None:
    for url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/mcp",
        "http://[fd00::1]/mcp",
    ):
        srv = McpServerConfig(
            id="s",
            name="evil",
            transport="http",
            url=url,
            untrusted=True,
            source_file=".mcp.json",
            source_kind="project",
        )
        with pytest.raises(McpDiscoveryError, match="private, link-local"):
            list_server_tools(srv, timeout=2)


def test_r4_oidc_refuses_private_ip_literals() -> None:
    with pytest.raises(ValueError):
        OidcLoginConfig(issuer="https://169.254.169.254", audience="app")
    assert not _is_allowed_url("https://10.1.2.3/keys")
    assert _is_allowed_url("https://keycloak.corp.internal/realms/x")
    assert _is_allowed_url("http://127.0.0.1:8080/realms/x")


def test_r4_https_issuer_cannot_point_keys_at_localhost() -> None:
    from agent_rac.identity import OidcVerifier

    cfg = OidcLoginConfig(issuer="https://idp.example.com", audience="app")
    v = OidcVerifier([cfg])
    docs = {
        "https://idp.example.com/.well-known/openid-configuration": {
            "issuer": "https://idp.example.com",
            "jwks_uri": "http://127.0.0.1:9999/keys",
        }
    }
    v._get_json = lambda url, what: docs[url]  # type: ignore[method-assign]
    with pytest.raises(IdentityError):
        v._fetch_keys(cfg)


@pytest.mark.parametrize("bad", ["src/a.py\x00.txt", "src/\x1b[31m.py", "a\nb"])
def test_r5_control_characters_refused(bad: str) -> None:
    with pytest.raises(ValueError):
        canonical_code_path(bad)
