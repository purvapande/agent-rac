"""Host and directory matching for ``is_permission_system_resource``."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_rac import grants as G
from agent_rac import hierarchy
from agent_rac.graph import PermissionGraph
from agent_rac.hierarchy import is_permission_system_resource, register_permission_system_host


@pytest.fixture(autouse=True)
def _isolated_hosts(monkeypatch: pytest.MonkeyPatch):
    saved = set(hierarchy._PERMISSION_SYSTEM_HOSTS)
    hierarchy._PERMISSION_SYSTEM_HOSTS.clear()
    monkeypatch.delenv("AGENT_RAC_UI_HOSTS", raising=False)
    yield
    hierarchy._PERMISSION_SYSTEM_HOSTS.clear()
    hierarchy._PERMISSION_SYSTEM_HOSTS.update(saved)


LOOPBACK_TRUE = [
    "api/127.0.0.1",
    "api/127.0.0.1:8787/api/grants",
    "api/localhost:8787/api/grants",
    "api/localhost./x",
    "api/foo.localhost/x",
    "api/[::1]:8787/x",
    "api/::1/x",
    "api/::ffff:127.0.0.1",
    "api/127.0.0.2",
    "api/2130706433/x",
    "api/127.1/x",
    "api/0x7f.1/x",
    "api/0/x",
    "api/::/x",
    "http/127.0.0.1:8787/x",
    "api/0.0.0.0:8787",
    "doc/.agent_rac/x",
    "file/.agent_rac/x",
    "dir/agent_rac/x",
    "code/.agent_rac/x",
]


@pytest.mark.parametrize("res", LOOPBACK_TRUE)
def test_loopback_registered_protects(res: str) -> None:
    register_permission_system_host("127.0.0.1")
    assert is_permission_system_resource(res)


@pytest.mark.parametrize(
    "res",
    ["api/example.com:8787/x", "api/10.0.0.5/x", "code/src/app.py", "doc/readme.md"],
)
def test_unrelated_stay_false(res: str) -> None:
    register_permission_system_host("127.0.0.1")
    assert not is_permission_system_resource(res)


def test_no_registered_host_loopback_not_protected() -> None:
    assert not is_permission_system_resource("api/127.0.0.1")


def test_env_hosts_ipv6_and_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_RAC_UI_HOSTS", "[::1]:8787, rac.internal:443")
    assert is_permission_system_resource("api/127.0.0.1/x")
    assert is_permission_system_resource("api/rac.internal/x")


def test_non_loopback_host_registered() -> None:
    register_permission_system_host("rac.internal")
    assert is_permission_system_resource("api/rac.internal:443/x")
    assert is_permission_system_resource("api/RAC.Internal./x")
    assert not is_permission_system_resource("api/127.0.0.1/x")
    assert not is_permission_system_resource("api/other.internal/x")


def test_non_loopback_ip_canonical_equality() -> None:
    register_permission_system_host("10.0.0.5")
    assert is_permission_system_resource("api/10.0.0.5:80/x")
    assert is_permission_system_resource("api/::ffff:10.0.0.5/x")
    assert not is_permission_system_resource("api/10.0.0.6/x")


def test_graph_refuses_agent_proposal_on_ui_host(oxigraph_tmp_path: Path) -> None:
    register_permission_system_host("127.0.0.1")
    pg = PermissionGraph()
    pg.require_onboarding_runs()
    run = pg.start_onboarding_session("agent:bot", created_by="human:alice").agent_id
    with pytest.raises(G.ProposalRefusedError) as exc:
        pg.propose_grant("agent:bot", "write", "api/127.0.0.1:8787/api/grants", proposed_by=run)
    assert exc.value.code == G.PROPOSAL_REFUSED_PERMISSION_SYSTEM
    assert pg.list_grants(status=G.GrantStatus.PROPOSED) == []
