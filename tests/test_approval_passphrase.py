"""``rac ui`` keeps a protected key locked: having the session token is not enough to approve."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_rac import PermissionGraph, generate_approver_keypair
from agent_rac import signing as signing_module
from agent_rac.signing import LockedKey, PassphraseError
from agent_rac.ui_server import create_ui_server

PASS = "correct horse £ staple"
TOOL = "mcp/shop/refund"
Post = Callable[..., tuple[int, dict[str, Any]]]


@pytest.fixture
def ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[PermissionGraph, Post]]:
    monkeypatch.setattr(signing_module.time, "sleep", lambda _s: None)
    priv, pub, _ = generate_approver_keypair(passphrase=PASS)
    key = tmp_path / "key.pem"
    key.write_text(priv)
    graph = PermissionGraph(
        store_path=tmp_path / "store", trusted_approver_keys=pub, require_signed_approvals=True
    )
    server = create_ui_server(
        graph, port=0, approver_id="human:alice", approval_signer=LockedKey(key), disable_scan_root=True
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(path: str, **body: Any) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}{path}",
            data=json.dumps(body).encode(),
            headers={"X-RAC-Token": server.auth_token},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)

    yield graph, post
    server.shutdown()
    server.server_close()


def staged(post: Post, resource: str = TOOL) -> str:
    grant = {"action": "execute", "resource": resource, "risk_level": "low"}
    _, out = post("/api/onboarding/stage", agent_id="agent:bot", grants=[grant])
    return str(out["grants"][0]["grant_id"])


def refused(result: tuple[int, dict[str, Any]]) -> bool:
    return result[0] == 403 and result[1]["code"] == "passphrase_required"


def test_every_approval_needs_the_passphrase(ui: tuple[PermissionGraph, Post]) -> None:
    graph, post = ui
    first = f"/api/grants/{staged(post)}"
    for wrong in ({}, {"passphrase": ""}, {"passphrase": "guess"}):
        assert refused(post(f"{first}/approve", execution_mode="standing", **wrong))
    assert graph.evaluate_access("agent:bot", "execute", TOOL) == "deny"

    assert post(f"{first}/approve", execution_mode="standing", passphrase=PASS)[0] == 200
    assert graph.evaluate_access("agent:bot", "execute", TOOL) == "allow"

    # The key is locked again: nothing after a good approval rides on it.
    second = staged(post, "mcp/shop/wire")
    assert refused(post(f"/api/grants/{second}/approve", execution_mode="standing"))
    assert refused(post(f"{first}/supersede", execution_mode="standing", resource="mcp/shop/*"))
    assert refused(post(f"{first}/revoke"))
    assert post(f"{first}/revoke", passphrase=PASS)[0] == 200
    assert graph.evaluate_access("agent:bot", "execute", TOOL) == "deny"


def test_one_time_approval_needs_the_passphrase(ui: tuple[PermissionGraph, Post]) -> None:
    graph, post = ui
    run = graph.start_run("agent:bot").run_id
    call = {"agent_id": "agent:bot", "action": "execute", "resource": TOOL, "arguments": {"amount": 5}}
    graph.activity.record_step(run, outcome="approval_required", **call)
    (item,) = graph.activity.list_pending_approvals()
    path, digest = f"/api/approvals/{run}/{item['step_id']}/approve", item["request_digest"]

    assert refused(post(path, request_digest=digest))
    assert graph.activity.consume_one_time_approval(run, **call) is None
    assert post(path, request_digest=digest, passphrase=PASS)[0] == 200
    assert graph.activity.consume_one_time_approval(run, **call) is not None


def test_unsigned_settings_cannot_be_loosened_without_it(ui: tuple[PermissionGraph, Post]) -> None:
    graph, post = ui
    links = [{"tool": TOOL, "parameters": {"table": "table"}}]
    assert refused(post("/api/onboarding/mcp/parameters", tools=links))
    assert refused(post("/api/runtime-invariants/dynamic-no-lethal-trifecta", enabled=False))

    agent = {"agent_id": "bot", "runtime": "mcp"}
    assert post("/api/onboarding/agent", **agent, data_leak_protection=True)[0] == 200
    assert refused(post("/api/onboarding/agent", **agent, data_leak_protection=False))
    assert graph.get_agent_profile("bot")["data_leak_protection"] == "true"


def test_a_locked_key_cannot_sign(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    key.write_text(generate_approver_keypair(passphrase=PASS)[0])
    assert not hasattr(LockedKey(key), "sign")
    with pytest.raises(PassphraseError):
        LockedKey(key).unlock("")
