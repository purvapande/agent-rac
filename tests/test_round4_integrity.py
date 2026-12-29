"""Round 4: approval / signing / integrity regressions.

Covers E14 (explicit approver execution mode and risk), C13 (tampered grant triples fail
closed), B12 (revocation watermark), B14 (broad invariant matching), B26 (only active
grants count in invariants), B17 (locked store -> 503 / clear CLI error), B25 (replay
cache never evicts live jtis) and unsigned self-approval / provenance spoofing.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pyoxigraph
import pytest

from agent_rac import grants as G
from agent_rac.cli import main as cli_main
from agent_rac.exceptions import PermissionInvariantViolation
from agent_rac.grants import ExecutionMode, GrantStatus, RiskLevel
from agent_rac.graph import PermissionGraph
from agent_rac.invariants import (
    GRAPH_IRI,
    _covers_protected,
    _load_active_approved_grants,
    invariant_context,
    run_all_invariants,
)
from agent_rac.signing import Ed25519Signer, generate_approver_keypair
from agent_rac.tokens import (
    ReplayCacheFullError,
    ReplayTokenError,
    TokenReplayCache,
    issue_capability_token,
    verify_capability_token,
)
from agent_rac.ui_server import create_ui_server

_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)
_LOCK_ERR = "IO error: While lock file: /data/oxigraph/LOCK: Resource temporarily unavailable"


# ── helpers ───────────────────────────────────────────────────────────────────


def _approve(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    mode: str = "standing",
    approver: str = "human:alice",
    proposed_by: str = "scanner",
    **kwargs: Any,
) -> G.GrantNode:
    p = pg.propose_grant(subject, action, resource, proposed_by=proposed_by)
    return pg.approve_grant(p.grant_id, approver, execution_mode=mode, **kwargs)


def _replace(pg: PermissionGraph, iri: str, pred: str, *values: str) -> None:
    node = pyoxigraph.NamedNode(iri)
    p = pyoxigraph.NamedNode(pred)
    for q in list(pg.store.quads_for_pattern(node, p, None, _GRAPH)):
        pg.store.remove(q)
    for v in values:
        pg.store.add(pyoxigraph.Quad(node, p, pyoxigraph.Literal(v), _GRAPH))


def _add(pg: PermissionGraph, iri: str, pred: str, value: str) -> None:
    pg.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(iri), pyoxigraph.NamedNode(pred), pyoxigraph.Literal(value), _GRAPH
        )
    )


def _strip(pg: PermissionGraph, iri: str, pred: str) -> None:
    _replace(pg, iri, pred)


def _keys() -> tuple[Ed25519Signer, str]:
    priv, pub, _ = generate_approver_keypair()
    return Ed25519Signer(priv), pub


def _srl_quads(pg: PermissionGraph) -> list[pyoxigraph.Quad]:
    return list(
        pg.store.quads_for_pattern(pyoxigraph.NamedNode(G._REVOCATION_LIST_IRI), None, None, None)
    )


@pytest.fixture
def store_dir(tmp_path: Path) -> Iterator[Path]:
    PermissionGraph.reset_store_for_tests()
    yield tmp_path / "store"
    PermissionGraph.reset_store_for_tests()


# ── E14: approver must choose execution_mode; risk is never the proposer's ──────


@pytest.mark.parametrize("missing", [None])
def test_e14_approve_requires_explicit_execution_mode(
    oxigraph_tmp_path: Path, missing: Any
) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant(
        "agent:bot", "write", "table/orders", proposed_by="scanner", execution_mode="standing"
    )
    with pytest.raises(ValueError, match="execution_mode must be passed explicitly"):
        pg.approve_grant(p.grant_id, "human:alice")
    with pytest.raises(ValueError, match="execution_mode must be passed explicitly"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode=missing)
    for bad in ("", "auto", "standing; drop", "allow", "STANDING-ISH"):
        with pytest.raises(ValueError, match="execution_mode"):
            pg.approve_grant(p.grant_id, "human:alice", execution_mode=bad)
    assert pg.get_grant(p.grant_id).status == GrantStatus.PROPOSED  # type: ignore[union-attr]
    assert pg.can_act("agent:bot", "write", "table/orders") is False


def test_e14_proposer_mode_and_risk_never_inherited(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    # Proposer asks for a standing grant with "low" risk on a write
    p = pg.propose_grant(
        "agent:bot",
        "write",
        "table/orders",
        proposed_by="agent:bot",
        risk_level="low",
        execution_mode="standing",
    )
    assert p.requested_risk_level == RiskLevel.LOW
    assert p.requested_execution_mode == ExecutionMode.STANDING
    g = pg.approve_grant(p.grant_id, "human:alice", execution_mode="require_human_approval")
    assert g.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL
    # Recomputed from action (write) + sensitivity (table -> confidential): not "low"
    assert g.risk_level == RiskLevel.MEDIUM
    assert g.requested_risk_level == RiskLevel.LOW
    assert pg.evaluate_access("agent:bot", "write", "table/orders") == "approval_required"

    # Proposer asks for "critical"; risk still recomputed, never copied
    p2 = pg.propose_grant(
        "agent:bot2", "read", "table/orders", proposed_by="scanner", risk_level="critical"
    )
    g2 = pg.approve_grant(p2.grant_id, "human:alice", execution_mode="standing")
    assert g2.risk_level == RiskLevel.MEDIUM

    # Approver-chosen risk wins
    p3 = pg.propose_grant("agent:bot3", "read", "doc/handbook", proposed_by="scanner")
    g3 = pg.approve_grant(
        p3.grant_id, "human:alice", execution_mode="standing", risk_level="HIGH"
    )
    assert g3.risk_level == RiskLevel.HIGH
    with pytest.raises(ValueError, match="risk_level"):
        pg.approve_grant(
            pg.propose_grant("agent:b4", "read", "doc/x", proposed_by="scanner").grant_id,
            "human:alice",
            execution_mode="standing",
            risk_level="trivial",
        )

    # Execute on mcp/ and api/ is at least HIGH; delete HIGH; admin CRITICAL
    assert _approve(pg, "agent:m", "execute", "mcp/github/list").risk_level == RiskLevel.HIGH
    assert _approve(pg, "agent:a", "execute", "api/x.example").risk_level == RiskLevel.HIGH
    assert _approve(pg, "agent:d", "delete", "doc/x").risk_level == RiskLevel.HIGH
    assert _approve(pg, "agent:s", "read", "secret/STRIPE").risk_level == RiskLevel.HIGH


def test_e14_supersede_requires_explicit_mode_and_recomputes_risk(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:bot", "read", "table/orders", risk_level="critical")
    with pytest.raises(ValueError, match="execution_mode must be passed explicitly"):
        pg.edit_and_supersede_grant(g.grant_id, "human:bob", action="read")
    new = pg.edit_and_supersede_grant(
        g.grant_id, "human:bob", action="write", execution_mode="require_human_approval"
    )
    assert new.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL
    assert new.risk_level == RiskLevel.MEDIUM  # not copied from the superseded "critical"


def test_e14_legacy_proposal_values_are_migrated_not_inherited(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("agent:old", "write", "table/orders", proposed_by="scanner")
    # Simulate a pre-round-4 proposal: proposer values stored in the effective predicates
    _strip(pg, p.iri, G.P_REQUESTED_RISK_LEVEL)
    _strip(pg, p.iri, G.P_REQUESTED_EXECUTION_MODE)
    _add(pg, p.iri, G.P_RISK_LEVEL, "low")
    _add(pg, p.iri, G.P_EXECUTION_MODE, "standing")
    assert pg.get_grant(p.grant_id).tampered is False  # type: ignore[union-attr]

    g = pg.approve_grant(p.grant_id, "human:alice", execution_mode="require_human_approval")
    assert g.tampered is False
    assert g.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL
    assert g.risk_level == RiskLevel.MEDIUM
    assert g.requested_risk_level == RiskLevel.LOW
    assert g.requested_execution_mode == ExecutionMode.STANDING
    assert pg.evaluate_access("agent:old", "write", "table/orders") == "approval_required"


def test_e14_signed_payload_binds_approver_risk_and_mode(oxigraph_tmp_path: Path) -> None:
    signer, pub = _keys()
    pg = PermissionGraph(
        trusted_approver_keys=[pub], require_signed_approvals=True, approval_signer=signer
    )
    g = _approve(pg, "agent:bot", "read", "table/orders", risk_level="high")
    assert pg.can_act("agent:bot", "read", "table/orders") is True
    _replace(pg, g.iri, G.P_RISK_LEVEL, "low")
    assert pg.can_act("agent:bot", "read", "table/orders") is False


def _default_exec_mode_js() -> str:
    html = (
        Path(__file__).resolve().parents[1] / "src" / "agent_rac" / "ui_static" / "index.html"
    ).read_text(encoding="utf-8")
    start = html.index("function defaultExecModeFor(")
    end = html.index("\n    }", start) + len("\n    }")
    return html[start:end]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_e14_ui_form_defaults_require_human_approval() -> None:
    fn = _default_exec_mode_js()
    cases = [
        ("write", "low", "table/orders", "require_human_approval"),
        ("WRITE", "low", "table/orders", "require_human_approval"),
        ("delete", "low", "doc/x", "require_human_approval"),
        ("admin", "low", "doc/x", "require_human_approval"),
        ("execute", "low", "mcp/github/list_issues", "require_human_approval"),
        ("execute", "low", "MCP/github/list_issues", "require_human_approval"),
        ("execute", "medium", "api/hooks.example", "require_human_approval"),
        ("execute", "low", "http/hooks.example", "require_human_approval"),
        ("execute", "low", " tool/x", "require_human_approval"),
        ("frobnicate", "low", "doc/x", "require_human_approval"),
        ("read", "critical", "doc/x", "require_human_approval"),
        ("read", "low", "table/orders", "standing"),
        ("execute", "low", "infra/restart.sh", "standing"),
    ]
    script = fn + "\nconst cases = " + json.dumps(cases) + ";\n" + (
        "console.log(JSON.stringify(cases.map(c => defaultExecModeFor(c[0], c[1], c[2]))));"
    )
    out = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, check=True, timeout=30
    ).stdout
    assert json.loads(out) == [c[3] for c in cases]


def test_e14_ui_approve_requires_execution_mode(oxigraph_tmp_path: Path) -> None:
    graph = PermissionGraph()
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=5.0,
        ) as c:
            r = c.post(
                "/api/grants/propose",
                json={
                    "subject": "agent:bot",
                    "action": "write",
                    "resource": "table/orders",
                    "execution_mode": "standing",
                    "risk_level": "low",
                },
            )
            assert r.status_code == 201
            gid = r.json()["grant_id"]
            assert r.json()["proposed_by"].startswith(G.ONBOARDING_AGENT_PREFIX)
            for body in ({}, {"execution_mode": ""}, {"execution_mode": None}):
                bad = c.post(f"/api/grants/{gid}/approve", json=body)
                assert bad.status_code == 400
                assert "execution_mode" in bad.json()["detail"]
            ok = c.post(
                f"/api/grants/{gid}/approve", json={"execution_mode": "require_human_approval"}
            )
            assert ok.status_code == 200
            assert ok.json()["execution_mode"] == "require_human_approval"
            assert ok.json()["risk_level"] == "medium"
            assert ok.json()["approved_by"] == "human:alice"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


# ── C13: tampered stored triples fail closed (DENY) ─────────────────────────────


@pytest.mark.parametrize(
    "values",
    [
        ("corrupted",),
        ("STANDING",),
        (" standing",),
        ("standing ",),
        ("",),
        ("standing", "require_human_approval"),
        ("standing", "standing2"),
    ],
)
def test_c13_invalid_or_duplicate_execution_mode_denies(
    oxigraph_tmp_path: Path, values: tuple[str, ...]
) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:u", "read", "table/orders")
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "allow"
    _replace(pg, g.iri, G.P_EXECUTION_MODE, *values)
    reloaded = pg.get_grant(g.grant_id)
    assert reloaded is not None and reloaded.tampered is True
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"
    assert pg.can_act("agent:u", "read", "table/orders") is False


def test_c13_sparql_update_and_deleted_mode_deny(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:u", "read", "table/orders", mode="require_human_approval")
    pg.store.update(
        f"""
        DELETE {{ GRAPH <{GRAPH_IRI}> {{ <{g.iri}> <{G.P_EXECUTION_MODE}> ?m }} }}
        INSERT {{ GRAPH <{GRAPH_IRI}> {{ <{g.iri}> <{G.P_EXECUTION_MODE}> "auto" }} }}
        WHERE {{ GRAPH <{GRAPH_IRI}> {{ <{g.iri}> <{G.P_EXECUTION_MODE}> ?m }} }}
        """
    )
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"

    # Deleting the effective mode entirely (to fall back to "standing") also denies
    g2 = _approve(pg, "agent:v", "read", "table/orders", mode="require_human_approval")
    _strip(pg, g2.iri, G.P_EXECUTION_MODE)
    assert pg.evaluate_access("agent:v", "read", "table/orders") == "deny"


def test_c13_tampering_stop_list_grant_cannot_unlock_broad_standing_grant(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:bot", "execute", "mcp/github/*")
    narrow = _approve(
        pg, "agent:bot", "execute", "mcp/github/delete_repo", mode="require_human_approval"
    )
    assert pg.evaluate_access("agent:bot", "execute", "mcp/github/delete_repo") == (
        "approval_required"
    )
    # Attacker appends a second executionMode to the Stop-List grant
    _add(pg, narrow.iri, G.P_EXECUTION_MODE, "standing")
    assert pg.evaluate_access("agent:bot", "execute", "mcp/github/delete_repo") == "deny"
    assert pg.evaluate_access("agent:bot", "execute", "mcp/github/list_issues") == "deny"


@pytest.mark.parametrize(
    ("pred", "value"),
    [
        (G.P_STATUS, "APPROVED"),
        (G.P_STATUS, "active"),
        (G.P_APPROVED_BY, "human:mallory"),
        (G.P_RISK_LEVEL, "low"),
        (G.P_SENSITIVITY, "public"),
        (G.P_SUBJECT, "agent:other"),
        (G.P_ACTION, "admin"),
        (G.P_RESOURCE, "*"),
        (G.P_PROPOSED_BY, "human:alice"),
        (G.P_APPROVED_AT, "not-a-date"),
    ],
)
def test_c13_duplicate_or_invalid_lifecycle_triples_deny(
    oxigraph_tmp_path: Path, pred: str, value: str
) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:u", "read", "table/orders")
    _add(pg, g.iri, pred, value)
    reloaded = pg.get_grant(g.grant_id)  # must not raise on garbage values
    assert reloaded is not None and reloaded.tampered is True
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"


def test_c13_invalid_single_values_do_not_crash_and_deny(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:u", "read", "table/orders")
    _replace(pg, g.iri, G.P_RISK_LEVEL, "bogus")
    assert pg.get_grant(g.grant_id).risk_level == RiskLevel.CRITICAL  # type: ignore[union-attr]
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"
    assert pg.list_grants(subject="agent:u")  # listing still works

    g2 = _approve(pg, "agent:w", "read", "table/orders")
    _replace(pg, g2.iri, G.P_ACTION, "readwrite")
    assert pg.evaluate_access("agent:w", "read", "table/orders") == "deny"


def test_c13_forged_status_without_timestamps_is_detected(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("agent:u", "read", "table/orders", proposed_by="scanner")
    _add(pg, p.iri, G.P_STATUS, "approved")
    _add(pg, p.iri, G.P_APPROVED_BY, "human:alice")
    reloaded = pg.get_grant(p.grant_id)
    assert reloaded is not None
    assert reloaded.status == GrantStatus.PROPOSED
    assert reloaded.tampered is True
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"
    with pytest.raises(ValueError, match="integrity"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


def test_c13_superseded_by_without_revocation_is_tampering(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:u", "read", "table/orders")
    pg.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(g.iri),
            pyoxigraph.NamedNode(G.P_SUPERSEDED_BY),
            pyoxigraph.NamedNode(f"{G._GRANT_NS}/fake"),
            _GRAPH,
        )
    )
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"


# ── B12: revocation watermark fails closed ────────────────────────────────────


def _signed_pair(store: Path, wm: Path | None) -> tuple[PermissionGraph, PermissionGraph, str]:
    signer, pub = _keys()
    human = PermissionGraph(store_path=store, trusted_approver_keys=[pub], approval_signer=signer)
    kwargs: dict[str, Any] = {"store_path": store, "trusted_approver_keys": [pub]}
    if wm is not None:
        kwargs["revocation_watermark_path"] = wm
    enf = PermissionGraph(**kwargs)
    return human, enf, pub


def _revoke_one(human: PermissionGraph) -> None:
    g = _approve(human, "agent:bot", "write", "table/orders")
    human.revoke_grant(g.grant_id, "human:alice")


def test_b12_directory_at_watermark_path_fails_closed_without_crash(
    store_dir: Path, tmp_path: Path
) -> None:
    wm_dir = tmp_path / "wm-dir"
    wm_dir.mkdir()
    signer, pub = _keys()
    human = PermissionGraph(
        store_path=store_dir,
        trusted_approver_keys=[pub],
        approval_signer=signer,
        revocation_watermark_path=wm_dir,
    )
    _approve(human, "agent:bot", "read", "table/orders")
    assert human.can_act("agent:bot", "read", "table/orders") is False
    with pytest.raises(RuntimeError, match="directory"):
        human.assert_signing_configured()
    # A signed revocation is refused with a clear error (H-2), not an IsADirectoryError
    g = _approve(human, "agent:bot", "write", "table/orders")
    with pytest.raises(ValueError, match="watermark is corrupt"):
        human.revoke_grant(g.grant_id, "human:alice")
    assert human.can_act("agent:bot", "write", "table/orders") is False
    assert human.can_act("agent:bot", "read", "table/orders") is False


@pytest.mark.parametrize("content", ["", "   ", "abc", "-1", "1.0", "0x1", "\uff11", "1e3", "\uff10"])
def test_b12_unusable_watermark_content_fails_closed(
    store_dir: Path, tmp_path: Path, content: str
) -> None:
    wm = tmp_path / "wm"
    human, _, pub = _signed_pair(store_dir, None)
    _approve(human, "agent:bot", "read", "table/orders")
    wm.write_text(content, encoding="utf-8")
    enf = PermissionGraph(store_path=store_dir, trusted_approver_keys=[pub], revocation_watermark_path=wm)
    assert enf.can_act("agent:bot", "read", "table/orders") is False
    with pytest.raises(RuntimeError, match="watermark"):
        enf.assert_signing_configured()


def test_b12_zero_watermark_with_signed_list_fails_closed(store_dir: Path, tmp_path: Path) -> None:
    wm = tmp_path / "wm"
    human, _, pub = _signed_pair(store_dir, None)
    _approve(human, "agent:bot", "read", "table/orders")
    _revoke_one(human)  # signed revocation list now has sequence 1
    for zero in ("0", "00", "0\n"):
        wm.write_text(zero, encoding="utf-8")
        enf = PermissionGraph(
            store_path=store_dir, trusted_approver_keys=[pub], revocation_watermark_path=wm
        )
        assert enf.can_act("agent:bot", "read", "table/orders") is False


def test_b12_deleted_or_lowered_watermark_after_write_fails_closed(
    store_dir: Path, tmp_path: Path
) -> None:
    wm = tmp_path / "wm"
    human, enf, pub = _signed_pair(store_dir, wm)
    _approve(human, "agent:bot", "read", "table/orders")
    _revoke_one(human)
    # No watermark file yet: fails closed until an operator initialises it (H-3)
    assert enf.can_act("agent:bot", "read", "table/orders") is False
    enf.init_revocation_watermark(1)
    assert enf.can_act("agent:bot", "read", "table/orders") is True
    assert wm.read_text(encoding="utf-8").strip() == "1"

    wm.unlink()
    assert enf.can_act("agent:bot", "read", "table/orders") is False

    enf2 = PermissionGraph(
        store_path=store_dir, trusted_approver_keys=[pub], revocation_watermark_path=wm
    )
    _revoke_one(human)  # sequence 2
    enf2.init_revocation_watermark(2)
    assert enf2.can_act("agent:bot", "read", "table/orders") is True
    wm.write_text("1", encoding="utf-8")  # lowered
    assert enf2.can_act("agent:bot", "read", "table/orders") is False


def test_b12_cold_start_rollback_refused_without_explicit_watermark(
    store_dir: Path, tmp_path: Path
) -> None:
    signer, pub = _keys()
    human = PermissionGraph(store_path=store_dir, trusted_approver_keys=[pub], approval_signer=signer)
    _approve(human, "agent:bot", "read", "table/orders")
    _revoke_one(human)
    old_srl = [q.object for q in _srl_quads(human)]
    _revoke_one(human)  # sequence 2

    # Roll back the stored list to sequence 1
    rl = pyoxigraph.NamedNode(G._REVOCATION_LIST_IRI)
    pred = pyoxigraph.NamedNode(G.P_REVOCATION_LIST_JSON)
    for q in _srl_quads(human):
        human.store.remove(q)
    for obj in old_srl:
        human.store.add(pyoxigraph.Quad(rl, pred, obj, _GRAPH))

    # A brand-new enforcer with NO watermark path configured still refuses the rollback
    enf = PermissionGraph(store_path=store_dir, trusted_approver_keys=[pub])
    assert enf._revocation_watermark_path is not None  # default sibling location
    assert enf.can_act("agent:bot", "read", "table/orders") is False

    # Even if the default watermark file is deleted too, the process remembers seq 2
    default_wm = enf._revocation_watermark_path
    if default_wm.exists():
        default_wm.unlink()
    enf2 = PermissionGraph(store_path=store_dir, trusted_approver_keys=[pub])
    assert enf2.can_act("agent:bot", "read", "table/orders") is False


def test_b12_require_signed_without_watermark_location_refuses(tmp_path: Path) -> None:
    _, pub = _keys()
    pg = PermissionGraph(
        store_url="http://127.0.0.1:9/sparql",
        trusted_approver_keys=[pub],
        require_signed_approvals=True,
    )
    with pytest.raises(RuntimeError, match="watermark"):
        pg.assert_signing_configured()
    ok, _ = G.GrantStore(pg)._verified_revoked_grant_map({"k": object()})
    assert ok is False


# ── B14: invariants match broad forms ─────────────────────────────────────────


@pytest.mark.parametrize(
    "resource",
    [
        "table/audit",
        "table/audit_trail",
        "table/audit_logs",
        "table/event_log",
        "table/events_log",
        "table/public.audit_log",
        'table/"public"."Audit_Log"',
        "table/`audit_log`",
        "table/[dbo].[AuditLog]",
        "TABLE/AUDIT_LOG",
        "db/audit_trail",
        "database/analytics.audit_events",
        "table/audit-log",
        "table/*",
        "table/public.*",
        "table/aud*",
        "table/",
        "db.*",
        "*",
    ],
)
@pytest.mark.parametrize("action", ["write", "delete", "admin"])
@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_b14_audit_tampering_broad_names(
    oxigraph_tmp_path: Path, resource: str, action: str
) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("agent:bot", action, resource, proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert pg.get_grant(p.grant_id).status == GrantStatus.PROPOSED  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "resource",
    [
        "table/rac_grants",
        'table/"RAC_GRANTS"',
        "table/public.rac_grants",
        "table/approvals",
        "table/Approvals",
        "table/revocations",
        "table/signing_keys",
        "table/signing-keys",
        "db/approver_keys",
        "rac_grants",
        "table/rac_*",
        "table/sign*",
    ],
)
@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_b14_self_escalation_control_tables(oxigraph_tmp_path: Path, resource: str) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("agent:bot", "write", resource, proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


@pytest.mark.parametrize("subject", ["role:auditor", "group:ops", "svc:etl", "human:etl-bot"])
@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_b14_non_human_subjects_roles_groups_blocked(oxigraph_tmp_path: Path, subject: str) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant(subject, "write", "table/audit_trail", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


def test_b14_benign_grants_still_allowed(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    for act, res in [
        ("read", "table/audit_log"),
        ("write", "table/orders"),
        ("write", "table/public.invoices"),
        ("write", "table/orders_archive"),
        ("execute", "infra/restart.sh"),
    ]:
        g = _approve(pg, "agent:bot", act, res)
        assert g.status == GrantStatus.APPROVED
    # A (strict, non-automated) human subject may write the audit table
    g = _approve(pg, "human:carol", "write", "table/audit_trail")
    assert g.status == GrantStatus.APPROVED


def test_b14_resource_group_and_legacy_triples(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    base = GRAPH_IRI.rsplit("/", 1)[0]
    grp = pyoxigraph.NamedNode(f"{base}/resource/group/finance")
    pg.store.add(
        pyoxigraph.Quad(
            grp,
            pyoxigraph.NamedNode(f"{base}/permission/has_member"),
            pyoxigraph.NamedNode(f"{base}/resource/table/audit_trail"),
            _GRAPH,
        )
    )
    p = pg.propose_grant("agent:bot", "write", "group/finance", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    # Legacy role triple on an audit table via a group
    pg.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(f"{base}/role/ops"),
            pyoxigraph.NamedNode(f"{base}/permission/delete"),
            grp,
            _GRAPH,
        )
    )
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        run_all_invariants(pg.store)  # type: ignore[arg-type]


def test_b14_legacy_triple_on_control_table(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    base = GRAPH_IRI.rsplit("/", 1)[0]
    pg.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(f"{base}/agent/bot"),
            pyoxigraph.NamedNode(f"{base}/permission/write"),
            pyoxigraph.NamedNode(f"{base}/resource/table/signing_keys"),
            _GRAPH,
        )
    )
    with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
        run_all_invariants(pg.store)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("secret", "egress"),
    [
        ("SECRET/Stripe", "API/hooks.example"),
        ("Cred/db_password", "http/x.example"),
        ('"secret"/stripe', "mcp/slack/*"),
        ("file/.ENV", "endpoint/x"),
    ],
)
def test_b14_lethal_trifecta_case_and_quote_variants(
    oxigraph_tmp_path: Path, secret: str, egress: str
) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:bot", "read", secret)
    p = pg.propose_grant("agent:bot", "execute", egress, proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


def test_b14_matcher_unit() -> None:
    assert _covers_protected("table/AUDIT", "audit")
    assert not _covers_protected("table/orders", "audit")
    assert not _covers_protected("feature/audit_view", "audit")
    assert not _covers_protected("api/audit.example", "audit")
    assert _covers_protected("table/rac_grants", "control")
    assert not _covers_protected("table/grants_research", "control")


# ── B26: only active grants count in invariants ───────────────────────────────


def test_b26_expired_revoked_rejected_superseded_do_not_count(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    past = datetime.now(UTC) - timedelta(days=2)
    # Expired secret read
    _approve(
        pg, "agent:a", "read", "secret/k", effective_from=past, ttl_seconds=60, approved_at=past
    )
    # Revoked secret read
    g_rev = _approve(pg, "agent:b", "read", "secret/k")
    pg.revoke_grant(g_rev.grant_id, "human:alice")
    # Rejected
    p_rej = pg.propose_grant("agent:c", "read", "secret/k", proposed_by="scanner")
    pg.reject_grant(p_rej.grant_id, "human:alice")
    # Superseded into something harmless
    g_sup = _approve(pg, "agent:d", "read", "secret/k")
    pg.edit_and_supersede_grant(
        g_sup.grant_id,
        "human:alice",
        resource="table/orders",
        sensitivity="confidential",
        execution_mode="standing",
    )

    for subj in ("agent:a", "agent:b", "agent:c", "agent:d"):
        g = _approve(pg, subj, "execute", "api/hooks.example")
        assert g.status == GrantStatus.APPROVED

    active = {(g["subject"], g["resource"]) for g in _load_active_approved_grants(pg.store)}  # type: ignore[arg-type]
    assert ("agent:a", "secret/k") not in active
    assert ("agent:b", "secret/k") not in active
    assert ("agent:d", "secret/k") not in active
    assert ("agent:d", "table/orders") in active


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_b26_future_grants_count_only_in_their_window(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    now = datetime.now(UTC)
    # secret read for the next hour; egress starts in two hours -> windows never overlap
    _approve(pg, "agent:bot", "read", "secret/k", ttl_seconds=3600)
    later = now + timedelta(hours=2)
    g = _approve(pg, "agent:bot", "execute", "api/hooks.example", effective_from=later)
    assert g.status == GrantStatus.APPROVED
    active = _load_active_approved_grants(pg.store)  # type: ignore[arg-type]
    assert all(x["resource"] != "api/hooks.example" for x in active)
    future = _load_active_approved_grants(pg.store, at=later + timedelta(minutes=1))  # type: ignore[arg-type]
    assert any(x["resource"] == "api/hooks.example" for x in future)

    # But overlapping future windows ARE a violation, and a future audit write is blocked
    p = pg.propose_grant("agent:bot", "read", "secret/k2", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        pg.approve_grant(
            p.grant_id, "human:alice", execution_mode="standing", effective_from=later
        )
    p2 = pg.propose_grant("agent:x", "write", "table/audit_log", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        pg.approve_grant(
            p2.grant_id,
            "human:alice",
            execution_mode="standing",
            effective_from=now + timedelta(days=30),
        )


def test_b26_signed_revocation_list_excludes_only_when_verified(
    oxigraph_tmp_path: Path,
) -> None:
    signer, pub = _keys()
    pg = PermissionGraph(trusted_approver_keys=[pub], approval_signer=signer)
    g = _approve(pg, "agent:bot", "read", "secret/k")
    pg.revoke_grant(g.grant_id, "human:alice")
    # Strip the in-graph revocation triples: only the signed list still records it
    for pred in (G.P_REVOKED_AT, G.P_REVOKED_BY, G.P_EFFECTIVE_UNTIL):
        _strip(pg, g.iri, pred)
    _replace(pg, g.iri, G.P_STATUS, "proposed", "approved")
    assert pg.can_act("agent:bot", "read", "secret/k") is False
    # Verified signed revocation list -> the stripped grant does not block the egress grant
    e = _approve(pg, "agent:bot", "execute", "api/hooks.example")
    assert e.status == GrantStatus.APPROVED

    # An unverified list must not hide a grant: without context the stripped grant counts
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        run_all_invariants(pg.store)  # type: ignore[arg-type]
    with invariant_context(signed_revoked_grant_iris=frozenset({g.iri})):
        run_all_invariants(pg.store)  # type: ignore[arg-type]


# ── B17: locked store -> clean 503 / CLI message ──────────────────────────────


def _raise_locked(self: PermissionGraph) -> Any:
    raise OSError(_LOCK_ERR)


@pytest.mark.parametrize("exc", [OSError(_LOCK_ERR), RuntimeError("store open failed")])
def test_b17_ui_returns_503_json_when_store_locked(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    graph = PermissionGraph()
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def boom(self: PermissionGraph) -> Any:
        raise exc

    monkeypatch.setattr(PermissionGraph, "_ensure_store", boom)
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=5.0,
        ) as c:
            for resp in (
                c.get("/api/grants"),
                c.post(
                    "/api/grants/propose",
                    json={"subject": "agent:b", "action": "read", "resource": "table/x"},
                ),
                c.post("/api/simulate", json={"agent_id": "b", "action": "read", "resource": "table/x"}),
            ):
                assert resp.status_code == 503
                body = resp.json()
                assert body["code"] == "store_unavailable"
                assert "Traceback" not in resp.text
                assert "lock" in body["detail"].lower()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_b17_cli_prints_clear_message_when_store_locked(
    oxigraph_tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(PermissionGraph, "_ensure_store", _raise_locked)
    for argv in (
        ["check", "--agent", "bot", "--action", "read", "--resource", "table/x"],
        ["history", "--subject", "bot"],
    ):
        rc = cli_main(argv)
        err = capsys.readouterr().err
        assert rc == 2
        assert "locked by another rac process" in err
        assert "Traceback" not in err


# ── B25: replay cache never evicts unexpired jtis ─────────────────────────────


def test_b25_full_cache_rejects_instead_of_evicting() -> None:
    now = time.time()
    cache = TokenReplayCache(max_entries=2)
    cache.check_and_record("jti-1", now + 60, now_ts=now)
    cache.check_and_record("jti-2", now + 60, now_ts=now)
    with pytest.raises(ReplayCacheFullError):
        cache.check_and_record("jti-3", now + 60, now_ts=now)
    # The first token is still remembered: replay rejected
    with pytest.raises(ReplayTokenError, match="replay"):
        cache.check_and_record("jti-1", now + 60, now_ts=now)
    # Once entries expire, capacity frees up (only expired entries are evicted)
    cache.check_and_record("jti-4", now + 200, now_ts=now + 61)
    with pytest.raises(ReplayTokenError):
        cache.check_and_record("jti-4", now + 200, now_ts=now + 62)


def test_b25_replay_of_first_token_rejected_end_to_end() -> None:
    secret = "s" * 32
    cache = TokenReplayCache(max_entries=2)
    toks = [
        issue_capability_token("agent:a", "read", "table/x", secret=secret, ttl_seconds=60)
        for _ in range(3)
    ]
    verify_capability_token(toks[0], secret=secret, replay_cache=cache)
    verify_capability_token(toks[1], secret=secret, replay_cache=cache)
    with pytest.raises(ReplayCacheFullError):
        verify_capability_token(toks[2], secret=secret, replay_cache=cache)
    with pytest.raises(ReplayTokenError):
        verify_capability_token(toks[0], secret=secret, replay_cache=cache)


# ── Unsigned self-approval and provenance spoofing ────────────────────────────


@pytest.mark.parametrize(
    "approver",
    [
        "human:bot",
        "human:Bot",
        "human:BOT",
        "HUMAN:alice",
        "Human:alice",
        "human: alice",
        " human:alice",
        "human:alice ",
        "human:alice\n",
        "human:alice\u200b",
        "human:\u0430lice",  # Cyrillic a
        "human:\uff41lice",  # fullwidth a
        "human:",
        "human: ",
        "human:agent:x",
        "human:agent",
        "human:billing-bot",
        "human:billing_bot",
        "human:triagebot",
        "human:bot1",
        "human:ci",
        "human:svc-deploy",
        "human:service",
        "human:system",
        "human:automation",
        "human:robot",
        "human:my.agent",
        "human:" + "a" * 65,
        "user:alice",
        "admin:alice",
        "alice",
        "agent:alice",
        "human:-alice",
        "human:al ice",
    ],
)
def test_self_approval_identity_tricks_rejected(oxigraph_tmp_path: Path, approver: str) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("agent:bot", "read", "table/orders", proposed_by="agent:bot")
    with pytest.raises(ValueError, match="approver"):
        pg.approve_grant(p.grant_id, approver, execution_mode="standing")
    assert pg.can_act("agent:bot", "read", "table/orders") is False


@pytest.mark.parametrize(
    ("subject", "proposer", "approver"),
    [
        ("agent:alice", "scanner", "human:alice"),
        ("agent:Alice", "scanner", "human:alice"),
        ("agent:al.ice", "scanner", "human:alice"),
        ("agent:x", "svc:alice", "human:alice"),
        ("agent:x", "alice", "human:alice"),
        ("agent:x", "agent:a-lice", "human:alice"),
    ],
)
def test_approver_must_differ_from_subject_and_proposer(
    oxigraph_tmp_path: Path, subject: str, proposer: str, approver: str
) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant(subject, "read", "table/orders", proposed_by=proposer)
    with pytest.raises(ValueError, match="approver"):
        pg.approve_grant(p.grant_id, approver, execution_mode="standing")
    with pytest.raises(ValueError, match="approver"):
        pg.edit_and_supersede_grant(p.grant_id, approver, execution_mode="standing")


@pytest.mark.parametrize(
    "proposer",
    [
        "human:alice",
        "Human:alice",
        "HUMAN:alice",
        "user:alice",
        "admin:alice",
        "scanner\u202e",
        "scan ner",
        "scanner\nAPPROVED",
        "\uff53canner",
        "",
        "   ",
    ],
)
def test_proposal_cannot_spoof_human_provenance(oxigraph_tmp_path: Path, proposer: str) -> None:
    pg = PermissionGraph()
    with pytest.raises(ValueError, match="proposed_by"):
        pg.propose_grant("agent:bot", "read", "table/orders", proposed_by=proposer)


def test_unsigned_approvals_marked_and_refused_when_signing_required(
    oxigraph_tmp_path: Path,
) -> None:
    signer, pub = _keys()
    unsigned_pg = PermissionGraph()
    g = _approve(unsigned_pg, "agent:bot", "read", "table/orders")
    assert g.approval_signed is False
    vals = [
        q.object.value
        for q in unsigned_pg.store.quads_for_pattern(
            pyoxigraph.NamedNode(g.iri), pyoxigraph.NamedNode(G.P_APPROVAL_SIGNED), None, _GRAPH
        )
    ]
    assert vals == ["unsigned"]
    assert unsigned_pg.can_act("agent:bot", "read", "table/orders") is True

    enf = PermissionGraph(trusted_approver_keys=[pub], require_signed_approvals=True)
    assert enf.evaluate_access("agent:bot", "read", "table/orders") == "deny"
    # Flipping the marker does not help: there is still no valid signature
    _replace(enf, g.iri, G.P_APPROVAL_SIGNED, "signed")
    assert enf.evaluate_access("agent:bot", "read", "table/orders") == "deny"

    signed_pg = PermissionGraph(trusted_approver_keys=[pub], approval_signer=signer)
    g2 = _approve(signed_pg, "agent:bot2", "read", "table/orders")
    assert g2.approval_signed is True
    assert enf.evaluate_access("agent:bot2", "read", "table/orders") == "allow"


def test_store_injected_bot_approver_trips_invariant(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "agent:x", "read", "table/orders")
    _replace(pg, g.iri, G.P_APPROVED_BY, "human:bot")
    with pytest.raises(PermissionInvariantViolation, match="non-human approver"):
        run_all_invariants(pg.store)  # type: ignore[arg-type]


def test_ui_approver_is_strict_and_server_side(oxigraph_tmp_path: Path) -> None:
    graph = PermissionGraph()
    for bad in ("human:bot", "agent:evil", "Human:Alice", "human:ci"):
        with pytest.raises(ValueError):
            create_ui_server(graph, host="127.0.0.1", port=0, approver_id=bad)
