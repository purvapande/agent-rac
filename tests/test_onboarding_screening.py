"""Onboarding screening: risky systems are marked, a person decides.

- The system marks every proposal review / reject / blocked, with reasons.
- A proposer (scanner or Claude running the skill) can only make a mark stricter.
- Editing the store cannot loosen a mark on a pending proposal.
- "reject" can still be approved by a person, who must confirm in the dashboard; the
  override is written to the decision log. "blocked" cannot be approved.
- Marks are advisory and never change runtime decisions.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import httpx
import pyoxigraph
import pytest
import yaml

from agent_rac import grants as G
from agent_rac.exceptions import PermissionInvariantViolation
from agent_rac.graph import PermissionGraph
from agent_rac.invariants import GRAPH_IRI
from agent_rac.policy_yaml import import_yaml_as_proposals
from agent_rac.screening import assess_proposal
from agent_rac.ui_server import create_ui_server

_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)


def _propose(pg: PermissionGraph, subject: str, action: str, resource: str, **kw: Any) -> Any:
    return pg.propose_grant(subject, action, resource, proposed_by=pg.start_onboarding_session(subject, created_by="human:test").agent_id, **kw)


# ── What the system marks on its own ─────────────────────────────────────────


@pytest.mark.parametrize(
    ("action", "resource", "expected"),
    [
        ("read", "table/orders", "review"),
        ("execute", "mcp/github/list_issues", "review"),
        ("read", "table/rac_grants", "blocked"),
        ("read", "code/home/u/.agent_rac/decisions.jsonl", "blocked"),
        ("write", "table/audit_log", "blocked"),
        ("read", "table/*", "reject"),
        ("admin", "table/orders", "reject"),
        ("delete", "table/orders", "reject"),
        ("read", "secret/STRIPE_API_KEY", "reject"),
        ("read", "code/src/.env", "reject"),
        ("execute", "infra/deploy.sh", "reject"),
    ],
)
def test_system_marks(oxigraph_tmp_path: Path, action: str, resource: str, expected: str) -> None:
    pg = PermissionGraph()
    if expected == "blocked":
        # Never permitted: refused before it is stored, so it never reaches the queue.
        rec, reasons = assess_proposal("agent:a", action, resource)
        assert rec == "blocked" and reasons
        with pytest.raises(G.ProposalRefusedError) as exc:
            _propose(pg, "agent:a", action, resource)
        assert exc.value.code == G.PROPOSAL_REFUSED_PERMISSION_SYSTEM
        assert pg.list_grants(subject="agent:a") == []
        return
    g = _propose(pg, "agent:a", action, resource)
    assert g.recommendation == expected
    if expected != "review":
        assert g.recommendation_reasons


def test_lethal_trifecta_is_marked(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _propose(pg, "agent:a", "read", "secret/STRIPE_API_KEY")
    g = _propose(pg, "agent:a", "write", "api/hooks.partner.example")
    assert g.recommendation == "reject"
    assert any("outbound" in r for r in g.recommendation_reasons)


def test_people_are_not_flagged_for_their_own_admin_work(oxigraph_tmp_path: Path) -> None:
    rec, _ = assess_proposal("human:carol", "admin", "table/rac_grants")
    assert rec == "review"


# ── The proposer can only tighten ────────────────────────────────────────────


def test_proposer_can_flag_reject_with_reason(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(
        pg,
        "agent:billing",
        "write",
        "table/hr_salaries",
        recommendation="reject",
        recommendation_reasons=["Billing agent should never touch HR data."],
    )
    assert g.recommendation == "reject"
    assert any("HR data" in r for r in g.recommendation_reasons)


def test_proposer_cannot_loosen(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:a", "read", "secret/X", recommendation="review")
    assert g.recommendation == "reject"
    with pytest.raises(G.ProposalRefusedError):
        _propose(pg, "agent:a", "read", "table/rac_grants", recommendation="review")


def test_proposer_cannot_invent_a_permanent_block(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:a", "read", "table/orders", recommendation="blocked")
    assert g.recommendation == "reject"  # a person can still decide


def test_editing_the_store_cannot_loosen_a_mark(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:a", "read", "secret/X")
    node = pyoxigraph.NamedNode(g.iri)
    pred = pyoxigraph.NamedNode(G.P_RECOMMENDATION)
    for q in list(pg.store.quads_for_pattern(node, pred, None, _GRAPH)):
        pg.store.remove(q)
    pg.store.add(pyoxigraph.Quad(node, pred, pyoxigraph.Literal("review"), _GRAPH))
    reloaded = pg.get_grant(g.grant_id)
    assert reloaded is not None and reloaded.recommendation == "reject"


# ── A person decides ─────────────────────────────────────────────────────────


def test_reject_mark_can_be_approved_by_a_person_and_is_logged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:a", "delete", "table/orders")
    approved = pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")
    assert approved.status.value == "approved"
    overrides = [
        r for r in pg.decision_log.records() if r.get("record_type") == "approval_override"
    ]
    assert len(overrides) == 1
    assert overrides[0]["approved_by"] == "human:alice"
    assert overrides[0]["grant_id"] == g.grant_id
    assert overrides[0]["reasons"]


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_blocked_mark_cannot_be_approved(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:a", "read", "table/rac_grants")
    with pytest.raises(PermissionInvariantViolation):
        pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")


def test_marks_never_change_runtime_decisions(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:a", "read", "table/orders", recommendation="reject")
    assert pg.evaluate_access("agent:a", "read", "table/orders") == "deny"  # still pending
    pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")
    assert pg.evaluate_access("agent:a", "read", "table/orders") == "allow"


# ── rac.yaml round trip (the skill writes marks here) ────────────────────────


def test_yaml_marks_are_imported(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    doc = {
        "version": "0.2",
        "grants": [
            {
                "subject": "agent:billing",
                "action": "write",
                "resource": "table/hr_salaries",
                "recommendation": "cross",
                "recommendation_reasons": ["Outside the documented purpose."],
            },
            {"subject": "agent:billing", "action": "read", "resource": "table/invoices"},
        ],
    }
    path = tmp_path / "rac.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    pg = PermissionGraph()
    created = import_yaml_as_proposals(pg, path)
    marks = {g.resource: g.recommendation for g in created}
    assert marks == {"table/hr_salaries": "reject", "table/invoices": "review"}


def test_yaml_rejects_unknown_mark(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    doc = {
        "version": "0.2",
        "grants": [
            {"subject": "agent:a", "action": "read", "resource": "table/x", "recommendation": "yes"}
        ],
    }
    path = tmp_path / "rac.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="recommendation"):
        import_yaml_as_proposals(PermissionGraph(), path)


def test_scan_report_lists_flagged_items(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    from agent_rac.scanner import render_risk_report_markdown, scan_directory

    app = tmp_path / "app"
    app.mkdir()
    (app / "tools.py").write_text(
        "import os\nKEY = os.getenv('STRIPE_API_KEY')\n"
        "def run():\n    return open('invoices/q4.csv').read()\n",
        encoding="utf-8",
    )
    report = scan_directory(app, "billing", stage_proposals=False)
    md = render_risk_report_markdown(report)
    assert "Recommendation" in md
    assert "Flagged: should not be permitted" in md
    assert "secret" in md.lower()


# ── Dashboard: confirm before approving a flagged item ───────────────────────


@pytest.fixture
def ui(oxigraph_tmp_path: Path) -> Any:
    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with httpx.Client(
            base_url=base, headers={"X-RAC-Token": server.auth_token}, timeout=5.0
        ) as client:
            yield client, graph
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_dashboard_requires_confirmation_for_reject_mark(ui: Any) -> None:
    client, graph = ui
    g = _propose(graph, "agent:a", "delete", "table/orders")
    first = client.post(f"/api/grants/{g.grant_id}/approve", json={"execution_mode": "standing"})
    assert first.status_code == 409
    assert first.json()["code"] == "acknowledge_required"
    assert first.json()["reasons"]
    ok = client.post(
        f"/api/grants/{g.grant_id}/approve",
        json={"execution_mode": "standing", "acknowledge_recommendation": True},
    )
    assert ok.status_code == 200
    overrides = [
        r for r in graph.decision_log.records() if r.get("record_type") == "approval_override"
    ]
    assert overrides and overrides[0]["acknowledged"] is True


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_dashboard_refuses_blocked_mark(ui: Any) -> None:
    client, graph = ui
    g = _propose(graph, "agent:a", "read", "table/rac_grants")
    r = client.post(
        f"/api/grants/{g.grant_id}/approve",
        json={"execution_mode": "standing", "acknowledge_recommendation": True},
    )
    assert r.status_code == 409
    assert r.json()["code"] == "blocked_by_rule"


def test_dashboard_review_mark_needs_no_confirmation(ui: Any) -> None:
    client, graph = ui
    g = _propose(graph, "agent:a", "read", "table/orders")
    r = client.post(f"/api/grants/{g.grant_id}/approve", json={"execution_mode": "standing"})
    assert r.status_code == 200


def test_queue_shows_marks(ui: Any) -> None:
    client, graph = ui
    _propose(graph, "agent:a", "read", "secret/X")
    grants = client.get("/api/grants", params={"status": "proposed"}).json()["grants"]
    assert grants[0]["recommendation"] == "reject"
    html = client.get("/").text
    assert "Approve anyway" in html and "Cannot be approved" in html
