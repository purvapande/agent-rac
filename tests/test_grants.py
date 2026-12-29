"""Unit tests for US-02: Reified Temporal Grant Store & Lifecycle Engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent_rac import GrantStatus, PermissionGraph, RiskLevel
from agent_rac.grants import _resource_node_iri


def test_proposed_grant_never_evaluates_true(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant(
        "triage-bot",
        "read",
        "table/orders",
        proposed_by="scanner",
        risk_level=RiskLevel.MEDIUM,
        evidence="src/triage.py:42",
        reasoning="Reads customer order status",
    )
    assert g.status == GrantStatus.PROPOSED
    assert g.subject == "agent:triage-bot"
    assert g.action == "read"
    assert g.resource == "table/orders"
    assert g.evidence == "src/triage.py:42"
    assert pg.can_act("triage-bot", "read", "table/orders") is False


def test_approve_rejects_empty_or_agent_approver(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant("triage-bot", "read", "table/orders", proposed_by="scanner")

    with pytest.raises(ValueError, match="approver_id"):
        pg.approve_grant(g.grant_id, "", execution_mode="standing")
    with pytest.raises(ValueError, match="Agents cannot approve"):
        pg.approve_grant(g.grant_id, "agent:triage-bot", execution_mode="standing")
    with pytest.raises(ValueError, match="Agents cannot approve"):
        pg.approve_grant(g.grant_id, "AGENT:other-bot", execution_mode="standing")

    assert pg.can_act("triage-bot", "read", "table/orders") is False


def test_approve_indefinite_and_action_lattice(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant("billing-bot", "write", "table/invoices", proposed_by="scanner")
    approved = pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")

    assert approved.status == GrantStatus.APPROVED
    assert approved.approved_by == "human:alice"
    assert approved.effective_from is not None
    assert approved.effective_until is None

    # Action lattice: write satisfies read/propose/execute/write, not delete/admin
    assert pg.can_act("billing-bot", "read", "table/invoices") is True
    assert pg.can_act("billing-bot", "select", "table/invoices") is True
    assert pg.can_act("billing-bot", "write", "table/invoices") is True
    assert pg.can_act("billing-bot", "delete", "table/invoices") is False
    assert pg.can_act("billing-bot", "admin", "table/invoices") is False


def test_ttl_expiration_and_time_travel(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(minutes=30)
    t2 = t0 + timedelta(hours=1)
    t3 = t0 + timedelta(hours=2)

    g = pg.propose_grant("ops-bot", "execute", "infra/restart.sh", proposed_by="dev", proposed_at=t0)
    approved = pg.approve_grant(g.grant_id, "human:bob", effective_from=t0, ttl_seconds=3600, approved_at=t0, execution_mode="standing")
    assert approved.effective_until == t2

    assert pg.can_act("ops-bot", "execute", "infra/restart.sh", at=t0 - timedelta(seconds=1)) is False
    assert pg.can_act("ops-bot", "execute", "infra/restart.sh", at=t0) is True
    assert pg.can_act("ops-bot", "execute", "infra/restart.sh", at=t1) is True
    assert pg.can_act("ops-bot", "execute", "infra/restart.sh", at=t2) is False
    assert pg.can_act("ops-bot", "execute", "infra/restart.sh", at=t3) is False


def test_reject_grant_evaluates_false(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant("risk-bot", "delete", "table/users", proposed_by="scanner")
    rejected = pg.reject_grant(g.grant_id, "human:sec", reason="Too broad")
    assert rejected.status == GrantStatus.REJECTED
    assert rejected.rejection_reason == "Too broad"
    assert pg.can_act("risk-bot", "delete", "table/users") is False


def test_revoke_preserves_historical_triples_and_time_travel(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    t1 = datetime(2026, 6, 1, 11, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    t3 = datetime(2026, 6, 1, 13, 0, 0, tzinfo=UTC)

    g = pg.propose_grant("doc-bot", "read", "doc/handbook", proposed_by="scanner", proposed_at=t0)
    pg.approve_grant(g.grant_id, "human:alice", effective_from=t0, approved_at=t0, execution_mode="standing")
    triple_count_before = len(list(pg.store.quads_for_pattern(None, None, None, None)))

    revoked = pg.revoke_grant(g.grant_id, "human:bob", reason="Rotated", revoked_at=t2)
    triple_count_after = len(list(pg.store.quads_for_pattern(None, None, None, None)))

    # Append-only: triples were only added, never deleted
    assert triple_count_after > triple_count_before
    assert revoked.status == GrantStatus.REVOKED
    assert revoked.revoked_by == "human:bob"
    assert revoked.effective_until == t2

    # Time-travel checks
    assert pg.can_act("doc-bot", "read", "doc/handbook", at=t1) is True
    assert pg.can_act("doc-bot", "read", "doc/handbook", at=t2) is False
    assert pg.can_act("doc-bot", "read", "doc/handbook", at=t3) is False

    # Historical list_grants(as_of=...)
    as_of_t1 = pg.list_grants(subject="doc-bot", as_of=t1)
    assert len(as_of_t1) == 1
    assert as_of_t1[0].status == GrantStatus.APPROVED

    as_of_t3 = pg.list_grants(subject="doc-bot", as_of=t3)
    assert len(as_of_t3) == 1
    assert as_of_t3[0].status == GrantStatus.REVOKED


def test_edit_and_supersede_preserves_chain_and_history(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    t0 = datetime(2026, 6, 1, 9, 0, 0, tzinfo=UTC)
    t1 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 6, 1, 11, 0, 0, tzinfo=UTC)

    g1 = pg.propose_grant("sql-bot", "write", "table/orders", proposed_by="scanner", proposed_at=t0)
    pg.approve_grant(g1.grant_id, "human:alice", effective_from=t0, approved_at=t0, execution_mode="standing")
    quads_before = len(list(pg.store.quads_for_pattern(None, None, None, None)))

    # Narrow from write -> read at t1
    g2 = pg.edit_and_supersede_grant(
        g1.grant_id,
        "human:bob",
        action="read",
        reasoning="Narrowed to read-only",
        at=t1,
        execution_mode="standing",
    )
    quads_after = len(list(pg.store.quads_for_pattern(None, None, None, None)))
    assert quads_after > quads_before
    assert g2.supersedes == g1.grant_id
    assert g2.status == GrantStatus.APPROVED
    assert g2.action == "read"

    # At t0..t1 (before supersede): write was allowed
    assert pg.can_act("sql-bot", "write", "table/orders", at=t0 + timedelta(minutes=30)) is True
    # At t2 (after supersede): read is allowed, write is denied
    assert pg.can_act("sql-bot", "read", "table/orders", at=t2) is True
    assert pg.can_act("sql-bot", "write", "table/orders", at=t2) is False

    # Supersedes lineage chain
    chain = pg.get_supersedes_chain(g2.grant_id)
    assert [n.grant_id for n in chain] == [g1.grant_id, g2.grant_id]
    assert pg.get_supersedes_chain(g1.grant_id) == chain


def test_on_behalf_of_delegation_intersection(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g_agent = pg.propose_grant("rag-bot", "read", "doc/payroll", proposed_by="scanner")
    pg.approve_grant(g_agent.grant_id, "human:sec", execution_mode="standing")

    g_user = pg.propose_grant("user:alice", "read", "doc/payroll", proposed_by="hr")
    pg.approve_grant(g_user.grant_id, "human:sec", execution_mode="standing")

    assert pg.can_act("rag-bot", "read", "doc/payroll", on_behalf_of="alice") is True
    assert pg.can_act("rag-bot", "read", "doc/payroll", on_behalf_of="bob") is False


def test_global_wildcard_can_be_proposed_and_links_to_resource_root(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("agent:star", "read", "*", proposed_by="scanner")
    assert _resource_node_iri("*") == "urn:agent-rac/resource"
    assert pg.audit_shapes() == []
    assert pg.can_act("agent:star", "read", "table/orders") is False
    assert p.status == GrantStatus.PROPOSED
