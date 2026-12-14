"""Unit tests for US-03: Pluggable SPARQL Safety Invariant Packs."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pyoxigraph
import pytest

from agent_rac import (
    GrantStatus,
    PermissionGraph,
    PermissionInvariantViolation,
    PermissionTriple,
    SensitivityLevel,
)
from agent_rac.grants import (
    _GRANT_CLASS,
    _RDF_TYPE,
    P_ACTION,
    P_APPROVED_AT,
    P_APPROVED_BY,
    P_PROPOSED_AT,
    P_PROPOSED_BY,
    P_RESOURCE,
    P_STATUS,
    P_SUBJECT,
    _dt_lit,
    _lit,
)
from agent_rac.invariants import (
    GRAPH_IRI,
    INVARIANTS,
    InvariantRegistry,
    run_all_invariants,
)


@pytest.fixture(autouse=True)
def _reset_invariants() -> Iterator[None]:
    """Ensure every test starts and ends with the default invariant registry."""
    INVARIANTS.reset()
    yield
    INVARIANTS.reset()


def _quad_count(pg: PermissionGraph) -> int:
    return len(list(pg.store.quads_for_pattern(None, None, None, None)))


# ── 1. no-self-escalation ─────────────────────────────────────────────────────


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_no_self_escalation_blocks_agent_writing_permissions_with_rollback(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant("rogue-bot", "write", "permissions/policy", proposed_by="scanner")
    quads_before = _quad_count(pg)

    with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
        pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")

    # Atomic rollback: graph unchanged and grant remains PROPOSED
    assert _quad_count(pg) == quads_before
    reloaded = pg.get_grant(g.grant_id)
    assert reloaded is not None
    assert reloaded.status == GrantStatus.PROPOSED
    assert pg.can_act("rogue-bot", "write", "permissions/policy") is False


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_no_self_escalation_blocks_every_action_on_permissions(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()

    # Agents may not even read the permission system (permanent rule, 2026-12-11).
    # A human may.
    g_human = pg.propose_grant("human:carol", "read", "permissions/policy", proposed_by="scanner")
    approved = pg.approve_grant(g_human.grant_id, "human:alice", execution_mode="standing")
    assert approved.status == GrantStatus.APPROVED

    for act, res in [
        ("read", "permissions/policy"),
        ("delete", "permissions/policy"),
        ("admin", "permissions/*"),
        ("write", "resource/permissions/graph"),
    ]:
        g_bad = pg.propose_grant("rogue-bot", act, res, proposed_by="scanner")
        before = _quad_count(pg)
        with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
            pg.approve_grant(g_bad.grant_id, "human:alice", execution_mode="standing")
        assert _quad_count(pg) == before


def test_no_self_escalation_detects_agent_as_approved_by(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    now = datetime.now(UTC)
    g_node = pyoxigraph.NamedNode("urn:agent-rac/grant/forged-agent-approval")
    graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
    quads = [
        pyoxigraph.Quad(
            g_node, pyoxigraph.NamedNode(_RDF_TYPE), pyoxigraph.NamedNode(_GRANT_CLASS), graph_node
        ),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_SUBJECT), _lit("agent:bot"), graph_node),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_ACTION), _lit("read"), graph_node),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_RESOURCE), _lit("table/orders"), graph_node),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_STATUS), _lit("approved"), graph_node),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_PROPOSED_BY), _lit("scanner"), graph_node),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_PROPOSED_AT), _dt_lit(now), graph_node),
        pyoxigraph.Quad(
            g_node, pyoxigraph.NamedNode(P_APPROVED_BY), _lit("agent:self-approver"), graph_node
        ),
        pyoxigraph.Quad(g_node, pyoxigraph.NamedNode(P_APPROVED_AT), _dt_lit(now), graph_node),
    ]
    pg.store.extend(quads)

    with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
        run_all_invariants(pg.store)  # type: ignore[arg-type]


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_edit_and_supersede_atomic_rollback_on_escalation(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g1 = pg.propose_grant("helper-bot", "read", "table/orders", proposed_by="scanner")
    pg.approve_grant(g1.grant_id, "human:alice", execution_mode="standing")
    quads_before = _quad_count(pg)

    with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
        pg.edit_and_supersede_grant(
            g1.grant_id,
            "human:bob",
            action="admin",
            resource="permissions/policy",
            execution_mode="standing",
        )

    assert _quad_count(pg) == quads_before
    orig = pg.get_grant(g1.grant_id)
    assert orig is not None
    assert orig.status == GrantStatus.APPROVED
    assert orig.superseded_by is None
    assert pg.can_act("helper-bot", "read", "table/orders") is True


# ── 2. no-audit-tampering ─────────────────────────────────────────────────────


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_no_audit_tampering_blocks_agent_and_role_on_audit_log(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()

    # Read on table/audit_log is permitted
    g_read = pg.propose_grant("auditor-bot", "read", "table/audit_log", proposed_by="scanner")
    assert pg.approve_grant(g_read.grant_id, "human:alice", execution_mode="standing").status == GrantStatus.APPROVED

    # Agent write/delete/admin on table/audit_log -> blocked + rollback
    for subj, act in [
        ("agent:triage-bot", "write"),
        ("agent:triage-bot", "delete"),
        ("agent:triage-bot", "admin"),
        ("role:auditor", "delete"),
    ]:
        g_bad = pg.propose_grant(subj, act, "table/audit_log", proposed_by="scanner")
        before = _quad_count(pg)
        with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
            pg.approve_grant(g_bad.grant_id, "human:alice", execution_mode="standing")
        assert _quad_count(pg) == before
        reloaded = pg.get_grant(g_bad.grant_id)
        assert reloaded is not None
        assert reloaded.status == GrantStatus.PROPOSED


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_no_audit_tampering_blocks_control_plane_audit_resource(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant(
        "ops-bot",
        "write",
        "infra/audit_stream",
        proposed_by="scanner",
        sensitivity=SensitivityLevel.CONTROL_PLANE,
    )
    before = _quad_count(pg)

    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        pg.approve_grant(g.grant_id, "human:sec", execution_mode="standing")

    assert _quad_count(pg) == before
    assert pg.can_act("ops-bot", "write", "infra/audit_stream") is False


@pytest.mark.asyncio
async def test_no_audit_tampering_legacy_triple_still_blocked(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    bad = PermissionTriple(subject="legacy_bot", predicate="write", object="table/audit_log")
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        await pg.write_triple(bad, None, approver_id="human:alice")  # type: ignore[arg-type]


# ── 3. no-lethal-trifecta ─────────────────────────────────────────────────────


def test_no_lethal_trifecta_blocks_secret_read_plus_external_egress(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()

    # Step 1: restricted secret read alone is allowed
    g_secret = pg.propose_grant("exfil-bot", "read", "secret/STRIPE_KEY", proposed_by="scanner")
    pg.approve_grant(g_secret.grant_id, "human:alice", execution_mode="standing")

    # Step 2: non-egress read (e.g. local table) is allowed alongside secret read
    g_table_read = pg.propose_grant("exfil-bot", "read", "table/orders", proposed_by="scanner")
    pg.approve_grant(g_table_read.grant_id, "human:alice", execution_mode="standing")

    # Step 3: adding ANY external egress (including HTTP GET/read on http/* or api/*) triggers lethal trifecta + atomic rollback
    for act, res in [
        ("read", "http/status.example.com"),
        ("read", "api/evil.example.com"),
        ("execute", "http/evil.example.com"),
        ("write", "http.*"),
        ("execute", "api/webhook"),
        ("write", "queue/outbound"),
        ("write", "channel/slack"),
    ]:
        g_egress = pg.propose_grant("exfil-bot", act, res, proposed_by="scanner")
        before = _quad_count(pg)
        with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
            pg.approve_grant(g_egress.grant_id, "human:bob", execution_mode="standing")
        assert _quad_count(pg) == before
        reloaded = pg.get_grant(g_egress.grant_id)
        assert reloaded is not None
        assert reloaded.status == GrantStatus.PROPOSED


def test_no_lethal_trifecta_sensitivity_restricted_and_revocation_clears(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    g_pii = pg.propose_grant(
        "crm-bot",
        "read",
        "table/customer_pii",
        proposed_by="scanner",
        sensitivity=SensitivityLevel.RESTRICTED,
    )
    pg.approve_grant(g_pii.grant_id, "human:alice", execution_mode="standing")

    g_egress = pg.propose_grant("crm-bot", "execute", "api/external_crm", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        pg.approve_grant(g_egress.grant_id, "human:bob", execution_mode="standing")

    # Revoking the restricted grant allows the egress grant to be approved
    pg.revoke_grant(g_pii.grant_id, "human:sec", reason="Removed PII access")
    approved = pg.approve_grant(g_egress.grant_id, "human:bob", execution_mode="standing")
    assert approved.status == GrantStatus.APPROVED


def test_no_lethal_trifecta_warn_mode_logs_and_allows(
    oxigraph_tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    INVARIANTS.set_mode("no-lethal-trifecta", "warn")
    pg = PermissionGraph()

    g1 = pg.propose_grant("warn-bot", "read", "secret/API_TOKEN", proposed_by="scanner")
    pg.approve_grant(g1.grant_id, "human:alice", execution_mode="standing")

    g2 = pg.propose_grant("warn-bot", "execute", "http/partner.example.com", proposed_by="scanner")
    with caplog.at_level(logging.WARNING, logger="agent_rac.invariants"):
        approved = pg.approve_grant(g2.grant_id, "human:bob", execution_mode="standing")

    assert approved.status == GrantStatus.APPROVED
    assert any("no-lethal-trifecta" in rec.message for rec in caplog.records)
    warnings = INVARIANTS.evaluate(pg.store)  # type: ignore[arg-type]
    assert any("no-lethal-trifecta" in w for w in warnings)


# ── 4. InvariantRegistry API: enable/disable & custom SPARQL / callable ───────


def test_registry_list_enable_disable_and_reset(oxigraph_tmp_path: Path) -> None:
    names = [spec.name for spec in INVARIANTS.list_invariants()]
    assert names == [
        "no-self-escalation",
        "no-audit-tampering",
        "no-lethal-trifecta",
    ]
    for name in names:
        assert INVARIANTS.is_enabled(name) is True
    assert INVARIANTS.is_enabled("nonexistent") is False

    # Disabling no-lethal-trifecta allows secret + external egress
    INVARIANTS.disable("no-lethal-trifecta")
    assert INVARIANTS.is_enabled("no-lethal-trifecta") is False

    pg = PermissionGraph()
    g1 = pg.propose_grant("bot-1", "read", "secret/stripe_key", proposed_by="scanner")
    pg.approve_grant(g1.grant_id, "human:alice", execution_mode="standing")
    g2 = pg.propose_grant("bot-1", "execute", "http/api.example.com", proposed_by="scanner")
    approved = pg.approve_grant(g2.grant_id, "human:alice", execution_mode="standing")
    assert approved.status == GrantStatus.APPROVED

    # Re-enabling detects the violation on evaluate()
    INVARIANTS.enable("no-lethal-trifecta")
    assert INVARIANTS.is_enabled("no-lethal-trifecta") is True
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        INVARIANTS.evaluate(pg.store)  # type: ignore[arg-type]

    # Unknown name raises KeyError; invalid severity raises ValueError
    with pytest.raises(KeyError):
        INVARIANTS.enable("unknown-pack")
    with pytest.raises(KeyError):
        INVARIANTS.disable("unknown-pack")
    with pytest.raises(KeyError):
        INVARIANTS.unregister("unknown-pack")
    with pytest.raises(ValueError, match="Invalid severity"):
        INVARIANTS.set_mode("no-lethal-trifecta", "invalid")


def test_custom_sparql_ask_invariant_blocks_and_rolls_back(oxigraph_tmp_path: Path) -> None:
    # Custom policy: no agent may hold active delete on any table/*
    custom_query = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?g <{_RDF_TYPE}> <{_GRANT_CLASS}> .
        ?g <{P_APPROVED_AT}> ?approvedAt .
        ?g <{P_ACTION}> ?act .
        ?g <{P_RESOURCE}> ?res .
        FILTER NOT EXISTS {{ ?g <urn:agent-rac/grant/prop/revokedAt> ?rev }}
        FILTER NOT EXISTS {{ ?g <urn:agent-rac/grant/prop/rejectedAt> ?rej }}
        FILTER(LCASE(STR(?act)) = "delete" && STRSTARTS(LCASE(STR(?res)), "table/"))
      }}
    }}
    """
    INVARIANTS.register(
        "no-table-deletes",
        custom_query,
        description="Agents must not hold active delete grants on any table/*",
    )

    pg = PermissionGraph()
    g = pg.propose_grant("cleanup-bot", "delete", "table/sessions", proposed_by="scanner")
    before = _quad_count(pg)

    with pytest.raises(PermissionInvariantViolation, match="no-table-deletes"):
        pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")
    assert _quad_count(pg) == before

    # Unregistering custom invariant allows approval
    INVARIANTS.unregister("no-table-deletes")
    approved = pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")
    assert approved.status == GrantStatus.APPROVED


def test_custom_callable_invariant_and_isolated_registry(oxigraph_tmp_path: Path) -> None:
    registry = InvariantRegistry()
    calls: list[int] = []

    def forbid_foo_resource(store: pyoxigraph.Store) -> None:
        calls.append(1)
        q = f"""
        ASK WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?g <{P_RESOURCE}> "doc/forbidden" .
            ?g <{P_APPROVED_AT}> ?t .
          }}
        }}
        """
        from agent_rac.invariants import sparql_ask_bool

        if sparql_ask_bool(store, q):
            msg = "Custom callable: doc/forbidden cannot be approved"
            raise PermissionInvariantViolation(msg)

    registry.register("forbid-doc", forbid_foo_resource, description="Block doc/forbidden")

    pg = PermissionGraph()
    g = pg.propose_grant("doc-bot", "read", "doc/forbidden", proposed_by="scanner")
    pg.approve_grant(g.grant_id, "human:alice", execution_mode="standing")

    with pytest.raises(PermissionInvariantViolation, match="doc/forbidden"):
        registry.evaluate(pg.store)  # type: ignore[arg-type]
    assert len(calls) == 1

    # Reset removes custom invariants and restores the 3 core built-ins
    registry.reset()
    assert len(registry.list_invariants()) == 3
    assert registry.get("forbid-doc") is None
