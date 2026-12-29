"""Unit tests for US-04: Declarative rac.yaml Schema, Compiler & Export/Import."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent_rac.grants import GrantStatus, RiskLevel
from agent_rac.graph import PermissionGraph
from agent_rac.policy_yaml import (
    PolicySpec,
    PolicyValidationError,
    diff_yaml_against_graph,
    export_graph_to_yaml,
    import_yaml_as_proposals,
    load_policy_yaml,
    parse_policy_yaml,
)
from agent_rac.vocabulary import VOCABULARY, SensitivityLevel


@pytest.fixture(autouse=True)
def _reset_vocabulary() -> Iterator[None]:
    """Ensure custom categories registered in a test never leak to other tests."""
    VOCABULARY.reset()
    yield
    VOCABULARY.reset()


# ── Round-trip Export -> Import ────────────────────────────────────────────


def test_export_import_round_trip_produces_identical_normalized_grants(
    oxigraph_tmp_path: Path,
    tmp_path: Path,
) -> None:
    pg1 = PermissionGraph(store_path=tmp_path / "store1")
    t_until = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)

    g1 = pg1.propose_grant(
        "triage-bot",
        "select",  # alias -> read
        "table/orders",
        proposed_by="scanner",
        risk_level=RiskLevel.LOW,
        sensitivity=SensitivityLevel.CONFIDENTIAL,
        evidence="src/triage.py:12",
        reasoning="Reads order status for triage",
    )
    pg1.approve_grant(g1.grant_id, "human:alice", effective_until=t_until, execution_mode="standing")

    pg1.propose_grant(
        "deploy-bot",
        "invoke",  # alias -> execute
        "mcp/github/create_pr",
        proposed_by="scanner",
        risk_level=RiskLevel.HIGH,
        reasoning="Opens release PRs",
    )

    out_file = tmp_path / "exported_rac.yaml"
    yaml_text = export_graph_to_yaml(pg1, out_file)
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8") == yaml_text

    # Re-import into a fresh PermissionGraph
    PermissionGraph.reset_store_for_tests()
    pg2 = PermissionGraph(store_path=tmp_path / "store2")
    imported = import_yaml_as_proposals(pg2, out_file, proposed_by="ci-sync")

    assert len(imported) == 2

    def _sig(grants: list) -> set[tuple]:
        return {
            (
                g.subject,
                g.action,
                g.resource,
                g.risk_level,
                g.sensitivity,
                g.evidence,
                g.reasoning,
                g.effective_until,
            )
            for g in grants
        }

    orig_active_or_proposed = [
        g for g in pg1.list_grants() if g.status in (GrantStatus.APPROVED, GrantStatus.PROPOSED)
    ]
    assert _sig(imported) == _sig(orig_active_or_proposed)

    # Diffing the exported YAML against the re-imported graph shows zero drift
    diff = diff_yaml_against_graph(pg2, out_file)
    assert not diff.has_changes
    assert diff.added == []
    assert diff.removed == []
    assert diff.modified == []


def test_export_include_history_controls_revoked_and_rejected(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    g_approved = pg.propose_grant("bot-a", "read", "table/orders", proposed_by="dev")
    pg.approve_grant(g_approved.grant_id, "human:alice", execution_mode="standing")

    g_proposed = pg.propose_grant("bot-b", "write", "doc/notes", proposed_by="dev")
    assert g_proposed.status == GrantStatus.PROPOSED

    g_rejected = pg.propose_grant("bot-c", "delete", "table/users", proposed_by="dev")
    pg.reject_grant(g_rejected.grant_id, "human:sec", reason="Too dangerous")

    g_revoked = pg.propose_grant("bot-d", "execute", "infra/deploy.sh", proposed_by="dev")
    pg.approve_grant(g_revoked.grant_id, "human:alice", execution_mode="standing")
    pg.revoke_grant(g_revoked.grant_id, "human:alice", reason="Incident")

    default_yaml = export_graph_to_yaml(pg)
    default_spec = load_policy_yaml(default_yaml)
    assert {g.subject for g in default_spec.all_grants()} == {"agent:bot-a", "agent:bot-b"}

    history_yaml = export_graph_to_yaml(pg, include_history=True)
    history_spec = load_policy_yaml(history_yaml)
    assert {g.subject for g in history_spec.all_grants()} == {
        "agent:bot-a",
        "agent:bot-b",
        "agent:bot-c",
        "agent:bot-d",
    }


# ── Never Auto-Approve ─────────────────────────────────────────────────────


def test_import_yaml_never_auto_approves_top_level_or_agent_grants(
    oxigraph_tmp_path: Path,
    tmp_path: Path,
) -> None:
    yaml_content = """
version: "0.2"
namespace: "urn:agent-rac"
agents:
  triage-bot:
    description: "Customer triage assistant"
    owner: "team:support"
    grants:
      - action: read
        resource: table/orders
        status: approved
        approved_by: "human:alice"
        risk_level: low
grants:
  - subject: billing-bot
    action: write
    resource: table/invoices
    status: approved
    approved_by: "human:bob"
    risk_level: high
"""
    yaml_file = tmp_path / "rac.yaml"
    yaml_file.write_text(yaml_content, encoding="utf-8")

    pg = PermissionGraph()
    imported = import_yaml_as_proposals(pg, yaml_file, proposed_by="rac-yaml")

    assert len(imported) == 2
    for node in imported:
        assert node.status == GrantStatus.PROPOSED
        assert node.approved_by is None
        assert node.approved_at is None
        assert node.proposed_by == "rac-yaml"

    # Neither grant is active until explicitly approved by a human
    assert pg.can_act("triage-bot", "read", "table/orders") is False
    assert pg.can_act("billing-bot", "write", "table/invoices") is False

    # After human approval, can_act evaluates True
    triage_grant = next(g for g in imported if g.subject == "agent:triage-bot")
    pg.approve_grant(triage_grant.grant_id, "human:alice", execution_mode="standing")
    assert pg.can_act("triage-bot", "read", "table/orders") is True
    assert pg.can_act("billing-bot", "write", "table/invoices") is False


# ── Diff Engine ────────────────────────────────────────────────────────────


def test_diff_yaml_against_graph_detects_added_removed_and_modified(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()

    # Unchanged grant (approved in graph; YAML uses alias 'select' -> 'read')
    g_same = pg.propose_grant("bot-same", "read", "table/orders", proposed_by="dev")
    pg.approve_grant(g_same.grant_id, "human:alice", execution_mode="standing")

    # Modified action grant: read in graph -> write in YAML
    g_mod_action = pg.propose_grant("bot-mod", "read", "table/invoices", proposed_by="dev")
    pg.approve_grant(g_mod_action.grant_id, "human:alice", execution_mode="standing")

    # Modified metadata grant: risk_level low in graph -> high in YAML
    pg.propose_grant(
        "bot-risk",
        "execute",
        "mcp/github/pr",
        proposed_by="dev",
        risk_level=RiskLevel.LOW,
    )

    # Removed grant: present in graph, absent in YAML
    g_removed = pg.propose_grant("bot-old", "delete", "table/legacy", proposed_by="dev")
    pg.approve_grant(g_removed.grant_id, "human:alice", execution_mode="standing")

    # Revoked grant in graph should be ignored by diff
    g_revoked = pg.propose_grant("bot-revoked", "read", "secret/OLD_KEY", proposed_by="dev")
    pg.approve_grant(g_revoked.grant_id, "human:alice", execution_mode="standing")
    pg.revoke_grant(g_revoked.grant_id, "human:alice")

    desired_yaml = """
version: "0.2"
grants:
  - subject: agent:bot-same
    action: select
    resource: table/orders
  - subject: agent:bot-mod
    action: write
    resource: table/invoices
  - subject: agent:bot-risk
    action: execute
    resource: mcp/github/pr
    risk_level: high
  - subject: agent:bot-new
    action: read
    resource: doc/runbook
"""
    diff = diff_yaml_against_graph(pg, desired_yaml)

    assert diff.has_changes is True

    # Added
    assert len(diff.added) == 1
    assert diff.added[0].subject == "agent:bot-new"
    assert diff.added[0].action == "read"
    assert diff.added[0].resource == "doc/runbook"

    # Removed (bot-old only, NOT bot-revoked)
    assert len(diff.removed) == 1
    assert diff.removed[0].subject == "agent:bot-old"
    assert diff.removed[0].action == "delete"
    assert diff.removed[0].resource == "table/legacy"

    # Modified (bot-mod action change + bot-risk risk_level change)
    assert len(diff.modified) == 2
    mod_by_subj = {m.subject: m for m in diff.modified}

    assert "agent:bot-mod" in mod_by_subj
    assert mod_by_subj["agent:bot-mod"].changes == {"action": ("read", "write")}
    assert mod_by_subj["agent:bot-mod"].before.action == "read"
    assert mod_by_subj["agent:bot-mod"].after.action == "write"

    assert "agent:bot-risk" in mod_by_subj
    assert mod_by_subj["agent:bot-risk"].changes == {"risk_level": ("low", "high")}


# ── Custom Categories ──────────────────────────────────────────────────────


def test_custom_categories_declared_in_yaml_validate_and_register(
    oxigraph_tmp_path: Path,
    tmp_path: Path,
) -> None:
    yaml_content = """
version: "0.2"
custom_categories:
  - name: erp
    aliases: [sap, netsuite]
    default_sensitivity: restricted
    description: "Enterprise ERP systems and ledgers"
resource_groups:
  finance_erp:
    - erp/ledgers/gl
    - sap/invoices
agents:
  finance-bot:
    grants:
      - action: read
        resource: erp/ledgers/gl
      - action: propose
        resource: sap/invoices
"""
    assert VOCABULARY.is_known_prefix("erp") is False
    assert VOCABULARY.is_known_prefix("sap") is False

    pg = PermissionGraph()
    imported = import_yaml_as_proposals(pg, yaml_content)
    assert len(imported) == 2
    assert all(g.status == GrantStatus.PROPOSED for g in imported)

    # Custom category and aliases are now registered in VOCABULARY
    assert VOCABULARY.is_known_prefix("erp") is True
    assert VOCABULARY.is_known_prefix("sap") is True
    assert VOCABULARY.resolve_category("sap").name == "erp"
    assert VOCABULARY.resolve_category("erp").default_sensitivity == SensitivityLevel.RESTRICTED

    # Exporting includes custom_categories so round-trip works even after VOCABULARY.reset()
    exported = export_graph_to_yaml(pg)
    VOCABULARY.reset()
    assert VOCABULARY.is_known_prefix("erp") is False

    reloaded = load_policy_yaml(exported)
    assert len(reloaded.custom_categories) == 1
    assert reloaded.custom_categories[0].name == "erp"
    # Parsing alone never changes the process-wide vocabulary; importing does.
    assert VOCABULARY.is_known_prefix("erp") is False
    import_yaml_as_proposals(pg, exported)
    assert VOCABULARY.is_known_prefix("erp") is True


def test_invalid_yaml_does_not_pollute_vocabulary_with_custom_categories() -> None:
    bad_yaml = """
version: "0.2"
custom_categories:
  - name: transient_cat
grants:
  - subject: bot
    action: not_a_real_action
    resource: transient_cat/item1
"""
    with pytest.raises(PolicyValidationError, match="Unknown action"):
        parse_policy_yaml(bad_yaml)

    assert VOCABULARY.is_known_prefix("transient_cat") is False


# ── Fail-Fast Validation Errors ────────────────────────────────────────────


def test_invalid_resource_category_fails_fast() -> None:
    bad_yaml = """
version: "0.2"
grants:
  - subject: triage-bot
    action: read
    resource: bogus_category/orders
"""
    with pytest.raises(PolicyValidationError) as exc_info:
        load_policy_yaml(bad_yaml)

    assert isinstance(exc_info.value, ValueError)
    msg = str(exc_info.value)
    assert "bogus_category" in msg
    assert "grants[0].resource" in msg


def test_invalid_resource_category_in_agent_grants_and_resource_groups_fails_fast() -> None:
    bad_agent_yaml = """
version: "0.2"
agents:
  helper-bot:
    grants:
      - action: read
        resource: nonexistent/foo
"""
    with pytest.raises(PolicyValidationError, match=r"agents\.helper-bot\.grants\[0\]\.resource"):
        load_policy_yaml(bad_agent_yaml)

    bad_group_yaml = """
version: "0.2"
resource_groups:
  core:
    - table/orders
    - unknown_cat/bar
"""
    with pytest.raises(PolicyValidationError, match=r"resource_groups\.core\[1\]"):
        load_policy_yaml(bad_group_yaml)


def test_missing_resource_identifier_or_prefix_fails_fast() -> None:
    for bad_res in ("table/", "bare_resource_without_slash"):
        bad_yaml = f"""
version: "0.2"
grants:
  - subject: bot
    action: read
    resource: "{bad_res}"
"""
        with pytest.raises(PolicyValidationError, match="Invalid resource"):
            load_policy_yaml(bad_yaml)


def test_unknown_action_fails_fast_with_field_details() -> None:
    bad_yaml = """
version: "0.2"
grants:
  - subject: triage-bot
    action: teleport
    resource: table/orders
"""
    with pytest.raises(PolicyValidationError) as exc_info:
        load_policy_yaml(bad_yaml)

    assert isinstance(exc_info.value, ValueError)
    msg = str(exc_info.value)
    assert "teleport" in msg
    assert "grants.0.action" in msg


def test_malformed_yaml_fails_fast_with_line_details() -> None:
    malformed = "version: '0.2'\ngrants:\n  - subject: [unclosed\n"
    with pytest.raises(PolicyValidationError) as exc_info:
        load_policy_yaml(malformed)

    assert isinstance(exc_info.value, ValueError)
    assert exc_info.value.line is not None
    assert "line" in str(exc_info.value).lower()


def test_empty_or_non_mapping_yaml_fails_fast() -> None:
    with pytest.raises(PolicyValidationError, match="Empty policy YAML"):
        parse_policy_yaml("")

    with pytest.raises(PolicyValidationError, match="root document must be a mapping"):
        parse_policy_yaml("- item1\n- item2\n")


def test_top_level_grant_missing_subject_fails_fast() -> None:
    bad_yaml = """
version: "0.2"
grants:
  - action: read
    resource: table/orders
"""
    with pytest.raises(PolicyValidationError, match=r"grants\[0\]\.subject"):
        load_policy_yaml(bad_yaml)


def test_invalid_temporal_bounds_and_extra_fields_fail_fast() -> None:
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    t_before = t0 - timedelta(hours=1)
    bad_time_yaml = f"""
version: "0.2"
grants:
  - subject: bot
    action: read
    resource: table/orders
    effective_from: "{t0.isoformat()}"
    effective_until: "{t_before.isoformat()}"
"""
    with pytest.raises(PolicyValidationError, match="effective_until must be after effective_from"):
        load_policy_yaml(bad_time_yaml)

    bad_extra_yaml = """
version: "0.2"
unknown_top_level_key: true
"""
    with pytest.raises(PolicyValidationError, match="unknown_top_level_key"):
        load_policy_yaml(bad_extra_yaml)


def test_load_policy_yaml_supports_path_string_and_missing_file(tmp_path: Path) -> None:
    valid_yaml = """
version: "0.2"
invariants:
  no_self_approval: true
grants:
  - subject: bot
    action: read
    resource: db.*
"""
    p = tmp_path / "policy.yaml"
    p.write_text(valid_yaml, encoding="utf-8")

    spec_from_path = load_policy_yaml(p)
    spec_from_str_path = load_policy_yaml(str(p))
    spec_from_raw = load_policy_yaml(valid_yaml)

    assert isinstance(spec_from_path, PolicySpec)
    assert spec_from_path == spec_from_str_path == spec_from_raw
    assert spec_from_path.invariants == {"no_self_approval": True}

    with pytest.raises(FileNotFoundError):
        load_policy_yaml(str(tmp_path / "does_not_exist.yaml"))
