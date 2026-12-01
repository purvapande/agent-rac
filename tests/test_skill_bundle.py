"""Tests for US-11: rac-scope-discovery Agent Skill Bundle."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agent_rac import (
    ActionTier,
    GrantStatus,
    PermissionGraph,
    RiskLevel,
)
from agent_rac.cli import main as cli_main
from agent_rac.invariants import INVARIANTS
from agent_rac.vocabulary import BUILTIN_CATEGORIES, DEFAULT_ACTION_ALIASES

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = REPO_ROOT / "skills" / "rac-scope-discovery"
SKILL_MD = SKILL_DIR / "SKILL.md"
TAXONOMY_MD = SKILL_DIR / "references" / "taxonomy.md"
RISK_MATRIX_MD = SKILL_DIR / "references" / "risk_matrix.md"


def _parse_frontmatter(markdown_path: Path) -> tuple[dict[str, object], str]:
    text = markdown_path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{markdown_path} must start with YAML frontmatter"
    parts = text.split("---\n", 2)
    assert len(parts) == 3, f"{markdown_path} must have closing '---' frontmatter delimiter"
    meta = yaml.safe_load(parts[1])
    assert isinstance(meta, dict), "YAML frontmatter must parse to a mapping"
    return meta, parts[2]


# ── Skill Bundle Structure & Content Validation ────────────────────────────


def test_skill_md_frontmatter_and_workflow() -> None:
    assert SKILL_MD.is_file(), f"Missing {SKILL_MD}"
    meta, body = _parse_frontmatter(SKILL_MD)

    assert meta.get("name") == "rac-scope-discovery"
    assert isinstance(meta.get("description"), str) and len(meta["description"].strip()) > 20
    assert meta.get("version") == "0.2.0"

    # Required 4-step workflow headings
    for heading in (
        "Step 1: Confirm Scope",
        "Step 2: Discover & Contextualize",
        "Step 3: Stage Proposals (Never Self-Approve)",
        "Step 4: Admin Review & Enforcement Wiring",
    ):
        assert heading in body, f"Missing required workflow section: {heading}"

    # Key CLI commands, security rules, dashboard, enforcement wiring, and reference links
    for expected in (
        "rac scan <scope> --agent <id> --yaml-out rac.yaml --report-out rac-risk-report.md",
        'status="proposed"',
        "approve_grant",
        "agent:",
        "separation-of-duties",
        "Approval Queue",
        "@rac.guard",
        "rac mcp-proxy",
        "references/taxonomy.md",
        "references/risk_matrix.md",
    ):
        assert expected in body, f"SKILL.md missing expected guidance: {expected}"


def test_taxonomy_reference_completeness() -> None:
    assert TAXONOMY_MD.is_file(), f"Missing {TAXONOMY_MD}"
    content = TAXONOMY_MD.read_text(encoding="utf-8")

    # Canonical IRI shape
    assert "urn:agent-rac/resource/<cat>/<id>" in content

    # All 10 canonical resource categories, aliases, and default sensitivities
    assert len(BUILTIN_CATEGORIES) == 10
    for spec in BUILTIN_CATEGORIES:
        assert f"`{spec.name}`" in content, f"Missing canonical category {spec.name}"
        assert f"`{spec.default_sensitivity.value}`" in content
        for alias in spec.aliases:
            assert f"`{alias}`" in content, f"Missing alias {alias} for category {spec.name}"

    # 6-tier action lattice and built-in aliases
    for tier in ActionTier:
        assert f"`{tier.value}`" in content, f"Missing action tier {tier.value}"
    for alias in DEFAULT_ACTION_ALIASES:
        assert f"`{alias}`" in content, f"Missing action alias {alias}"


def test_risk_matrix_reference_completeness() -> None:
    assert RISK_MATRIX_MD.is_file(), f"Missing {RISK_MATRIX_MD}"
    content = RISK_MATRIX_MD.read_text(encoding="utf-8")

    # All 4 risk levels
    for level in RiskLevel:
        assert f"`{level.value}`" in content, f"Missing risk level {level.value}"

    # Contextual elevation rules
    for term in ("wildcard", "dynamic", "lethal_trifecta"):
        assert term in content.lower(), f"Missing contextual elevation rule: {term}"

    # All 4 built-in SPARQL safety invariants
    builtin_names = [spec.name for spec in INVARIANTS.list_invariants() if spec.builtin]
    assert set(builtin_names) == {
        "no-self-escalation",
        "no-audit-tampering",
        "no-lethal-trifecta",
        "separation-of-duties",
    }
    for inv_name in builtin_names:
        assert f"`{inv_name}`" in content, f"Missing built-in invariant {inv_name}"


# ── End-to-End Discovery Workflow Simulation ───────────────────────────────


def test_end_to_end_discovery_workflow(tmp_path: Path) -> None:
    """Simulate the 4-step rac-scope-discovery workflow on a sample agent project."""
    project_dir = tmp_path / "sample_agent"
    project_dir.mkdir()

    # Step 1: Sample agent project spanning Python, SQL, MCP, and .env surfaces
    (project_dir / "worker.py").write_text(
        "\n".join(
            [
                "import os",
                "import httpx",
                "",
                'API_KEY = os.getenv("STRIPE_API_KEY")',
                'SQL = "SELECT id, total FROM orders WHERE status = \'open\'"',
                "",
                "def read_prompt():",
                '    with open("prompts/system.txt", "r") as f:',
                "        return f.read()",
                "",
                "def notify_billing(payload):",
                '    return httpx.post("https://api.stripe.com/v1/charges", json=payload)',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (project_dir / "schema.sql").write_text(
        "SELECT * FROM customers;\n",
        encoding="utf-8",
    )
    (project_dir / "mcp.json").write_text(
        '{"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}}}\n',
        encoding="utf-8",
    )
    (project_dir / ".env.example").write_text(
        "STRIPE_API_KEY=sk_test_placeholder\n",
        encoding="utf-8",
    )

    store_dir = tmp_path / "oxigraph_store"
    yaml_out = tmp_path / "rac.yaml"
    report_out = tmp_path / "rac-risk-report.md"
    agent_id = "billing-bot"

    try:
        # Step 2 & 3: Run `rac scan` to discover, stage proposed grants, and emit YAML + risk report
        exit_code = cli_main(
            [
                "scan",
                str(project_dir),
                "--agent",
                agent_id,
                "--store",
                str(store_dir),
                "--yaml-out",
                str(yaml_out),
                "--report-out",
                str(report_out),
            ]
        )
        assert exit_code == 0

        # Verify rac.yaml and rac-risk-report.md artifacts
        assert yaml_out.is_file()
        assert report_out.is_file()

        yaml_doc = yaml.safe_load(yaml_out.read_text(encoding="utf-8"))
        assert yaml_doc["version"] == "0.2"
        assert len(yaml_doc["grants"]) > 0
        assert all(g["status"] == "proposed" for g in yaml_doc["grants"])

        report_text = report_out.read_text(encoding="utf-8")
        assert f"`{agent_id}`" in report_text
        assert "Lethal Trifecta Detected:** YES" in report_text
        assert "table/orders" in report_text
        assert "secret/STRIPE_API_KEY" in report_text
        assert "api/api.stripe.com" in report_text
        assert "mcp/github/*" in report_text

        # Inspect Oxigraph store directly: all staged grants must be status='proposed'
        PermissionGraph._store = None
        graph = PermissionGraph(store_path=str(store_dir))
        proposed = graph.list_grants(subject=agent_id, status=GrantStatus.PROPOSED)
        assert len(proposed) == len(yaml_doc["grants"])
        for g in proposed:
            assert g.status == GrantStatus.PROPOSED
            assert g.evidence and ":" in g.evidence
            assert g.risk_level in tuple(RiskLevel)
            assert g.reasoning

        # Proposed grants MUST NOT authorize access before human approval
        assert graph.can_act(agent_id, "read", "table/orders") is False
        assert graph.can_act(agent_id, "read", "code/prompts/system.txt") is False
        assert graph.can_act(agent_id, "execute", "mcp/github/create_pr") is False

        # Hard security rule: agent cannot self-approve
        orders_grant = next(
            g for g in proposed if g.resource == "table/orders" and g.action == "read"
        )
        with pytest.raises(ValueError, match="Agents cannot approve grants"):
            graph.approve_grant(orders_grant.grant_id, approver_id=f"agent:{agent_id}")
        assert graph.can_act(agent_id, "read", "table/orders") is False

        # Step 4: Human administrator approves the table/orders read proposal -> access granted
        approved = graph.approve_grant(orders_grant.grant_id, approver_id="human:alice")
        assert approved.status == GrantStatus.APPROVED
        assert approved.approved_by == "human:alice"
        assert graph.can_act(agent_id, "read", "table/orders") is True
    finally:
        PermissionGraph._store = None
