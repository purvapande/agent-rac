"""Comprehensive tests for MultiSurfaceScanner, contextual risk scoring, and the rac CLI."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent_rac.cli import main as cli_main
from agent_rac.grants import GrantStatus, RiskLevel
from agent_rac.graph import PermissionGraph
from agent_rac.policy_yaml import load_policy_yaml
from agent_rac.scanner import (
    DiscoveryReport,
    MultiSurfaceScanner,
    scan_directory,
    score_finding,
)
from agent_rac.vocabulary import SensitivityLevel


def _create_sample_agent_dir(base: Path) -> Path:
    agent_dir = base / "sample_agent"
    agent_dir.mkdir(parents=True, exist_ok=True)

    # 1. Python file: imports, open, Path, subprocess, os.system, httpx, requests, os.getenv, os.environ, FastMCP
    (agent_dir / "agent.py").write_text(
        "\n".join(
            [
                "import os",
                "import subprocess",
                "from pathlib import Path",
                "import httpx",
                "import requests",
                "",
                "STRIPE_KEY = os.getenv('STRIPE_API_KEY')",
                "DB_PASS = os.environ['DB_PASSWORD']",
                "",
                "def run_agent(dynamic_path: str, target_url: str):",
                "    cfg = open('config/settings.json', 'r').read()",
                "    dyn = open(dynamic_path, 'w').write('x')",
                "    Path('notes/out.txt').write_text('hello')",
                "    Path('notes/tmp.txt').unlink()",
                "    subprocess.run(['git', 'status'])",
                "    os.system('uptime')",
                "    httpx.post('https://api.stripe.com/v1/charges')",
                "    requests.get(target_url)",
                "    return cfg, dyn",
                "",
                "@mcp.tool",
                "def search_docs(query: str) -> str:",
                "    return query",
                "",
                "@server.tool(name='create_ticket')",
                "async def make_ticket(title: str) -> str:",
                "    return title",
            ]
        ),
        encoding="utf-8",
    )

    # 2. SQLAlchemy + Alembic Python file
    (agent_dir / "models.py").write_text(
        "\n".join(
            [
                "import sqlalchemy as sa",
                "from alembic import op",
                "",
                "invoices_tbl = sa.Table('invoices', sa.MetaData())",
                "",
                "class Customer:",
                "    __tablename__ = 'customers'",
                "",
                "def upgrade():",
                "    op.create_table('audit_events')",
            ]
        ),
        encoding="utf-8",
    )

    # 3. Raw SQL file
    (agent_dir / "queries.sql").write_text(
        "\n".join(
            [
                "SELECT id, total FROM orders WHERE status = 'open';",
                "INSERT INTO shipments (order_id) VALUES (1);",
                "DELETE FROM temp_sessions WHERE expired = 1;",
                "DROP TABLE legacy_cache;",
            ]
        ),
        encoding="utf-8",
    )

    # 4. MCP config file
    (agent_dir / "mcp.json").write_text(
        "\n".join(
            [
                "{",
                '  "mcpServers": {',
                '    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},',
                '    "postgres": {"command": "uvx", "args": ["mcp-server-postgres"]}',
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    # 5. .env file
    (agent_dir / ".env").write_text(
        "\n".join(
            [
                "# Sample secrets",
                "OPENAI_API_KEY=sk-test-123",
                "export SLACK_BOT_TOKEN=xoxb-456",
            ]
        ),
        encoding="utf-8",
    )

    return agent_dir


# ── Contextual Risk Scorer Tests ───────────────────────────────────────────


def test_score_finding_contextual_matrix_and_elevations() -> None:
    # Low: internal (2) * read (1) = 2 -> LOW
    assert score_finding("code", "read", SensitivityLevel.INTERNAL) == RiskLevel.LOW
    # Wildcard elevates LOW -> MEDIUM
    assert score_finding("code", "read", SensitivityLevel.INTERNAL, is_wildcard=True) == RiskLevel.MEDIUM
    # Dynamic + wildcard elevates LOW -> HIGH
    assert (
        score_finding("code", "read", SensitivityLevel.INTERNAL, is_wildcard=True, is_dynamic=True)
        == RiskLevel.HIGH
    )
    # Table write: confidential (3) * write (4) = 12 -> HIGH
    assert score_finding("table", "write", SensitivityLevel.CONFIDENTIAL) == RiskLevel.HIGH
    # Infra write: restricted (4) * write (4) = 16 -> CRITICAL
    assert score_finding("infra", "write", SensitivityLevel.RESTRICTED) == RiskLevel.CRITICAL
    # Lethal trifecta always elevates to CRITICAL
    assert (
        score_finding("secret", "read", SensitivityLevel.RESTRICTED, lethal_trifecta=True)
        == RiskLevel.CRITICAL
    )


# ── MultiSurfaceScanner Tests ──────────────────────────────────────────────


def test_multi_surface_scanner_full_discovery_and_artifacts(
    tmp_path: Path,
    oxigraph_tmp_path: Path,
) -> None:
    agent_dir = _create_sample_agent_dir(tmp_path)
    yaml_out = tmp_path / "out" / "rac.yaml"
    report_out = tmp_path / "out" / "rac-risk-report.md"

    pg = PermissionGraph()
    scanner = MultiSurfaceScanner()
    report = scanner.scan_directory(
        agent_dir,
        "billing_agent",
        graph=pg,
        stage_proposals=True,
        proposed_by="ci-scanner",
        yaml_out=yaml_out,
        report_out=report_out,
    )

    assert isinstance(report, DiscoveryReport)
    assert report.agent_id == "billing_agent"
    assert report.lethal_trifecta_detected is True
    assert report.dynamic_flags  # dynamic open + dynamic requests.get

    by_key = {(f.action, f.resource): f for f in report.findings}
    categories = {f.category for f in report.findings}
    assert {"code", "table", "mcp", "api", "infra", "secret"}.issubset(categories)

    # Python AST: file I/O, subprocess, httpx/requests
    assert ("read", "code/config/settings.json") in by_key
    assert ("write", "code/*") in by_key
    assert ("write", "code/notes/out.txt") in by_key
    assert ("delete", "code/notes/tmp.txt") in by_key
    assert ("execute", "infra/git") in by_key
    assert ("execute", "infra/uptime") in by_key
    assert ("write", "api/api.stripe.com") in by_key
    assert ("read", "api/*") in by_key

    # SQL / SQLAlchemy / Alembic
    assert ("read", "table/orders") in by_key
    assert ("write", "table/shipments") in by_key
    assert ("delete", "table/temp_sessions") in by_key
    assert ("delete", "table/legacy_cache") in by_key
    assert ("read", "table/invoices") in by_key
    assert ("read", "table/customers") in by_key
    assert ("write", "table/audit_events") in by_key

    # MCP configs + FastMCP decorators
    assert ("execute", "mcp/github/*") in by_key
    assert ("execute", "mcp/postgres/*") in by_key
    assert ("execute", "mcp/search_docs") in by_key
    assert ("execute", "mcp/create_ticket") in by_key

    # Secrets / Env
    assert ("read", "secret/STRIPE_API_KEY") in by_key
    assert ("read", "secret/DB_PASSWORD") in by_key
    assert ("read", "secret/OPENAI_API_KEY") in by_key
    assert ("read", "secret/SLACK_BOT_TOKEN") in by_key

    # Evidence format is file:line for every finding
    for f in report.findings:
        assert ":" in f.evidence
        file_part, line_part = f.evidence.rsplit(":", 1)
        assert file_part
        assert line_part.isdigit() and int(line_part) >= 1

    # Lethal trifecta elevates secret + api findings to CRITICAL
    assert by_key[("read", "secret/STRIPE_API_KEY")].risk_level == RiskLevel.CRITICAL
    assert "lethal_trifecta" in by_key[("read", "secret/STRIPE_API_KEY")].flags
    assert by_key[("write", "api/api.stripe.com")].risk_level == RiskLevel.CRITICAL

    # Staged grants in Oxigraph are all PROPOSED (never auto-approved)
    assert len(report.staged_grants) == len(report.findings)
    assert all(g.status == GrantStatus.PROPOSED for g in report.staged_grants)
    assert all(g.evidence is not None for g in report.staged_grants)
    assert pg.can_act("billing_agent", "read", "table/orders") is False

    # rac.yaml output exists and validates cleanly against PolicySpec
    assert yaml_out.is_file()
    spec = load_policy_yaml(yaml_out)
    assert len(spec.all_grants()) == len(report.findings)

    # Markdown risk report exists and contains key sections
    assert report_out.is_file()
    md_text = report_out.read_text(encoding="utf-8")
    assert "LETHAL TRIFECTA DETECTED" in md_text
    assert "table/orders" in md_text
    assert "secret/STRIPE_API_KEY" in md_text
    assert "mcp/github/*" in md_text


def test_scan_directory_no_lethal_trifecta_when_no_egress(
    tmp_path: Path,
    oxigraph_tmp_path: Path,
) -> None:
    clean_dir = tmp_path / "local_only"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text(
        "import os\nKEY = os.getenv('LOCAL_KEY')\n",
        encoding="utf-8",
    )
    report = scan_directory(clean_dir, "local_agent", stage_proposals=False)
    assert report.lethal_trifecta_detected is False
    assert report.staged_grants == []
    secret_finding = next(f for f in report.findings if f.resource == "secret/LOCAL_KEY")
    assert secret_finding.risk_level == RiskLevel.MEDIUM


# ── CLI Tests ──────────────────────────────────────────────────────────────


def test_cli_scan_check_history_export_import(
    tmp_path: Path,
    oxigraph_tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    agent_dir = _create_sample_agent_dir(tmp_path)
    yaml_out = tmp_path / "scanned.yaml"
    report_out = tmp_path / "risk-report.md"
    store_dir = tmp_path / "cli_store"

    # 1. rac scan
    rc = cli_main(
        [
            "scan",
            str(agent_dir),
            "--agent",
            "cli_agent",
            "--store",
            str(store_dir),
            "--yaml-out",
            str(yaml_out),
            "--report-out",
            str(report_out),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Lethal trifecta detected" in out
    assert yaml_out.is_file()
    assert report_out.is_file()

    # 2. rac check -> DENY (exit 1) because scan only stages PROPOSED grants
    rc_deny = cli_main(
        [
            "check",
            "--agent",
            "cli_agent",
            "--action",
            "read",
            "--resource",
            "table/orders",
            "--store",
            str(store_dir),
        ]
    )
    assert rc_deny == 1
    assert "DENY" in capsys.readouterr().out

    # Approve the table/orders grant and re-check -> ALLOW (exit 0)
    pg = PermissionGraph(store_path=store_dir)
    proposed = pg.list_grants(subject="cli_agent", status=GrantStatus.PROPOSED)
    orders_grant = next(g for g in proposed if g.resource == "table/orders" and g.action == "read")
    t_approve = datetime.now(UTC)
    approved = pg.approve_grant(
        orders_grant.grant_id,
        "human_admin",
        effective_from=t_approve - timedelta(seconds=5),
        approved_at=t_approve - timedelta(seconds=5),
    )
    assert approved.status == GrantStatus.APPROVED

    rc_allow = cli_main(
        [
            "check",
            "--agent",
            "cli_agent",
            "--action",
            "read",
            "--resource",
            "table/orders",
            "--at",
            datetime.now(UTC).isoformat(),
            "--store",
            str(store_dir),
        ]
    )
    assert rc_allow == 0
    assert "ALLOW" in capsys.readouterr().out

    # 3. rac history (filtered by status & by --grant-id)
    rc_hist = cli_main(
        [
            "history",
            "--subject",
            "cli_agent",
            "--status",
            "approved",
            "--store",
            str(store_dir),
        ]
    )
    assert rc_hist == 0
    hist_out = capsys.readouterr().out
    assert orders_grant.grant_id in hist_out
    assert "table/orders" in hist_out

    rc_gid = cli_main(
        [
            "history",
            "--grant-id",
            orders_grant.grant_id,
            "--store",
            str(store_dir),
        ]
    )
    assert rc_gid == 0
    assert orders_grant.grant_id in capsys.readouterr().out

    # 4. rac export
    exported_yaml = tmp_path / "exported.yaml"
    rc_exp = cli_main(
        [
            "export",
            "--out",
            str(exported_yaml),
            "--include-history",
            "--store",
            str(store_dir),
        ]
    )
    assert rc_exp == 0
    assert exported_yaml.is_file()
    assert "Exported policy YAML" in capsys.readouterr().out

    # 5. rac import into a fresh store
    import_store = tmp_path / "import_store"
    rc_imp = cli_main(
        [
            "import",
            str(exported_yaml),
            "--proposed-by",
            "gitops-bot",
            "--store",
            str(import_store),
        ]
    )
    assert rc_imp == 0
    assert "Staged" in capsys.readouterr().out

    # Imported grants must NEVER be auto-approved
    rc_imp_check = cli_main(
        [
            "check",
            "--agent",
            "cli_agent",
            "--action",
            "read",
            "--resource",
            "table/orders",
            "--store",
            str(import_store),
        ]
    )
    assert rc_imp_check == 1
    assert "DENY" in capsys.readouterr().out


def test_cli_mcp_proxy_and_serve_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_proxy:
        cli_main(["mcp-proxy", "--help"])
    assert exc_proxy.value.code == 0
    proxy_help = capsys.readouterr().out
    assert "--agent" in proxy_help
    assert "--server" in proxy_help
    assert "--mode" in proxy_help
    assert "--auto-propose" in proxy_help

    with pytest.raises(SystemExit) as exc_serve:
        cli_main(["serve", "--help"])
    assert exc_serve.value.code == 0
    serve_help = capsys.readouterr().out
    assert "--host" in serve_help
    assert "--port" in serve_help
    assert "--store" in serve_help
