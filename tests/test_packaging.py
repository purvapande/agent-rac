"""Tests validating Open Source Docker packaging and v0.2 documentation."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _ports_as_strings(ports: Any) -> list[str]:
    if not isinstance(ports, list):
        return []
    return [str(p) for p in ports]


class TestDockerCompose:
    def test_docker_compose_exists_and_parses(self) -> None:
        compose_path = REPO_ROOT / "docker-compose.yml"
        assert compose_path.is_file(), "docker-compose.yml must exist at repository root"
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        assert "services" in data
        assert "oxigraph" in data["services"]

    def test_oxigraph_service(self) -> None:
        data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        oxigraph = data["services"]["oxigraph"]
        assert oxigraph["image"] == "ghcr.io/oxigraph/oxigraph:latest"
        assert any("7878" in p for p in _ports_as_strings(oxigraph.get("ports")))
        volumes = [str(v) for v in oxigraph.get("volumes", [])]
        assert any("oxigraph_data:/data" in v for v in volumes)
        assert "oxigraph_data" in (data.get("volumes") or {})


class TestDocumentation:
    def test_architecture_doc_exists_and_covers_v02_sections(self) -> None:
        arch_path = REPO_ROOT / "docs" / "ARCHITECTURE.md"
        assert arch_path.is_file(), "docs/ARCHITECTURE.md must exist"
        content = arch_path.read_text(encoding="utf-8")
        required_terms = [
            "urn:agent-rac/grant/{uuid}",
            "10-Category",
            "6-Tier Action Lattice",
            "no-self-escalation",
            "no-audit-tampering",
            "no-lethal-trifecta",
            "rac.yaml",
            "@rac.guard",
            "HMAC-SHA256",
            "rac mcp-proxy",
            "Time-Travel",
        ]
        for term in required_terms:
            assert term.lower() in content.lower(), f"docs/ARCHITECTURE.md missing '{term}'"

    def test_readme_and_reference_cover_quickstart_and_guides(self) -> None:
        readme_path = REPO_ROOT / "README.md"
        assert readme_path.is_file(), "README.md must exist"
        content = readme_path.read_text(encoding="utf-8")
        content += (REPO_ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")
        required_terms = [
            "docker compose up",
            "rac scan",
            "rac check",
            "rac export",
            "rac import",
            "@rac.guard",
            "issue_capability_token",
            "rac mcp-proxy",
            "--mode shadow",
            "--auto-propose",
            "rac-scope-discovery",
            "Antigravity",
            "Claude Code",
            "Cursor",
            "Copilot",
            "docs/ARCHITECTURE.md",
        ]
        for term in required_terms:
            assert term.lower() in content.lower(), f"README.md and REFERENCE.md miss '{term}'"

    def test_readme_shows_what_the_quickstart_prints(self) -> None:
        script = REPO_ROOT / "examples" / "quickstart.py"
        run = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60, check=False)
        assert run.returncode == 0, run.stderr
        assert run.stdout.count("ALLOWED") == 2 and run.stdout.count("REFUSED") == 3
        assert run.stdout in (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    def test_tutorial_server_offers_the_tools_it_describes(self) -> None:
        script = REPO_ROOT / "examples" / "shop_mcp_server.py"
        ask = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        run = subprocess.run(
            [sys.executable, str(script)], input=ask, capture_output=True, text=True, timeout=30, check=True
        )
        names = [t["name"] for t in json.loads(run.stdout)["result"]["tools"]]
        tutorial = (REPO_ROOT / "docs" / "MCP_TUTORIAL.md").read_text(encoding="utf-8")
        assert names == ["refund", "cancel_order", "delete_customer"]
        assert all(f"`{name}`" in tutorial for name in names)
