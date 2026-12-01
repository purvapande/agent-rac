"""Tests validating enterprise Docker packaging and v0.2 documentation (US-12)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _env_to_dict(env: Any) -> dict[str, str]:
    """Normalize docker-compose environment definitions (list or mapping) to a dict."""
    if isinstance(env, dict):
        return {str(k): str(v) for k, v in env.items()}
    if isinstance(env, list):
        result: dict[str, str] = {}
        for item in env:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                result[k] = v
        return result
    return {}


def _depends_on_names(depends_on: Any) -> set[str]:
    if isinstance(depends_on, list):
        return {str(x) for x in depends_on}
    if isinstance(depends_on, dict):
        return {str(k) for k in depends_on}
    return set()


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
        assert {"oxigraph", "api", "dashboard"}.issubset(data["services"].keys())

    def test_oxigraph_service(self) -> None:
        data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        oxigraph = data["services"]["oxigraph"]
        assert oxigraph["image"] == "ghcr.io/oxigraph/oxigraph:latest"
        assert any("7878" in p for p in _ports_as_strings(oxigraph.get("ports")))
        volumes = [str(v) for v in oxigraph.get("volumes", [])]
        assert any("oxigraph_data:/data" in v for v in volumes)
        assert "oxigraph_data" in (data.get("volumes") or {})

    def test_api_service(self) -> None:
        data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        api = data["services"]["api"]
        build = api.get("build")
        assert build == "." or (isinstance(build, dict) and build.get("context") == ".")
        assert any("8000" in p for p in _ports_as_strings(api.get("ports")))
        env = _env_to_dict(api.get("environment"))
        assert env.get("PERMISSION_STORE_URL") == "http://oxigraph:7878"
        assert env.get("IRI_BASE_URL") == "urn:agent-rac"
        assert "oxigraph" in _depends_on_names(api.get("depends_on"))

    def test_dashboard_service(self) -> None:
        data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        dashboard = data["services"]["dashboard"]
        build = dashboard.get("build")
        assert build == "./dashboard" or (
            isinstance(build, dict) and build.get("context") == "./dashboard"
        )
        assert any("3002" in p for p in _ports_as_strings(dashboard.get("ports")))
        env = _env_to_dict(dashboard.get("environment"))
        assert env.get("NEXT_PUBLIC_API_URL") == "http://localhost:8000"
        assert env.get("API_BASE_URL") == "http://api:8000"
        assert "api" in _depends_on_names(dashboard.get("depends_on"))


class TestDockerfiles:
    def test_api_dockerfile(self) -> None:
        dockerfile = REPO_ROOT / "Dockerfile"
        assert dockerfile.is_file(), "Root Dockerfile must exist"
        content = dockerfile.read_text(encoding="utf-8")
        assert "FROM python:3.12-slim" in content
        assert ".[api]" in content
        assert "EXPOSE 8000" in content
        assert "HEALTHCHECK" in content
        assert "/health" in content
        assert "CMD" in content or "ENTRYPOINT" in content
        assert "agent_rac.api.app:create_app" in content
        assert "--factory" in content

    def test_dashboard_dockerfile(self) -> None:
        dockerfile = REPO_ROOT / "dashboard" / "Dockerfile"
        assert dockerfile.is_file(), "dashboard/Dockerfile must exist"
        content = dockerfile.read_text(encoding="utf-8")
        from_lines = [line for line in content.splitlines() if line.strip().startswith("FROM ")]
        assert len(from_lines) >= 2, "dashboard/Dockerfile should be multi-stage"
        assert any("node:22-alpine" in line for line in from_lines)
        assert "npm ci" in content
        assert "npm run build" in content
        assert "EXPOSE 3002" in content
        assert "CMD" in content or "ENTRYPOINT" in content
        assert "npm" in content and "start" in content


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
            "separation-of-duties",
            "rac.yaml",
            "@rac.guard",
            "HMAC-SHA256",
            "rac mcp-proxy",
            "Approval Queue",
            "Time-Travel",
        ]
        for term in required_terms:
            assert term.lower() in content.lower(), f"docs/ARCHITECTURE.md missing '{term}'"

    def test_readme_covers_v02_quickstart_and_guides(self) -> None:
        readme_path = REPO_ROOT / "README.md"
        assert readme_path.is_file(), "README.md must exist"
        content = readme_path.read_text(encoding="utf-8")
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
            assert term.lower() in content.lower(), f"README.md missing '{term}'"
