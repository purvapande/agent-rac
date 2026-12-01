"""Tests validating GitHub Action and CI/CD + PyPI workflows under `.github/`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
GITHUB_DIR = REPO_ROOT / ".github"
ACTION_PATH = GITHUB_DIR / "actions" / "rac-scan" / "action.yml"
CI_WORKFLOW_PATH = GITHUB_DIR / "workflows" / "ci.yml"
PUBLISH_WORKFLOW_PATH = GITHUB_DIR / "workflows" / "publish-pypi.yml"


def _load_yaml(path: Path) -> dict[str, Any]:
    assert path.exists(), f"Missing expected YAML file: {path}"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"Expected top-level mapping in {path}"
    return data


def _get_triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    # PyYAML (YAML 1.1) parses unquoted `on:` as boolean True.
    triggers = workflow.get("on") if "on" in workflow else workflow.get(True)
    assert isinstance(triggers, dict), "Workflow must define an `on:` trigger mapping"
    return triggers


def _step_commands(steps: list[dict[str, Any]]) -> str:
    return "\n".join(str(step.get("run", "")) for step in steps)


def _step_uses(steps: list[dict[str, Any]]) -> list[str]:
    return [str(step["uses"]) for step in steps if "uses" in step]


# ── Composite GitHub Action: rac-scan ──────────────────────────────────────


def test_rac_scan_action_metadata_inputs_and_outputs() -> None:
    action = _load_yaml(ACTION_PATH)

    assert action["name"] == "Agent RAC Scope Scan"
    assert isinstance(action.get("description"), str) and action["description"].strip()

    inputs = action["inputs"]
    assert set(inputs.keys()) >= {
        "scope",
        "agent-id",
        "policy-file",
        "fail-on-critical",
        "post-pr-comment",
        "python-version",
    }
    assert inputs["scope"]["default"] == "."
    assert inputs["agent-id"]["required"] is True
    assert inputs["policy-file"]["default"] == "rac.yaml"
    assert inputs["fail-on-critical"]["default"] == "true"
    assert inputs["post-pr-comment"]["default"] == "true"
    assert inputs["python-version"]["default"] == "3.12"

    outputs = action["outputs"]
    expected_outputs = {"findings-count", "critical-count", "lethal-trifecta", "report-path"}
    assert set(outputs.keys()) >= expected_outputs
    for key in expected_outputs:
        assert f"steps.scan.outputs.{key}" in str(outputs[key]["value"])


def test_rac_scan_action_composite_steps() -> None:
    action = _load_yaml(ACTION_PATH)
    runs = action["runs"]

    assert runs["using"] == "composite"
    steps = runs["steps"]
    assert isinstance(steps, list) and len(steps) >= 5

    uses_list = _step_uses(steps)
    assert any(u.startswith("actions/setup-python@") for u in uses_list)

    all_runs = _step_commands(steps)
    assert "pip install agent-rac" in all_runs
    assert 'rac scan "$SCOPE"' in all_runs
    assert '--agent "$AGENT_ID"' in all_runs
    assert "--yaml-out /tmp/rac-discovered.yaml" in all_runs
    assert "--report-out /tmp/rac-risk-report.md" in all_runs
    assert "--no-stage" in all_runs
    assert "GITHUB_OUTPUT" in all_runs
    assert "gh pr comment" in all_runs

    # Verify conditional PR comment and fail-on-critical steps exist.
    pr_steps = [s for s in steps if "gh pr comment" in str(s.get("run", ""))]
    assert len(pr_steps) == 1
    assert "post-pr-comment" in str(pr_steps[0].get("if", ""))
    assert "pull_request" in str(pr_steps[0].get("if", ""))

    fail_steps = [s for s in steps if "exit 1" in str(s.get("run", ""))]
    assert len(fail_steps) == 1
    assert "fail-on-critical" in str(fail_steps[0].get("if", ""))


# ── CI Workflow ────────────────────────────────────────────────────────────


def test_ci_workflow_triggers_and_jobs() -> None:
    workflow = _load_yaml(CI_WORKFLOW_PATH)
    triggers = _get_triggers(workflow)

    assert "push" in triggers
    assert "main" in triggers["push"]["branches"]
    assert "pull_request" in triggers

    jobs = workflow["jobs"]
    assert {"python", "dashboard", "docker"}.issubset(jobs.keys())

    # Python job
    py_steps = jobs["python"]["steps"]
    py_setup = [s for s in py_steps if str(s.get("uses", "")).startswith("actions/setup-python@")]
    assert py_setup and str(py_setup[0]["with"]["python-version"]) == "3.12"
    py_runs = _step_commands(py_steps)
    assert ".[dev,api]" in py_runs
    assert "ruff check src tests" in py_runs
    assert "pytest -v" in py_runs

    # Dashboard job
    dash_job = jobs["dashboard"]
    assert dash_job.get("defaults", {}).get("run", {}).get("working-directory") == "dashboard"
    dash_steps = dash_job["steps"]
    node_setup = [s for s in dash_steps if str(s.get("uses", "")).startswith("actions/setup-node@")]
    assert node_setup and str(node_setup[0]["with"]["node-version"]) == "22"
    dash_runs = _step_commands(dash_steps)
    assert "npm ci" in dash_runs
    assert "npm run type-check" in dash_runs
    assert "npm test" in dash_runs

    # Docker job
    docker_runs = _step_commands(jobs["docker"]["steps"])
    assert "docker compose config --quiet" in docker_runs


# ── PyPI Publish Workflow ──────────────────────────────────────────────────


def test_publish_pypi_workflow_trusted_publishing() -> None:
    workflow = _load_yaml(PUBLISH_WORKFLOW_PATH)
    triggers = _get_triggers(workflow)

    assert "release" in triggers
    assert "published" in triggers["release"]["types"]
    assert "push" in triggers
    assert "v*" in triggers["push"]["tags"]
    assert "workflow_dispatch" in triggers

    jobs = workflow["jobs"]
    assert len(jobs) >= 1
    publish_job = next(iter(jobs.values()))

    permissions = publish_job.get("permissions", {})
    assert permissions.get("id-token") == "write"

    steps = publish_job["steps"]
    all_runs = _step_commands(steps)
    assert "python -m build" in all_runs
    assert "twine check dist/*" in all_runs

    uses_list = _step_uses(steps)
    assert "pypa/gh-action-pypi-publish@release/v1" in uses_list


# ── Branding Guard: zero `racf` references in `.github/` ───────────────────


def test_no_racf_references_in_github_directory() -> None:
    files = [p for p in GITHUB_DIR.rglob("*") if p.is_file()]
    assert len(files) >= 3, "Expected action and workflow files under .github/"

    offenders: list[str] = []
    for file_path in files:
        content = file_path.read_text(encoding="utf-8")
        if "racf" in content.lower():
            offenders.append(str(file_path.relative_to(REPO_ROOT)))

    assert offenders == [], f"Found forbidden 'racf' reference(s) in: {offenders}"
