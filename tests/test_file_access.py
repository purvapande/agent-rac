"""Onboarding file and folder picker: browsing, grant plans, sensitive-file exclusions."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_rac.file_access import browse_files, plan_file_grants
from agent_rac.guard import extract_file_resource
from agent_rac.hierarchy import can_inherit_from_parent
from agent_rac.paths import ENV_WORKSPACE_ROOT


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    (root / "docs" / "v1.2").mkdir(parents=True)
    (root / "docs" / "guide.md").write_text("g")
    (root / "docs" / "v1.2" / "notes.md").write_text("n")
    (root / "docs" / ".env").write_text("SECRET=1")
    (root / "docs" / "id_rsa").write_text("key")
    (root / "out").mkdir()
    (root / "node_modules").mkdir()
    (root / "README.md").write_text("r")
    return root


def test_browse_lists_dirs_then_files_with_resources(ws: Path) -> None:
    out = browse_files("", root=ws)
    names = [(e["name"], e["kind"]) for e in out["entries"]]
    assert names == [("docs", "dir"), ("out", "dir"), ("README.md", "file")]
    docs = out["entries"][0]
    assert docs["resource"] == "code/docs/*"
    assert out["parent_path"] is None

    sub = browse_files("docs", root=ws)
    by_name = {e["name"]: e for e in sub["entries"]}
    assert by_name[".env"]["sensitive"] is True
    assert by_name["id_rsa"]["sensitive"] is True
    assert by_name["guide.md"]["sensitive"] is False
    assert sub["parent_path"] == ""

    deeper = browse_files("docs/v1.2", root=ws)
    assert deeper["parent_path"] == "docs"


def test_browse_rejects_traversal_and_hides_symlink_escape(ws: Path, tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        browse_files("../", root=ws)
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws / "docs" / "escape").symlink_to(outside)
    names = [e["name"] for e in browse_files("docs", root=ws)["entries"]]
    assert "escape" not in names


def test_plan_folder_grant_lists_files_it_will_not_cover(ws: Path) -> None:
    plan = plan_file_grants([{"path": "docs", "access": "read"}], root=ws)
    assert [(g.action, g.resource, g.kind) for g in plan.grants] == [
        ("read", "code/docs/*", "dir")
    ]
    excluded = {e.path for e in plan.excluded}
    assert {"docs/.env", "docs/id_rsa"} <= excluded
    assert "docs/guide.md" not in excluded
    assert "docs/v1.2/notes.md" not in excluded


def test_plan_sensitive_file_chosen_directly_is_critical(ws: Path) -> None:
    plan = plan_file_grants([{"path": "docs/.env", "access": "read"}], root=ws)
    assert plan.grants[0].risk_level == "critical"
    assert plan.warnings


def test_plan_refuses_root_and_missing_paths(ws: Path) -> None:
    with pytest.raises(ValueError, match="too broad"):
        plan_file_grants([{"path": "", "access": "read"}], root=ws)
    with pytest.raises(FileNotFoundError):
        plan_file_grants([{"path": "nope", "access": "read"}], root=ws)
    with pytest.raises(PermissionError):
        plan_file_grants([{"path": "../x", "access": "read"}], root=ws)


def test_planned_folder_grant_matches_runtime_names(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The resource a folder grant names must cover what the guard produces at runtime,
    for existing files and new ones."""
    plan = plan_file_grants([{"path": "out", "access": "write"}], root=ws)
    grant_res = plan.grants[0].resource
    monkeypatch.setenv(ENV_WORKSPACE_ROOT, str(ws))
    monkeypatch.chdir(ws.parent)
    ex = extract_file_resource("path", action="write")
    (ws / "out" / "exists.txt").write_text("x")
    for p in (ws / "out" / "exists.txt", ws / "out" / "new.txt"):
        _act, res = ex((), {"path": os.fspath(p)})
        ok, _reason = can_inherit_from_parent(grant_res, res, granted_action="write")
        assert ok, (grant_res, res)
