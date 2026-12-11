"""Canonical ``code/`` resource names: same name whether or not the file exists."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_rac import paths as paths_mod
from agent_rac.guard import extract_file_resource
from agent_rac.mcp_proxy import map_resource_uri
from agent_rac.paths import ENV_WORKSPACE_ROOT, canonical_code_path


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "a.md").write_text("hi")
    monkeypatch.chdir(root)
    monkeypatch.delenv(ENV_WORKSPACE_ROOT, raising=False)
    # Pin the start directory to the repo for this test only.
    monkeypatch.setattr(paths_mod, "_START_DIR", str(root))
    return root


def test_existing_and_new_files_share_a_prefix(repo: Path) -> None:
    ex = extract_file_resource("path")
    assert ex((), {"path": "docs/a.md"}) == ("read", "code/docs/a.md")
    assert ex((), {"path": "docs/new.md"}) == ("read", "code/docs/new.md")
    assert ex((), {"path": str(repo / "docs" / "a.md")}) == ("read", "code/docs/a.md")
    assert ex((), {"path": str(repo / "docs" / "new.md")}) == ("read", "code/docs/new.md")


def test_workspace_root_env_overrides_cwd(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(ENV_WORKSPACE_ROOT, str(repo))
    assert canonical_code_path(repo / "docs" / "a.md") == "docs/a.md"
    assert map_resource_uri(f"file://{repo}/docs/a.md") == "code/docs/a.md"


def test_outside_root_is_absolute_and_dotdot_cannot_hide(repo: Path) -> None:
    outside = repo.parent / "secret.txt"
    assert canonical_code_path("../secret.txt") == "@abs/" + str(outside).lstrip("/")
    assert canonical_code_path("docs/../../secret.txt") == "@abs/" + str(outside).lstrip("/")
    assert canonical_code_path("/etc/passwd") == "@abs/etc/passwd"


@pytest.mark.skipif(os.name == "nt", reason="symlinks")
def test_symlink_out_of_root_resolves_to_target(repo: Path) -> None:
    target = repo.parent / "elsewhere"
    target.mkdir()
    (repo / "docs" / "link").symlink_to(target)
    assert canonical_code_path("docs/link/x.txt") == "@abs/" + str(target / "x.txt").lstrip("/")


def test_root_itself_and_empty_are_rejected(repo: Path) -> None:
    with pytest.raises(ValueError):
        canonical_code_path(".")
    with pytest.raises(ValueError):
        canonical_code_path("  ")


def test_workspace_folder_grant_never_covers_same_named_system_folder(repo: Path) -> None:
    from agent_rac.grants import _resource_matches

    (repo / "tmp").mkdir()
    inside = "code/" + canonical_code_path(repo / "tmp" / "x")
    outside = "code/" + canonical_code_path("/tmp/x")
    assert inside == "code/tmp/x"
    assert outside == "code/@abs/tmp/x"
    assert _resource_matches("code/tmp/*", inside)
    assert not _resource_matches("code/tmp/*", outside)


def test_chdir_after_start_does_not_move_root(repo: Path, tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    other = tmp_path / "other"
    (other / "src").mkdir(parents=True)
    monkeypatch.chdir(other)
    assert canonical_code_path(other / "src" / "x.py") == "@abs/" + str(
        (other / "src" / "x.py").resolve()
    ).lstrip("/")
