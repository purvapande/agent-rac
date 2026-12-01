"""Shared pytest fixtures for agent_rac tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from agent_rac.graph import PermissionGraph


@pytest.fixture
def oxigraph_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point PermissionGraph at an isolated temporary embedded Oxigraph store."""
    store_dir = tmp_path / "oxigraph"
    monkeypatch.delenv("PERMISSION_STORE_URL", raising=False)
    monkeypatch.setenv("OXIGRAPH_STORE_PATH", str(store_dir))
    previous = PermissionGraph._store
    PermissionGraph._store = None
    yield store_dir
    PermissionGraph._store = previous
