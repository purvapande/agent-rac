"""Shared pytest fixtures for agent_rac tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from agent_rac.graph import PermissionGraph


@pytest.fixture(autouse=True)
def _isolated_decision_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Keep the always-on decision log and its spool inside each test's temp dir."""
    from agent_rac import hierarchy

    # Dashboard hosts are registered process-wide when a dashboard starts; isolate per test.
    monkeypatch.setattr(hierarchy, "_PERMISSION_SYSTEM_HOSTS", set())
    monkeypatch.delenv("AGENT_RAC_UI_HOSTS", raising=False)
    log_dir = tmp_path / "decision_log"
    monkeypatch.setenv("AGENT_RAC_DECISION_LOG_PATH", str(log_dir / "decisions.jsonl"))
    monkeypatch.setenv("AGENT_RAC_DECISION_SPOOL_PATH", str(log_dir / "spool" / "decisions.spool.jsonl"))
    yield log_dir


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


@pytest.fixture
def legacy_propose_gate_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let a blocked proposal be stored, so a test can check the approval-time invariants.

    In normal use such a proposal is refused before it reaches the store. Invariants are
    the second line of defence (for example against a store written by other means).
    """
    import agent_rac.grants as _grants

    monkeypatch.setattr(_grants, "_propose_gate_mark", lambda *a, **k: ("review", []))
