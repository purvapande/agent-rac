"""Tests for PermissionGraph, BoundaryScanner, and decoupled store configuration."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_rac import (
    BoundaryScanner,
    HttpSparqlStore,
    PermissionGraph,
    PermissionInvariantViolation,
    PermissionTriple,
)


@pytest.mark.asyncio
async def test_default_deny_and_baseline_permissions(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    assert pg.can("code_agent", "read", "code/app/main.py") is False
    assert pg.can("unknown_agent", "read", "code/app/main.py") is False

    triple = PermissionTriple(subject="code_agent", predicate="read", object="code/app/main.py")
    await pg.write_triple(triple, None, approver_id="human_reviewer")  # type: ignore[arg-type]
    assert pg.can("code_agent", "read", "code/app/main.py") is True
    assert pg.can("code_agent", "delete", "code/app/main.py") is False


@pytest.mark.asyncio
async def test_write_triple_requires_approver_id(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    triple = PermissionTriple(subject="custom_agent", predicate="read", object="src.example")
    with pytest.raises(ValueError, match="approver_id"):
        await pg.write_triple(triple, None, approver_id="")  # type: ignore[arg-type]

    await pg.write_triple(triple, None, approver_id="human_reviewer")  # type: ignore[arg-type]
    assert pg.can("custom_agent", "read", "src.example") is True


@pytest.mark.asyncio
async def test_invariant_blocks_agent_writing_audit_log(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    bad_triple = PermissionTriple(
        subject="custom_agent",
        predicate="write",
        object="table/audit_log",
    )
    with pytest.raises(PermissionInvariantViolation):
        await pg.write_triple(bad_triple, None, approver_id="human_reviewer")  # type: ignore[arg-type]


def test_boundary_scanner_detects_violations_and_dynamic_access(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    scanner = BoundaryScanner(graph=pg)
    diff = "\n".join(
        [
            "--- a/src/example.py",
            "+++ b/src/example.py",
            "@@ -1,0 +1,4 @@",
            "+import unauthorized_pkg",
            "+def f(path):",
            "+    return open(path).read()",
        ]
    )
    result = scanner.scan(patch=diff, agent_id="agent1")
    assert result.permitted is False
    assert any("unauthorized_pkg" in v for v in result.violations)
    assert result.dynamic_flags


def test_store_url_env_selects_http_sparql_store(monkeypatch: pytest.MonkeyPatch) -> None:
    previous = PermissionGraph._store
    PermissionGraph._store = None
    monkeypatch.setenv("PERMISSION_STORE_URL", "http://oxigraph.local:7878")
    try:
        pg = PermissionGraph()
        assert isinstance(pg.store, HttpSparqlStore)
    finally:
        PermissionGraph._store = previous
