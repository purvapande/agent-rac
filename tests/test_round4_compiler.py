"""Round 4 compiler regression tests (E2, E5, E6, E7, E10)."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_rac import PermissionGraph
from agent_rac import compiler as comp
from agent_rac.compiler import compile_docker_mounts, compile_postgres_grants


def _approve(pg: PermissionGraph, subject: str, action: str, resource: str) -> None:
    p = pg.propose_grant(subject, action, resource, proposed_by="scanner")
    pg.approve_grant(p.grant_id, "human:alice", ttl_seconds=3600, execution_mode="standing")


def _fake_grants(monkeypatch: pytest.MonkeyPatch, items: list[tuple[str, str]]) -> None:
    grants = [SimpleNamespace(resource=r, action=a) for a, r in items]
    monkeypatch.setattr(comp, "_active_verified_grants", lambda *a, **k: grants)


# ── E2: three-part / system schema table names ────────────────────────────

BAD_TABLES = [
    "db.pg_catalog.pg_authid",
    "DB.PG_CATALOG.PG_AUTHID",
    "db.information_schema.tables",
    "db.pg_toast.x",
    "a.b.c",
    "pg_catalog.pg_authid",
    "PG_CATALOG.pg_shadow",
    "Pg_Catalog.pg_authid",
    "information_schema.columns",
    "pg_toast.pg_toast_1",
    "pg_temp_3.t",
    "pg_foo.t",
    "public.pg_authid",
    '"pg_catalog".pg_authid',
    '"pg_catalog"."pg_authid"',
    '"a.b".c',
    "public..t",
    ".t",
    "t.",
    "public.t;DROP",
    "public.t x",
    "pg_catalog.pg_authid.x.y",
]


@pytest.mark.parametrize("name", BAD_TABLES)
def test_e2_bad_table_names_never_compiled(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _fake_grants(monkeypatch, [("read", f"table/{name}"), ("read", "table/orders")])
    ddl = compile_postgres_grants(object(), "agent:x")
    assert 'GRANT SELECT ON TABLE "public"."orders"' in ddl
    grants = [ln for ln in ddl.splitlines() if ln.startswith("GRANT SELECT")]
    assert len(grants) == 1, grants
    assert "pg_" not in "".join(grants).lower()
    assert "information_schema" not in "".join(grants)


def test_e2_three_part_via_real_graph(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:x", "read", "table/mydb.pg_catalog.pg_authid")
    _approve(pg, "agent:x", "read", "table/sales.orders")
    ddl = compile_postgres_grants(pg, "agent:x")
    assert "pg_authid" not in ddl
    assert '"sales"."orders"' in ddl


def test_e2_ddl_starts_with_on_error_stop(oxigraph_tmp_path: Path) -> None:
    ddl = compile_postgres_grants(PermissionGraph(), "agent:x")
    assert ddl.splitlines()[0] == "\\set ON_ERROR_STOP on"


def test_e2_good_names_still_compile(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_grants(monkeypatch, [("read", "table/sales.orders"), ("write", "table/inv_2")])
    ddl = compile_postgres_grants(object(), "agent:x")
    assert 'GRANT SELECT ON TABLE "sales"."orders"' in ddl
    assert 'GRANT SELECT, INSERT, UPDATE ON TABLE "public"."inv_2"' in ddl


# ── E5: sensitive files inside mounted directories ────────────────────────


def _mkws(tmp_path: Path) -> Path:
    (tmp_path / "code").mkdir(exist_ok=True)
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.py").write_text("print(1)\n")
    return tmp_path


@pytest.mark.parametrize(
    "sensitive",
    [".env", ".ssh/id_rsa", "sub/deeper/.env.local", "config/credentials.json", "keys/server.pem", "secrets/x.txt"],
)
def test_e5_dir_with_sensitive_file_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sensitive: str
) -> None:
    ws = _mkws(tmp_path)
    target = ws / "src" / sensitive
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x")
    _fake_grants(monkeypatch, [("read", "code/src")])
    with pytest.raises(ValueError, match="overlay|file-level"):
        compile_docker_mounts(object(), "agent:x", workspace_root=ws)


def test_e5_clean_dir_still_mounts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws = _mkws(tmp_path)
    _fake_grants(monkeypatch, [("read", "code/src")])
    mounts = compile_docker_mounts(object(), "agent:x", workspace_root=ws)
    assert len(mounts) == 1 and "target=/workspace/src,readonly" in mounts[0]


def test_e5_direct_sensitive_file_mount_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws = _mkws(tmp_path)
    (ws / "src" / ".env").write_text("x")
    for res in ("code/src/.env", "code/src/.ssh", "code/src/id_rsa"):
        _fake_grants(monkeypatch, [("read", res)])
        with pytest.raises(ValueError, match="sensitive"):
            compile_docker_mounts(object(), "agent:x", workspace_root=ws)


def test_e5_safe_file_mount_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws = _mkws(tmp_path)
    _fake_grants(monkeypatch, [("read", "code/src/main.py")])
    assert len(compile_docker_mounts(object(), "agent:x", workspace_root=ws)) == 1


def test_e5_wildcard_suffix_dir_checked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws = _mkws(tmp_path)
    (ws / "src" / ".env").write_text("x")
    _fake_grants(monkeypatch, [("read", "code/src/*")])
    with pytest.raises(ValueError, match="sensitive"):
        compile_docker_mounts(object(), "agent:x", workspace_root=ws)


# ── E6: strict resource syntax ────────────────────────────────────────────

BAD_MOUNT_RESOURCES = [
    "code/.",
    "code/./src",
    "code/src/.",
    "code/",
    "code//src",
    "code/src/..",
    "code/..",
    "code/../etc",
    "CODE/src",
    "Code/src",
    "code/src/./x",
    "code\\src",
    "code/src\\x",
    "code/%2e",
    "code/%2e%2e/x",
    "code/src/",
    "code//",
    "code/...",
    "code//etc",
    "code/src\x00",
    "code/sr\nc",
    "code/s rc",
    "code/s,rc",
    "README.md",
    "src/main.py",
    "file/src",
    "module/src",
    "/etc/passwd",
    "code",
    " code/src",
    "code/src ",
    "docs/readme",
]


@pytest.mark.parametrize("res", BAD_MOUNT_RESOURCES)
@pytest.mark.parametrize("action", ["read", "write"])
def test_e6_bad_resources_never_mounted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, res: str, action: str
) -> None:
    ws = _mkws(tmp_path)
    _fake_grants(monkeypatch, [(action, res)])
    assert compile_docker_mounts(object(), "agent:x", workspace_root=ws) == []


def test_e6_write_dot_not_whole_workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws = _mkws(tmp_path)
    _fake_grants(monkeypatch, [("write", "code/."), ("read", "code/src")])
    mounts = compile_docker_mounts(object(), "agent:x", workspace_root=ws)
    assert len(mounts) == 1 and "readonly" in mounts[0]
    assert not any(f"source={ws}," in m for m in mounts)


def test_e6_good_nested(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws = _mkws(tmp_path)
    _fake_grants(monkeypatch, [("write", "code/src/main.py")])
    mounts = compile_docker_mounts(object(), "agent:x", workspace_root=ws)
    assert mounts and "target=/workspace/src/main.py" in mounts[0] and "readonly" not in mounts[0]


# ── E7: revoke loop text ──────────────────────────────────────────────────


def test_e7_revoke_loop_does_not_use_like_wildcard(oxigraph_tmp_path: Path) -> None:
    ddl = compile_postgres_grants(PermissionGraph(), "agent:x")
    assert "NOT LIKE 'pg_%'" not in ddl
    assert "left(nspname, 3) <> 'pg_'" in ddl
    assert "nspname <> 'information_schema'" in ddl


def test_e7_revokes_schema_sequences_routines_and_columns(oxigraph_tmp_path: Path) -> None:
    ddl = compile_postgres_grants(PermissionGraph(), "agent:x")
    assert "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA" in ddl
    assert "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA" in ddl
    assert "REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA" in ddl
    assert "REVOKE ALL PRIVILEGES ON SCHEMA %I FROM" in ddl
    assert "pg_attribute" in ddl and "attacl" in ddl and "aclexplode" in ddl
    assert "REVOKE ALL PRIVILEGES (%I) ON TABLE %I.%I FROM" in ddl


def test_e7_revokes_precede_grants(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_grants(monkeypatch, [("read", "table/orders")])
    ddl = compile_postgres_grants(object(), "agent:x")
    assert ddl.index("REVOKE ALL PRIVILEGES ON SCHEMA") < ddl.index("GRANT USAGE ON SCHEMA")
    assert ddl.index("attacl") < ddl.index("GRANT SELECT")


# ── E10: role digest ──────────────────────────────────────────────────────


def test_e10_role_digest_64_bits_and_deterministic() -> None:
    r1 = comp._default_pg_role("agent:billing-bot")
    assert r1 == comp._default_pg_role("agent:billing-bot")
    assert re.search(r"_[0-9a-f]{16}$", r1)
    assert r1 != comp._default_pg_role("agent:billing-bot2")


def test_e10_long_ids_stay_within_63_bytes() -> None:
    for aid in ("agent:" + "x" * 200, "agent:" + "é" * 80, "agent:a"):
        role = comp._default_pg_role(aid)
        assert len(role.encode()) <= 63
        assert comp._SAFE_SQL_IDENT_RE.match(role)
    # long ids differing only after the slug truncation point remain distinct
    assert comp._default_pg_role("agent:" + "x" * 100 + "a") != comp._default_pg_role("agent:" + "x" * 100 + "b")


def test_e10_generated_ddl_accepts_default_role(oxigraph_tmp_path: Path) -> None:
    ddl = compile_postgres_grants(PermissionGraph(), "agent:" + "y" * 100)
    role = ddl.split("CREATE ROLE ")[1].split(" ")[0].strip('"')
    assert len(role) <= 63 and re.search(r"_[0-9a-f]{16}$", role)
