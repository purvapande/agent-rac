"""Regression tests for Round 3 red-team security findings C1–C14."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyoxigraph
import pytest

from agent_rac import ExecutionMode, PermissionGraph
from agent_rac.compiler import (
    compile_docker_mounts,
    compile_egress_allowlist,
    compile_postgres_grants,
)
from agent_rac.grants import P_EXECUTION_MODE
from agent_rac.hierarchy import (
    classify_mcp_tool_mode,
    materialize_resource_hierarchy,
)
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import (
    APPROVAL_REQUIRED_ERROR_CODE,
    InMemoryMcpTransport,
    McpPolicyProxy,
)
from agent_rac.signing import (
    Ed25519Signer,
    canonical_approval_payload,
    generate_approver_keypair,
)


def _approve(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    execution_mode: str = "standing",
    signer: Any = None,
) -> Any:
    p = pg.propose_grant(
        subject,
        action,
        resource,
        proposed_by="test",
        execution_mode=execution_mode,
    )
    return pg.approve_grant(
        p.grant_id,
        "human:alice",
        execution_mode=execution_mode,
        signer=signer,
    )


def test_c1_compiler_ignores_require_human_approval_grants(
    oxigraph_tmp_path: Path,
    tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    _approve(
        pg,
        "agent:pay",
        "delete",
        "table/payments",
        execution_mode="require_human_approval",
    )
    _approve(
        pg,
        "agent:pay",
        "write",
        "api/api.stripe.com",
        execution_mode="require_human_approval",
    )
    (tmp_path / "src").mkdir()
    _approve(
        pg,
        "agent:pay",
        "write",
        "code/src",
        execution_mode="require_human_approval",
    )

    ddl = compile_postgres_grants(pg, "agent:pay")
    assert "GRANT SELECT" not in ddl and "GRANT INSERT" not in ddl  # layout changed in E7: revoke loops mention ON TABLE
    assert '"payments"' not in ddl

    egress = compile_egress_allowlist(pg, "agent:pay")
    assert egress["allowed_hosts"] == []

    mounts = compile_docker_mounts(pg, "agent:pay", workspace_root=tmp_path)
    assert mounts == []


def test_c2_mcp_tool_mode_fails_closed_for_unknown_homoglyphs_and_undeclared(
    oxigraph_tmp_path: Path,
) -> None:
    # Unknown names, dangerous verbs, and Cyrillic homoglyph 'е' MUST NOT classify as read
    assert classify_mcp_tool_mode("push_files") == "write"
    assert classify_mcp_tool_mode("move_file") == "write"
    assert classify_mcp_tool_mode("transfer_funds") == "write"
    assert classify_mcp_tool_mode("exec") == "read-write"
    assert classify_mcp_tool_mode("d\u0435lete_repo") == "write"  # Cyrillic е
    assert classify_mcp_tool_mode("mystery_tool_xyz") == "write"
    assert classify_mcp_tool_mode("list_issues") == "read"

    pg = PermissionGraph()
    _approve(pg, "agent:fs", "read", "mcp/fs")
    _approve(pg, "agent:proposer", "propose", "mcp/fs")

    # Undeclared tools are denied even if named like read tools
    assert pg.can_act("agent:fs", "execute", "mcp/fs/push_files") is False
    assert pg.can_act("agent:fs", "execute", "mcp/fs/move_file") is False
    assert pg.can_act("agent:fs", "execute", "mcp/fs/exec") is False
    assert pg.can_act("agent:fs", "execute", "mcp/fs/list_files") is False
    # propose on server NEVER grants execute even for declared read tools
    materialize_resource_hierarchy(pg.store, "mcp/fs/list_files", tool_mode="read")
    assert pg.can_act("agent:proposer", "execute", "mcp/fs/list_files") is False
    # Declared read tool IS allowed for server-level read grant
    assert pg.can_act("agent:fs", "execute", "mcp/fs/list_files") is True


def test_c3_proxy_auto_propose_after_32004_preserves_require_human_approval(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    _approve(
        pg,
        "agent:bot",
        "execute",
        "mcp/payments/charge_card",
        execution_mode="require_human_approval",
    )
    proxy = McpPolicyProxy(
        pg,
        InMemoryMcpTransport(lambda m: {"jsonrpc": "2.0", "id": m["id"], "result": {}}),
        agent_id="agent:bot",
        server_name="payments",
        auto_propose=True,
    )
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "charge_card", "arguments": {"amount": 100}},
        }
    )
    assert resp is not None
    assert resp["error"]["code"] == APPROVAL_REQUIRED_ERROR_CODE
    pid = resp["error"]["data"].get("proposed_grant_id")
    assert pid is not None
    staged = pg.get_grant(pid)
    assert staged is not None
    assert staged.execution_mode == ExecutionMode.REQUIRE_HUMAN_APPROVAL
    assert staged.risk_level.value == "high"


def test_c4_narrow_require_human_approval_overrides_broader_standing_grant(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    # Broader standing grant
    _approve(pg, "agent:bot", "execute", "mcp/github/*", execution_mode="standing")
    # Narrower Stop List grant
    _approve(
        pg,
        "agent:bot",
        "execute",
        "mcp/github/delete_repo",
        execution_mode="require_human_approval",
    )
    assert pg.evaluate_access("agent:bot", "execute", "mcp/github/list_issues") == "allow"
    assert pg.evaluate_access("agent:bot", "execute", "mcp/github/delete_repo") == "approval_required"
    assert pg.can_act("agent:bot", "execute", "mcp/github/delete_repo") is False


def test_c5_docker_mounts_block_commas_spaces_and_symlinks(
    oxigraph_tmp_path: Path,
    tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    (tmp_path / "good").mkdir()
    escape_link = tmp_path / "link_root"
    escape_link.symlink_to("/")

    _approve(pg, "agent:dev", "read", "code/good")
    _approve(pg, "agent:dev", "read", "code/bad,source=/")
    _approve(pg, "agent:dev", "read", "code/bad -v /:/host --privileged")
    _approve(pg, "agent:dev", "read", "code/link_root")

    mounts = compile_docker_mounts(pg, "agent:dev", workspace_root=tmp_path)
    assert len(mounts) == 1
    assert "good" in mounts[0]
    assert "--privileged" not in mounts[0]
    assert "link_root" not in mounts[0]


def test_c6_c7_c11_postgres_cross_schema_revoke_catalog_block_role_hash_and_comment_sanitize(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:billing-bot", "read", "table/sales.orders")
    _approve(pg, "agent:billing-bot", "read", "table/pg_catalog.pg_authid")
    _approve(pg, "agent:billing_bot", "read", "table/invoices")

    ddl1 = compile_postgres_grants(pg, "agent:billing-bot")
    ddl2 = compile_postgres_grants(pg, "agent:billing_bot")

    # C6: revokes across all non-system schemas and blocks pg_catalog
    assert "pg_namespace" in ddl1
    assert "pg_catalog" not in ddl1
    assert "pg_authid" not in ddl1
    assert '"sales"."orders"' in ddl1

    # C7: distinct roles for billing-bot vs billing_bot, and <= 63 bytes for long IDs
    role1 = ddl1.split("CREATE ROLE ")[1].split(" ")[0]
    role2 = ddl2.split("CREATE ROLE ")[1].split(" ")[0]
    assert role1 != role2

    long_id = "agent:" + "x" * 100
    ddl_long = compile_postgres_grants(pg, long_id)
    role_long = ddl_long.split("CREATE ROLE ")[1].split(" ")[0].strip('"')
    assert len(role_long) <= 63

    # C11: newline in agent_id cannot break out of SQL comment
    ddl_nl = compile_postgres_grants(pg, "agent:bot\nDROP TABLE users;--")
    assert ddl_nl.splitlines()[0] == "\\set ON_ERROR_STOP on"  # E2: first line
    first_line = ddl_nl.splitlines()[1]
    assert first_line.startswith("-- Compiled by Agent RAC for ")
    assert "\nDROP TABLE" not in ddl_nl


def test_c8_sensitive_files_excluded_from_folder_inheritance(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:dev", "read", "code/src")

    # Normal source files inherit
    assert pg.can_act("agent:dev", "read", "code/src/billing/invoice.py") is True

    # Sensitive files, dotfiles, credential dirs, and unlisted extensions MUST NOT inherit
    for sensitive in (
        "code/src/.env",
        "code/src/id_rsa",
        "code/src/.ssh/id_ed25519",
        "code/src/certs/server.pem",
        "code/src/.npmrc",
        "code/src/.aws/config",
        "code/src/kubeconfig",
        "code/src/token.json",
        "code/src/terraform.tfstate",
        "code/src/secrets/prod.yaml",
        "code/src/env/local.json",
    ):
        assert pg.can_act("agent:dev", "read", sensitive) is False, f"Leaked: {sensitive}"


def test_c9_c10_c12_c13_c14_low_findings(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:dev", "read", "code/src")

    # C9: '..' rejected directly in can_act
    assert pg.can_act("agent:dev", "read", "code/src/../../etc/passwd") is False

    # C10: Deep / overly long proposal rejected
    deep_res = "code/" + "/".join(f"d{i}" for i in range(60))
    with pytest.raises(ValueError, match="depth|length"):
        pg.propose_grant("agent:dev", "read", deep_res, proposed_by="test")

    # C12: Egress compiler rejects malformed/IP/metadata/userinfo/regex/trailing-dot hosts
    for bad in (
        "api/user@evil.com",
        "api/169.254.169.254",
        "api/evil.com.",
        "api/evil.*.com",
        "api/localhost",
    ):
        _approve(pg, "agent:net", "read", bad)
    _approve(pg, "agent:net", "read", "api/api.github.com")
    egress = compile_egress_allowlist(pg, "agent:net")
    assert [h["host"] for h in egress["allowed_hosts"]] == ["api.github.com"]

    # C13: Corrupted executionMode triple in unsigned store fails closed
    g_u = _approve(pg, "agent:u", "read", "table/orders")
    g_node = pyoxigraph.NamedNode(g_u.iri)
    pred = pyoxigraph.NamedNode(P_EXECUTION_MODE)
    g_graph = pyoxigraph.NamedNode(GRAPH_IRI)
    for q in list(pg.store.quads_for_pattern(g_node, pred, None, g_graph)):
        pg.store.remove(q)
    pg.store.add(pyoxigraph.Quad(g_node, pred, pyoxigraph.Literal("corrupted"), g_graph))
    # Round 4 (C13): an unknown executionMode now denies outright (was approval_required)
    assert pg.evaluate_access("agent:u", "read", "table/orders") == "deny"

    # C14: Legacy signed standing grant (signed without execution_mode field) still verifies
    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    pg_s = PermissionGraph(
        trusted_approver_keys=[pub],
        require_signed_approvals=True,
        approval_signer=signer,
    )
    g_s = _approve(pg_s, "agent:leg", "read", "table/orders", signer=signer)
    legacy_payload = canonical_approval_payload(
        grant_id=g_s.grant_id,
        subject=g_s.subject,
        action=g_s.action,
        resource=g_s.resource,
        approved_by=g_s.approved_by or "human:alice",
        approved_at=g_s.approved_at or datetime.now(UTC),
        effective_from=g_s.effective_from,
        approved_effective_until=g_s.approved_effective_until,
        risk_level=g_s.risk_level.value,
        sensitivity=g_s.sensitivity,
        status="approved",
        store_id=pg_s.store_id,
        include_execution_mode=False,
    )
    legacy_sig = signer.sign(legacy_payload)
    # Replace stored signature with legacy signature
    from agent_rac.grants import P_APPROVAL_SIGNATURE

    sig_pred = pyoxigraph.NamedNode(P_APPROVAL_SIGNATURE)
    gn = pyoxigraph.NamedNode(g_s.iri)
    for q in list(pg_s.store.quads_for_pattern(gn, sig_pred, None, g_graph)):
        pg_s.store.remove(q)
    pg_s.store.add(pyoxigraph.Quad(gn, sig_pred, pyoxigraph.Literal(legacy_sig), g_graph))
    assert pg_s.can_act("agent:leg", "read", "table/orders", at=datetime.now(UTC) + timedelta(seconds=1)) is True


def test_d1_d2_d4_sql_dollar_quotes_select_into_and_escape_identifiers() -> None:
    from agent_rac.guard import parse_sql_resources

    # D1: PostgreSQL dollar-quoted SQL hiding UNION or DELETE fails closed
    with pytest.raises(ValueError, match="Disallowed SQL quoting"):
        parse_sql_resources(
            "SELECT note FROM orders WHERE note=$t$'$t$ UNION SELECT s FROM secrets WHERE 'x'=$t$'$t$"
        )
    with pytest.raises(ValueError, match="Disallowed SQL quoting"):
        parse_sql_resources("SELECT note FROM orders WHERE note=$$'$$; DELETE FROM secrets -- '$$")

    # D2: SELECT ... INTO target FROM source requires write on target + read on source
    pairs = parse_sql_resources("SELECT s INTO evil_copy FROM secrets")
    assert ("write", "table/evil_copy") in pairs
    assert ("read", "table/secrets") in pairs

    # D4: Unicode escape identifiers are decoded by PostgreSQL's own lexer (round 4: pglast),
    # so the real table name is reported instead of being hidden.
    assert ("read", "table/secrets") in parse_sql_resources('SELECT * FROM U&"\\0073ecrets"')
    # Doubled-quote identifiers yield a table name with a quote character: fail closed.
    with pytest.raises(ValueError, match="Disallowed SQL quoting"):
        parse_sql_resources('SELECT * FROM "a""b"')


def test_d3_d5_d6_argument_walker_depth_nested_lists_urls_and_paths(
    oxigraph_tmp_path: Path,
) -> None:
    from agent_rac.guard import extract_file_resource, extract_http_resource
    from agent_rac.mcp_proxy import derive_argument_resources

    # D3: Nested lists inside paths are traversed
    derived = derive_argument_resources("read_files", {"paths": ["src/a.py", ["/etc/passwd"]]})
    assert ("read", "code/@abs/etc/passwd") in derived

    # D3: Nesting deeper than max_depth=8 fails closed instead of silently returning []
    deep: dict[str, Any] = {"path": "/etc/passwd"}
    for _ in range(10):
        deep = {"nested": deep}
    with pytest.raises(ValueError, match="maximum inspection depth"):
        derive_argument_resources("read_file", deep)

    # D5: Decimal, hex, octal IP hosts and non-ASCII homoglyph hosts fail closed
    url_ext = extract_http_resource("url", action="read")
    for bad_url in (
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "https://\u0430pi.github.com/",
    ):
        with pytest.raises(ValueError, match="host|ASCII|IP"):
            url_ext((), {"url": bad_url})

    # D6: NUL bytes fail closed; file:// and ~ are normalized
    file_ext = extract_file_resource("path", action="read")
    with pytest.raises(ValueError, match="NUL"):
        file_ext((), {"path": "/workspace/a.py\x00.txt"})
    assert file_ext((), {"path": "file:///etc/shadow"}) == ("read", "code/@abs/etc/shadow")
    _, tilde_res = file_ext((), {"path": "~/.ssh/id_rsa"})
    assert tilde_res.endswith("/.ssh/id_rsa")
    assert "~" not in tilde_res
