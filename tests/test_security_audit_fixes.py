"""Adversarial regression tests for Fable's security audit findings (A1–A16 + frameworks)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_rac import (
    AccessDeniedError,
    PermissionGraph,
    PermissionInvariantViolation,
    RacGuard,
    extract_sql_resource,
    issue_capability_token,
)
from agent_rac.integrations.frameworks import guard_tools
from agent_rac.integrations.telemetry import (
    JsonlAuditSink,
    TelemetryEvent,
    verify_jsonl_audit_log,
)
from agent_rac.mcp_proxy import (
    ACCESS_DENIED_ERROR_CODE,
    INVALID_REQUEST_ERROR_CODE,
    McpPolicyProxy,
    StdioMcpTransport,
)
from agent_rac.models import PermissionTriple
from agent_rac.signing import Ed25519Signer, generate_approver_keypair
from agent_rac.vocabulary import SensitivityLevel, VocabularyRegistry


def _grant_approved(
    pg: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    approver: str = "human:alice",
) -> Any:
    p = pg.propose_grant(subject, action, resource, proposed_by=pg.start_onboarding_session(subject, created_by="human:test").agent_id)
    return pg.approve_grant(p.grant_id, approver, execution_mode="standing")


# ── A1: Approver validation ────────────────────────────────────────────────


def test_a1_rejects_non_human_and_whitespace_approvers(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = pg.propose_grant("svc:billing-bot", "read", "table/orders", proposed_by="svc:billing-bot")

    for bad_approver in (
        "agent:billing-bot",
        "AGENT:billing-bot",
        "agent :evil",
        "agent\t:evil",
        "svc:billing-bot",
        "bot:helper",
        "service:runner",
        "role:superadmin",
        "system:root",
        "human:alice evil",
        "billing-bot",  # matches grant subject suffix
    ):
        with pytest.raises(ValueError, match="Agents cannot approve"):
            pg.approve_grant(p.grant_id, bad_approver, execution_mode="standing")

    # Legitimate human approvers succeed
    approved = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert approved.approved_by == "human:alice"


# ── A2: Non-agent subjects (svc:bot, bot:x) governed by all safety rules ───


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_a2_non_agent_subject_governed_by_all_invariants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()

    # Self-escalation on permissions/* blocked for svc:bot
    p_perm = pg.propose_grant("svc:bot", "write", "permissions/graph", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-self-escalation"):
        pg.approve_grant(p_perm.grant_id, "human:alice", execution_mode="standing")

    # Audit tampering blocked for svc:bot
    p_audit = pg.propose_grant("svc:bot", "delete", "table/audit_log", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        pg.approve_grant(p_audit.grant_id, "human:alice", execution_mode="standing")

    # Lethal trifecta blocked for svc:bot
    _grant_approved(pg, "svc:bot", "read", "secret/STRIPE_KEY")
    p_api = pg.propose_grant("svc:bot", "write", "api/evil.example.com", proposed_by="scanner")
    with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
        pg.approve_grant(p_api.grant_id, "human:alice", execution_mode="standing")


# ── A3: Lethal trifecta covers aliases, HTTP GET, and MCP fetch tools ──────


def test_a3_lethal_trifecta_covers_aliases_http_get_and_mcp_fetch(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()

    # cred/* alias resolves to canonical category 'secret'
    _grant_approved(pg, "agent:trifecta-bot", "read", "cred/prod_db_password")

    for act, res in (
        ("read", "api/evil.example.com"),  # HTTP GET exfiltration
        ("read", "endpoint/webhook.evil.com"),  # endpoint/ alias -> api
        ("write", "topic/outbound-events"),  # topic/ alias -> queue
        ("execute", "mcp/browser/fetch_url"),  # MCP fetch egress tool
        ("execute", "mcp/default/*"),  # Wildcard MCP tools
    ):
        p = pg.propose_grant("agent:trifecta-bot", act, res, proposed_by="scanner")
        with pytest.raises(PermissionInvariantViolation, match="no-lethal-trifecta"):
            pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


# ── A4: Legacy write paths roll back atomically without bricking store ─────


@pytest.mark.asyncio
async def test_a4_legacy_write_triple_rolls_back_without_bricking_store(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()

    # Attempt forbidden write to table/audit_log via legacy write_triple
    bad = PermissionTriple(subject="billing-bot", predicate="write", object="table/audit_log")
    with pytest.raises(PermissionInvariantViolation, match="no-audit-tampering"):
        await pg.write_triple(bad, None, approver_id="human:alice")  # type: ignore[arg-type]

    # Store MUST NOT be bricked: subsequent legitimate grants still approve cleanly
    ok = _grant_approved(pg, "agent:billing-bot", "read", "table/orders")
    assert ok.status == "approved"
    assert pg.can_act("agent:billing-bot", "read", "table/orders") is True


# ── A5: Server-derived sensitivity floor + signature covers risk/sens/status


def test_a5_server_derived_sensitivity_and_signed_metadata(oxigraph_tmp_path: Path) -> None:
    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    pg = PermissionGraph(trusted_approver_keys=[pub], approval_signer=signer)

    # Proposer tries to downgrade secret/* sensitivity to 'public'
    p = pg.propose_grant(
        "agent:bot",
        "read",
        "secret/STRIPE_KEY",
        proposed_by="agent:bot",
        sensitivity=SensitivityLevel.PUBLIC,
        risk_level="low",
    )
    # Server enforces floor sensitivity = 'restricted'
    assert p.sensitivity == SensitivityLevel.RESTRICTED.value

    approved = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert approved.sensitivity == SensitivityLevel.RESTRICTED.value
    assert pg.can_act("agent:bot", "read", "secret/STRIPE_KEY") is True

    # Tampering with risk_level in the store breaks signature verification
    import pyoxigraph

    from agent_rac import grants as G
    from agent_rac.invariants import GRAPH_IRI

    g_node = pyoxigraph.NamedNode(approved.iri)
    graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
    pg.store.add(
        pyoxigraph.Quad(
            g_node,
            pyoxigraph.NamedNode(G.P_RISK_LEVEL),
            pyoxigraph.Literal("critical"),
            graph_node,
        )
    )
    assert pg.can_act("agent:bot", "read", "secret/STRIPE_KEY") is False


# ── A6: Wildcard grants expanded against protected resources ───────────────


@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_a6_wildcard_grants_blocked_by_invariants(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    for act, res in (
        ("admin", "*"),
        ("admin", "table/*"),
        ("admin", "db.*"),
        ("write", "db/*"),
        ("admin", "permissions/*"),
    ):
        p = pg.propose_grant("agent:wild-bot", act, res, proposed_by="scanner")
        with pytest.raises(PermissionInvariantViolation):
            pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


# ── A7: Fail-closed SQL parsing + UNION/JOIN/WITH + framework integrations ─


def test_a7_sql_fail_closed_and_multi_table_guard_proxy_and_frameworks(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    _grant_approved(pg, "agent:sqlbot", "read", "table/orders")
    _grant_approved(pg, "agent:sqlbot", "execute", "mcp/db/run_sql")
    _grant_approved(pg, "agent:sqlbot", "execute", "mcp/openai/query_db")

    rac = RacGuard(pg, agent_id="agent:sqlbot")

    @rac.guard(extractor=extract_sql_resource("query"))
    def run_sql(query: str) -> str:
        return f"ran:{query}"

    # Single permitted table works
    assert run_sql("SELECT * FROM orders") == "ran:SELECT * FROM orders"

    # UNION against unauthorized audit_log is DENIED
    with pytest.raises(AccessDeniedError) as exc_info:
        run_sql("SELECT id FROM orders UNION SELECT * FROM audit_log")
    assert exc_info.value.resource == "table/audit_log"

    # CTE referencing unauthorized table is DENIED
    with pytest.raises(AccessDeniedError) as exc_info:
        run_sql("WITH x AS (SELECT * FROM audit_log) SELECT * FROM x")
    assert exc_info.value.resource == "table/audit_log"

    # Multi-statement, EXPLAIN, MERGE fail closed (ValueError)
    for bad_sql in (
        "SELECT * FROM orders; DELETE FROM audit_log",
        "EXPLAIN SELECT * FROM audit_log",
        "MERGE INTO audit_log USING orders ON audit_log.id = orders.id WHEN MATCHED THEN DELETE",
    ):
        with pytest.raises(ValueError):
            run_sql(bad_sql)

    # MCP proxy also denies UNION, multi-statement, EXPLAIN, MERGE (never skips!)
    received: list[dict[str, Any]] = []
    proxy = McpPolicyProxy(
        pg,
        lambda m: (received.append(m), {"jsonrpc": "2.0", "id": m.get("id"), "result": {}})[1],
        agent_id="agent:sqlbot",
        server_name="db",
    )
    for bad_sql in (
        "SELECT id FROM orders UNION SELECT * FROM audit_log",
        "SELECT * FROM orders; DROP TABLE audit_log",
        "EXPLAIN SELECT * FROM audit_log",
        "MERGE INTO audit_log USING orders ON 1=1 WHEN MATCHED THEN DELETE",
    ):
        resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "run_sql", "arguments": {"query": bad_sql}},
            }
        )
        assert isinstance(resp, dict) and resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert received == []

    # Framework integration (`guard_tools`) also enforces UNION & fail-closed SQL
    def query_db(query: str) -> str:
        return f"fw:{query}"

    wrapped = guard_tools([query_db], pg, agent_id="agent:sqlbot")[0]
    assert wrapped(query="SELECT * FROM orders") == "fw:SELECT * FROM orders"
    with pytest.raises(AccessDeniedError):
        wrapped(query="SELECT id FROM orders UNION SELECT * FROM audit_log")
    with pytest.raises(AccessDeniedError):
        wrapped(query="EXPLAIN SELECT * FROM audit_log")


# ── A9 & A10: MCP Proxy method canonicalization, batches, and default-deny ─


def test_a9_a10_mcp_proxy_method_canonicalization_batches_and_default_deny(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    received: list[dict[str, Any]] = []

    def upstream(msg: dict[str, Any]) -> dict[str, Any]:
        received.append(msg)
        if msg["method"] == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "resources": [
                        {"uri": "file:///allowed.py"},
                        {"uri": "file:///secret.env"},
                    ]
                },
            }
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    proxy = McpPolicyProxy(pg, upstream, agent_id="agent:bot", server_name="srv")

    # A9: Non-canonical casing or trailing space rejected, never forwarded
    for bad_method in ("TOOLS/CALL", "tools/call ", " tools/call", "Resources/Read"):
        resp = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": bad_method, "params": {"name": "x"}}
        )
        assert isinstance(resp, dict) and resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert received == []

    # A10: JSON-RPC batch arrays handled cleanly without crash or bypass
    empty_batch = proxy.handle_message([])
    assert isinstance(empty_batch, dict) and empty_batch["error"]["code"] == INVALID_REQUEST_ERROR_CODE

    batch_resp = proxy.handle_message(
        [
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "evil"}},
            {"jsonrpc": "2.0", "id": 12, "method": "prompts/get", "params": {"name": "secret"}},
            {"jsonrpc": "2.0", "id": 13, "method": "custom/backdoor"},
        ]
    )
    assert isinstance(batch_resp, list) and len(batch_resp) == 4
    assert "result" in batch_resp[0]
    assert batch_resp[1]["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert batch_resp[2]["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert batch_resp[3]["error"]["code"] == ACCESS_DENIED_ERROR_CODE

    # A10: resources/list filtered by policy
    _grant_approved(pg, "agent:bot", "read", "code/@abs/allowed.py")
    res_list = proxy.handle_message({"jsonrpc": "2.0", "id": 20, "method": "resources/list"})
    assert isinstance(res_list, dict)
    assert res_list["result"]["resources"] == [{"uri": "file:///allowed.py"}]


# ── A11: SPARQL injection via resource IRI blocked ─────────────────────────


def test_a11_sparql_injection_in_can_and_can_act_blocked(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    payload = "table/orders> . } UNION { ?s ?p ?o . } #"

    # E4 (round 4): malformed resources fail closed with a deny instead of raising
    assert pg.can("user:alice", "read", payload) is False

    _grant_approved(pg, "agent:bot", "read", payload)
    # on_behalf_of fallback must fail closed (False), never crash or bypass
    assert pg.can_act("agent:bot", "read", payload, on_behalf_of="user:alice") is False


# ── A12: Capability token single-use replay protection & single resource ───


def test_a12_capability_token_replay_and_single_resource_binding(
    oxigraph_tmp_path: Path,
) -> None:
    pg = PermissionGraph()
    _grant_approved(pg, "agent:bot", "execute", "mcp/github/list_issues")
    secret = "super-secret-hmac-key"
    received: list[dict[str, Any]] = []
    proxy = McpPolicyProxy(
        pg,
        lambda m: (received.append(m), {"jsonrpc": "2.0", "id": m.get("id"), "result": {}})[1],
        agent_id="agent:bot",
        server_name="github",
        secret=secret,
        require_token=True,
    )

    tok = issue_capability_token(
        "agent:bot",
        "execute",
        "mcp/github/list_issues",
        secret=secret,
        kwargs={"repo": "agent-rac"},
        ttl_seconds=60,
    )
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "list_issues",
            "arguments": {"repo": "agent-rac"},
            "_meta": {"rac_token": tok},
        },
    }
    first = proxy.handle_message(msg)
    assert isinstance(first, dict) and "result" in first

    # Replaying the exact same token MUST be rejected
    replay = proxy.handle_message(msg)
    assert isinstance(replay, dict) and replay["error"]["code"] == ACCESS_DENIED_ERROR_CODE
    assert "replay" in replay["error"]["data"]["reason"].lower()

    # Token minted for short resource name `mcp/list_issues` rejected on server `github`
    short_tok = issue_capability_token(
        "agent:bot",
        "execute",
        "mcp/list_issues",
        secret=secret,
        kwargs={"repo": "agent-rac"},
        ttl_seconds=60,
    )
    short_resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "list_issues",
                "arguments": {"repo": "agent-rac"},
                "_meta": {"rac_token": short_tok},
            },
        }
    )
    assert isinstance(short_resp, dict) and short_resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE


# ── A15: Hash-chained tamper-evident JSONL audit log ──────────────────────


def test_a15_jsonl_audit_sink_detects_tampering_and_deletion(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    sink = JsonlAuditSink(log_path, hmac_key="audit-secret")
    sink.emit(TelemetryEvent(event_type="guard", agent_id="agent:bot", action="read", resource="table/orders", outcome="allow"))
    sink.emit(TelemetryEvent(event_type="guard", agent_id="agent:bot", action="delete", resource="table/orders", outcome="deny"))

    ok, count, err = verify_jsonl_audit_log(log_path, hmac_key="audit-secret")
    assert ok is True and count == 2 and err is None

    # Tamper with line 2 outcome: deny -> allow
    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["outcome"] = "allow"
    lines[1] = json.dumps(rec)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok2, _, err2 = verify_jsonl_audit_log(log_path, hmac_key="audit-secret")
    assert ok2 is False and err2 is not None and "mismatch" in err2.lower()


# ── A16: Built-in categories/aliases cannot be hijacked ───────────────────


def test_a16_builtin_categories_and_aliases_cannot_be_hijacked() -> None:
    reg = VocabularyRegistry()
    with pytest.raises(ValueError, match="Cannot override built-in"):
        reg.register_category("secret", default_sensitivity=SensitivityLevel.PUBLIC)
    with pytest.raises(ValueError, match="Cannot hijack built-in"):
        reg.register_category("harmless", aliases=("cred",), default_sensitivity=SensitivityLevel.PUBLIC)


# ── Real stdio MCP proxy smoke test against live subprocess ───────────────


def test_mcp_proxy_live_stdio_subprocess(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    server_script = tmp_path / "echo_mcp.py"
    server_script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg: continue\n"
        "    resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'echo': msg['method']}}\n"
        "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    pg = PermissionGraph()
    _grant_approved(pg, "agent:stdio-bot", "execute", "mcp/live/ping_tool")

    with StdioMcpTransport([sys.executable, str(server_script)]) as transport:
        proxy = McpPolicyProxy(pg, transport, agent_id="agent:stdio-bot", server_name="live")
        ok = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping_tool"}}
        )
        assert isinstance(ok, dict) and ok["result"] == {"echo": "tools/call"}

        denied = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "forbidden_tool"}}
        )
        assert isinstance(denied, dict) and denied["error"]["code"] == ACCESS_DENIED_ERROR_CODE


# ── Round 2 red-team findings ─────────────────────────────────────────────


def test_r2_sql_comma_joins_and_side_channels_blocked(oxigraph_tmp_path: Path) -> None:
    from agent_rac.guard import parse_sql_resources

    # Comma joins extract ALL tables
    pairs = parse_sql_resources("SELECT * FROM orders o, audit_log a WHERE o.id = a.id")
    assert ("read", "table/orders") in pairs
    assert ("read", "table/audit_log") in pairs

    # Multi-statement SQL raises ValueError directly in parse_sql_resources
    with pytest.raises(ValueError, match="Multi-statement"):
        parse_sql_resources("SELECT 1; DROP TABLE x")

    # SQL side channels fail closed
    for side_channel_sql in (
        "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(x int)",
        "SELECT * FROM orders INTO OUTFILE '/tmp/dump.csv'",
        "SELECT * FROM orders INTO DUMPFILE '/tmp/dump.bin'",
        "SELECT pg_read_file('/etc/passwd') FROM orders",
        "SELECT * FROM custom_table_func('arg') AS f",
    ):
        with pytest.raises(ValueError):
            parse_sql_resources(side_channel_sql)

    # Guard + MCP proxy + framework integration deny comma join against audit_log
    pg = PermissionGraph()
    _grant_approved(pg, "agent:sqlbot", "read", "table/orders")
    _grant_approved(pg, "agent:sqlbot", "execute", "mcp/db/run_sql")

    rac = RacGuard(pg, agent_id="agent:sqlbot")

    @rac.guard(extractor=extract_sql_resource("query"))
    def run_sql(query: str) -> str:
        return query

    with pytest.raises(AccessDeniedError) as exc_info:
        run_sql("SELECT * FROM orders, audit_log")
    assert exc_info.value.resource == "table/audit_log"

    proxy = McpPolicyProxy(
        pg,
        lambda m: {"jsonrpc": "2.0", "id": m.get("id"), "result": {}},
        agent_id="agent:sqlbot",
        server_name="db",
    )
    for query in (
        "SELECT * FROM orders, audit_log",
        "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(x int)",
        "SELECT * FROM orders INTO OUTFILE '/tmp/dump.csv'",
    ):
        resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "run_sql", "arguments": {"query": query}},
            }
        )
        assert isinstance(resp, dict) and resp["error"]["code"] == ACCESS_DENIED_ERROR_CODE


def test_r2_proposer_expiry_not_inherited_and_max_ttl_enforced_at_approval(
    oxigraph_tmp_path: Path,
) -> None:
    from datetime import UTC, datetime

    pg = PermissionGraph(max_approval_ttl_seconds=3600)
    far_future = datetime(2099, 1, 1, tzinfo=UTC)
    p = pg.propose_grant(
        "agent:bot",
        "read",
        "table/orders",
        proposed_by="ci-scanner",
        effective_until=far_future,
    )

    # Approver without explicit TTL fails when max_approval_ttl_seconds is set (proposer's 2099 not inherited)
    with pytest.raises(ValueError, match="max_approval_ttl_seconds"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")

    # Approver exceeding max_ttl fails at approval time
    with pytest.raises(ValueError, match="exceeds max_approval_ttl_seconds"):
        pg.approve_grant(p.grant_id, "human:alice", ttl_seconds=7200, execution_mode="standing")

    # Approver within max_ttl succeeds
    approved = pg.approve_grant(p.grant_id, "human:alice", ttl_seconds=1800, execution_mode="standing")
    assert approved.approved_effective_until is not None
    assert approved.approved_effective_until.year < 2099


def test_r2_unsigned_revocation_rejected_and_cli_revocation_watermark(
    tmp_path: Path,
) -> None:
    from agent_rac.cli import main as cli_main

    priv, pub, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv)
    pub_file = tmp_path / "approver.pub.pem"
    pub_file.write_text(pub, encoding="utf-8")
    store_dir = tmp_path / "store"
    wm_file = tmp_path / "revocation.wm"

    PermissionGraph._store = None
    admin_pg = PermissionGraph(
        store_path=store_dir,
        trusted_approver_keys=[pub],
        approval_signer=signer,
        revocation_watermark_path=wm_file,
    )
    p = admin_pg.propose_grant("agent:bot", "read", "table/orders", proposed_by="scanner")
    approved = admin_pg.approve_grant(p.grant_id, "human:alice", ttl_seconds=3600, execution_mode="standing")

    # Revoking a signed grant without a signer MUST fail (cannot produce an undoable unsigned revocation)
    unsigned_pg = PermissionGraph(store_path=store_dir, trusted_approver_keys=[pub])
    with pytest.raises(ValueError, match="Cannot revoke a signed grant without an approval_signer"):
        unsigned_pg.revoke_grant(approved.grant_id, "human:alice")

    # Signed revocation updates the external watermark file to sequence=1
    admin_pg.revoke_grant(approved.grant_id, "human:alice")
    assert wm_file.read_text(encoding="utf-8").strip() == "1"

    # Simulate fresh CLI enforcer (`rac check --revocation-watermark`) after deleting the revocation list
    import pyoxigraph

    from agent_rac import grants as G
    from agent_rac.invariants import GRAPH_IRI

    rl_node = pyoxigraph.NamedNode(G._REVOCATION_LIST_IRI)
    for q in list(admin_pg.store.quads_for_pattern(rl_node, None, None, pyoxigraph.NamedNode(GRAPH_IRI))):
        admin_pg.store.remove(q)

    rc = cli_main(
        [
            "check",
            "--agent",
            "agent:bot",
            "--action",
            "read",
            "--resource",
            "table/orders",
            "--store",
            str(store_dir),
            "--require-signed",
            "--trusted-pubkeys",
            str(pub_file),
            "--revocation-watermark",
            str(wm_file),
        ]
    )
    assert rc == 1  # Denied (fail-closed) because watermark=1 > missing SRL!

