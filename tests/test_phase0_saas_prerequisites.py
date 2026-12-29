"""Tests for Phase 0 SaaS prerequisites:
1. Multi-tenant named-graph isolation (TenantNamespace + TenantScopedSparqlStore).
2. Post-quantum FIPS 204 ML-DSA (ml-dsa-65/44/87) & Ed25519 signing + SignedPolicySnapshot.
3. RemotePermissionClient (live check, SSE hold-and-wait, ML-DSA snapshot cache, pairing).
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pyoxigraph

from agent_rac.cli import build_parser
from agent_rac.cli import main as cli_main
from agent_rac.graph import PermissionGraph
from agent_rac.remote_client import (
    RemotePermissionClient,
    load_cloud_credentials,
    save_cloud_credentials,
)
from agent_rac.signing import (
    DEFAULT_SIGNING_ALGORITHM,
    HAS_MLDSA,
    LocalKeySigner,
    MLDSASigner,
    generate_approver_keypair,
    is_encrypted_pem,
    parse_trusted_public_keys,
    sign_policy_snapshot,
    sign_revocation_list,
)
from agent_rac.tenancy import (
    TenantIsolationError,
    TenantNamespace,
    validate_tenant_id,
)


class TestTenantIsolation(unittest.TestCase):
    def test_validate_tenant_id_rejects_unsafe_values(self) -> None:
        for bad in ("", "../etc", "a/b", "team a", "<bad>", "-starts-dash", "x" * 65):
            with self.assertRaises(ValueError):
                validate_tenant_id(bad)
        self.assertEqual(validate_tenant_id("team_alpha-01"), "team_alpha-01")

    def test_shared_store_isolates_grants_store_id_and_shapes(self) -> None:
        shared = pyoxigraph.Store()
        g_a = PermissionGraph(store=shared, tenant_id="team-alpha")
        g_b = PermissionGraph(store=shared, tenant_id="team-beta")

        self.assertEqual(g_a.tenant_id, "team-alpha")
        self.assertNotEqual(g_a.store_id, g_b.store_id)

        p = g_a.propose_grant(
            subject="bot-1",
            action="read",
            resource="table/orders",
            proposed_by="agent:bot-1",
        )
        g_a.approve_grant(p.grant_id, approver_id="human:alice", execution_mode="standing")

        self.assertTrue(g_a.can_act("bot-1", "read", "table/orders"))
        self.assertFalse(g_b.can_act("bot-1", "read", "table/orders"))
        self.assertEqual(len(g_a.list_grants()), 1)
        self.assertEqual(len(g_b.list_grants()), 0)

        # SHACL shape audits succeed cleanly under tenant isolation
        self.assertEqual(g_a.audit_shapes(), [])
        self.assertEqual(g_b.audit_shapes(), [])

    def test_blocks_cross_tenant_and_unscoped_sparql(self) -> None:
        shared = pyoxigraph.Store()
        g_b = PermissionGraph(store=shared, tenant_id="team-beta")

        forbidden_queries = [
            "SELECT * WHERE { GRAPH <urn:agent-rac/t/team-alpha/permissions> { ?s ?p ?o } }",
            "SELECT * WHERE { GRAPH ?g { ?s ?p ?o } }",
            "SELECT * FROM <urn:agent-rac/t/team-alpha/permissions> WHERE { ?s ?p ?o }",
            "SELECT * WHERE { ?s ?p ?o }",
        ]
        for q in forbidden_queries:
            with self.assertRaises(TenantIsolationError):
                g_b.store.query(q)

        for u in ("DROP ALL", "CLEAR NAMED", "CLEAR DEFAULT"):
            with self.assertRaises(TenantIsolationError):
                g_b.store.update(u)

        # DefaultGraph quad must be rejected
        with self.assertRaises(TenantIsolationError):
            g_b.store.add(
                pyoxigraph.Quad(
                    pyoxigraph.NamedNode("urn:agent-rac/s"),
                    pyoxigraph.NamedNode("urn:agent-rac/p"),
                    pyoxigraph.Literal("v"),
                    pyoxigraph.DefaultGraph(),
                )
            )

    def test_literal_containing_graph_var_not_blocked(self) -> None:
        shared = pyoxigraph.Store()
        g = PermissionGraph(store=shared, tenant_id="team-lit")
        res = list(
            g.store.query(
                'SELECT ?s WHERE { GRAPH <urn:agent-rac/permissions> { ?s ?p "GRAPH ?g" } }'
            )
        )
        self.assertEqual(res, [])

    def test_namespace_mapping(self) -> None:
        ns = TenantNamespace(tenant_id="acme")
        self.assertEqual(
            ns.to_physical_graph("urn:agent-rac/permissions"),
            "urn:agent-rac/t/acme/permissions",
        )
        self.assertEqual(
            ns.to_logical_graph("urn:agent-rac/t/acme/permissions"),
            "urn:agent-rac/permissions",
        )
        with self.assertRaises(TenantIsolationError):
            ns.to_physical_graph("urn:agent-rac/t/other/permissions")


class TestFips204Signing(unittest.TestCase):
    def test_default_algorithm_is_mldsa65_when_available(self) -> None:
        if HAS_MLDSA:
            self.assertEqual(DEFAULT_SIGNING_ALGORITHM, "ml-dsa-65")

    def test_mldsa_and_ed25519_end_to_end_with_revocation(self) -> None:
        algs = ("ml-dsa-65", "ml-dsa-44", "ml-dsa-87", "ed25519") if HAS_MLDSA else ("ed25519",)
        for alg in algs:
            priv_pem, pub_pem, kid = generate_approver_keypair(
                algorithm=alg, passphrase="test-passphrase"
            )
            self.assertTrue(is_encrypted_pem(priv_pem))
            self.assertTrue(kid.startswith(f"{alg}:"))

            signer = LocalKeySigner(priv_pem, passphrase="test-passphrase")
            self.assertEqual(signer.algorithm, alg)
            self.assertEqual(signer.key_id, kid)
            if alg.startswith("ml-dsa-"):
                self.assertEqual(
                    MLDSASigner(priv_pem, passphrase="test-passphrase").key_id, kid
                )

            with tempfile.TemporaryDirectory() as td:
                wm = Path(td) / "watermark"
                shared = pyoxigraph.Store()
                g = PermissionGraph(
                    store=shared,
                    tenant_id=f"tenant-{alg}",
                    trusted_approver_keys=[pub_pem],
                    require_signed_approvals=True,
                    revocation_watermark_path=wm,
                )
                p = g.propose_grant(
                    subject="bot-1",
                    action="read",
                    resource="table/orders",
                    proposed_by="agent:bot-1",
                )
                g.approve_grant(
                    p.grant_id,
                    approver_id="human:alice",
                    execution_mode="standing",
                    signer=signer,
                )
                self.assertTrue(g.can_act("bot-1", "read", "table/orders"))

                # Revoking updates the signed monotonic revocation list
                g.revoke_grant(
                    p.grant_id,
                    revoker_id="human:alice",
                    reason="expired",
                    signer=signer,
                )
                self.assertFalse(g.can_act("bot-1", "read", "table/orders"))

    def test_signed_policy_snapshot_verification_and_fail_closed(self) -> None:
        priv_pem, pub_pem, _ = generate_approver_keypair(algorithm=DEFAULT_SIGNING_ALGORITHM)
        signer = LocalKeySigner(priv_pem)
        trusted = parse_trusted_public_keys([pub_pem])
        now = datetime.now(UTC)

        rev = sign_revocation_list(
            signer,
            sequence=3,
            revoked_grants={"g-old": now.isoformat()},
            updated_at=now,
            store_id="store-123",
        )
        snap = sign_policy_snapshot(
            signer,
            tenant_id="acme",
            agent_id="bot-1",
            store_id="store-123",
            grants=[
                {
                    "grant_id": "g-1",
                    "action": "read",
                    "resource": "table/orders",
                    "execution_mode": "standing",
                    "status": "approved",
                }
            ],
            issued_at=now,
            expires_at=now + timedelta(seconds=60),
            revocation_list=rev,
        )

        # Valid snapshot verifies
        self.assertTrue(
            snap.verify(
                trusted,
                expected_tenant_id="acme",
                expected_agent_id="bot-1",
                min_revocation_sequence=3,
                now=now,
            )
        )
        # Expired snapshot fails closed
        self.assertFalse(
            snap.verify(trusted, expected_tenant_id="acme", now=now + timedelta(seconds=61))
        )
        # Wrong tenant fails closed
        self.assertFalse(snap.verify(trusted, expected_tenant_id="other", now=now))
        # Rolled-back revocation sequence fails closed
        self.assertFalse(snap.verify(trusted, min_revocation_sequence=4, now=now))
        # Tampered grant fails closed
        tampered = snap.model_copy(deep=True)
        tampered.grants[0]["action"] = "admin"
        self.assertFalse(tampered.verify(trusted, now=now))


class TestRemotePermissionClient(unittest.TestCase):
    def test_live_check_allow_deny_and_fail_closed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.headers["Authorization"], "Bearer tok-123")
            body = json.loads(request.content.decode("utf-8"))
            if body["resource"] == "table/orders":
                return httpx.Response(
                    200,
                    json={
                        "decision": "allow",
                        "decision_id": "dec_allow1",
                        "matched_grants": ["g-1"],
                    },
                )
            if body["resource"] == "table/error":
                return httpx.Response(503, text="unavailable")
            return httpx.Response(
                200,
                json={"decision": "deny", "decision_id": "dec_deny1", "rule": "NO_GRANT"},
            )

        http_client = httpx.Client(
            base_url="https://api.agentrac.test",
            transport=httpx.MockTransport(handler),
        )
        remote = RemotePermissionClient(
            api_url="https://api.agentrac.test",
            api_key="tok-123",
            http_client=http_client,
        )
        self.assertTrue(remote.can_act("bot-1", "read", "table/orders"))
        self.assertFalse(remote.can_act("bot-1", "delete", "table/users"))
        err_rec = remote.explain_access("bot-1", "read", "table/error")
        self.assertEqual(err_rec.decision, "deny")
        self.assertEqual(err_rec.rule, "REMOTE_HTTP_503")

    def test_review_mode_sse_hold_and_wait(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/check":
                return httpx.Response(
                    202,
                    json={
                        "status": "pending_approval",
                        "approval_id": "apr_42",
                        "stream_url": "/v1/approvals/apr_42/wait",
                    },
                )
            if request.url.path == "/v1/approvals/apr_42/wait":
                sse = 'data: {"status":"approved","decision_id":"dec_apr42","matched_grants":["g-rev"]}\n\n'
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    content=sse.encode("utf-8"),
                )
            return httpx.Response(404)

        http_client = httpx.Client(
            base_url="https://api.agentrac.test",
            transport=httpx.MockTransport(handler),
        )
        remote = RemotePermissionClient(
            api_url="https://api.agentrac.test",
            api_key="tok-123",
            approval_wait_seconds=10.0,
            http_client=http_client,
        )
        rec = remote.explain_access("bot-1", "write", "table/invoices", wait_for_approval=True)
        self.assertEqual(rec.decision, "allow")
        self.assertEqual(rec.decision_id, "dec_apr42")

        # Without waiting, returns approval_required directly
        rec_no_wait = remote.explain_access(
            "bot-1", "write", "table/invoices", wait_for_approval=False
        )
        self.assertEqual(rec_no_wait.decision, "approval_required")

    def test_mldsa_signed_snapshot_cache_and_live_fallback(self) -> None:
        priv_pem, pub_pem, _ = generate_approver_keypair(algorithm=DEFAULT_SIGNING_ALGORITHM)
        signer = LocalKeySigner(priv_pem)
        now = datetime.now(UTC)
        snap = sign_policy_snapshot(
            signer,
            tenant_id="acme",
            agent_id="bot-1",
            store_id="store-acme",
            grants=[
                {
                    "grant_id": "g-read",
                    "action": "read",
                    "resource": "table/orders",
                    "execution_mode": "standing",
                    "status": "approved",
                },
                {
                    "grant_id": "g-review",
                    "action": "write",
                    "resource": "table/invoices",
                    "execution_mode": "require_human_approval",
                    "status": "approved",
                },
            ],
            issued_at=now,
            expires_at=now + timedelta(seconds=60),
        )
        check_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal check_calls
            if request.url.path == "/v1/keys/public":
                return httpx.Response(200, json={"public_key_pem": pub_pem})
            if request.url.path == "/v1/agents/bot-1/snapshot":
                return httpx.Response(200, json=snap.model_dump(mode="json"))
            if request.url.path == "/v1/check":
                check_calls += 1
                return httpx.Response(200, json={"decision": "deny", "rule": "LIVE_CHECK"})
            return httpx.Response(404)

        http_client = httpx.Client(
            base_url="https://api.agentrac.test",
            transport=httpx.MockTransport(handler),
        )
        remote = RemotePermissionClient(
            api_url="https://api.agentrac.test",
            api_key="tok-123",
            tenant_id="acme",
            cache_ttl_seconds=60,
            http_client=http_client,
        )

        # Standing grant served from ML-DSA verified snapshot without hitting /v1/check
        rec = remote.explain_access("bot-1", "read", "table/orders", at=now)
        self.assertEqual(rec.decision, "allow")
        self.assertEqual(rec.policy.get("source"), "signed_snapshot_cache")
        self.assertEqual(check_calls, 0)

        # Review grant MUST bypass snapshot cache and evaluate live
        rec_rev = remote.explain_access("bot-1", "write", "table/invoices", at=now)
        self.assertEqual(rec_rev.decision, "deny")
        self.assertEqual(check_calls, 1)

        # Parameterized check MUST bypass snapshot cache and evaluate live
        remote.explain_access("bot-1", "read", "table/orders", params={"amount": 10}, at=now)
        self.assertEqual(check_calls, 2)

    def test_snapshot_cache_goes_live_for_review_and_other_times(self) -> None:
        priv_pem, pub_pem, _ = generate_approver_keypair(algorithm="ed25519")
        now = datetime.now(UTC)

        def grant(gid: str, action: str, resource: str, mode: str) -> dict[str, str]:
            return {
                "grant_id": gid,
                "action": action,
                "resource": resource,
                "execution_mode": mode,
                "status": "approved",
            }

        snap = sign_policy_snapshot(
            LocalKeySigner(priv_pem),
            tenant_id="acme",
            agent_id="bot-1",
            store_id="store-acme",
            grants=[
                grant("a", "read", "table/orders", "standing"),
                grant("b", "read", "table/pay", "standing"),
                grant("c", "write", "table/pay", "require_human_approval"),
                grant("d", "read", "mcp/gh/delete", "standing"),
                grant("e", "execute", "mcp/gh/*", "require_human_approval"),
            ],
            issued_at=now,
            expires_at=now + timedelta(seconds=60),
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/snapshot"):
                return httpx.Response(200, json=snap.model_dump(mode="json"))
            return httpx.Response(200, json={"decision": "deny"})

        remote = RemotePermissionClient(
            api_url="https://api.agentrac.test",
            api_key="tok-123",
            tenant_id="acme",
            trusted_approver_keys=pub_pem,
            cache_ttl_seconds=60,
            http_client=httpx.Client(
                base_url="https://api.agentrac.test", transport=httpx.MockTransport(handler)
            ),
        )
        ask = remote.explain_access
        self.assertEqual(ask("bot-1", "read", "table/orders").decision, "allow")
        self.assertEqual(ask("bot-1", "read", "table/orders", arguments={"x": 1}).decision, "allow")
        # A Review grant that covers the request wins over the standing one, as it does locally.
        self.assertEqual(ask("bot-1", "read", "table/pay").decision, "deny")
        self.assertEqual(ask("bot-1", "read", "mcp/gh/delete").decision, "deny")
        # A chosen point in time cannot bring an expired snapshot back.
        past = now - timedelta(hours=1)
        self.assertEqual(ask("bot-1", "read", "table/orders", at=past).decision, "deny")

    def test_pair_device_and_credentials_file_permissions(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/connect/pair":
                return httpx.Response(
                    200,
                    json={
                        "api_key": "rac_live_xyz",
                        "tenant_id": "acme",
                        "public_key_pem": "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----",
                    },
                )
            if request.url.path == "/v1/connect/sync":
                self.assertEqual(request.headers["Authorization"], "Bearer rac_live_xyz")
                return httpx.Response(200, json={"staged": 2})
            return httpx.Response(404)

        http_client = httpx.Client(
            base_url="https://api.agentrac.test",
            transport=httpx.MockTransport(handler),
        )
        res = RemotePermissionClient.pair_device(
            api_url="https://api.agentrac.test",
            pairing_code="PAIR-999",
            discovered_payload={"mcp_servers": [{"name": "github"}]},
            http_client=http_client,
        )
        self.assertEqual(res["tenant_id"], "acme")
        self.assertEqual(res["sync"]["staged"], 2)

        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "cloud.json"
            saved_path = save_cloud_credentials(
                api_url="https://api.agentrac.test",
                api_key="rac_live_xyz",
                tenant_id="acme",
                config_path=cfg,
            )
            mode = stat.S_IMODE(os.stat(saved_path).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = load_cloud_credentials(cfg)
            assert loaded is not None
            self.assertEqual(loaded["api_key"], "rac_live_xyz")

    def test_cli_keygen_mldsa_and_connect_parser(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            priv = Path(td) / "priv.pem"
            pub = Path(td) / "pub.pem"
            rc = cli_main(
                [
                    "keygen",
                    "--alg",
                    DEFAULT_SIGNING_ALGORITHM,
                    "--out-private",
                    str(priv),
                    "--out-public",
                    str(pub),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(priv.is_file())
            self.assertTrue(pub.is_file())

        parser = build_parser()
        args = parser.parse_args(
            ["connect", "--code", "ABC123", "--api-url", "https://api.agentrac.dev", "--no-scan"]
        )
        self.assertEqual(args.code, "ABC123")
        proxy_args = parser.parse_args(
            [
                "mcp-proxy",
                "--cloud",
                "--agent",
                "dev-bot",
                "--server",
                "github",
                "--cache-ttl",
                "60",
                "--",
                "echo",
                "hi",
            ]
        )
        self.assertTrue(proxy_args.cloud)
        self.assertEqual(proxy_args.cache_ttl, 60)


if __name__ == "__main__":
    unittest.main()
