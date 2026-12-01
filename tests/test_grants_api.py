"""End-to-end tests for US-06: Grants Lifecycle API, Temporal History & Pluggable Auth."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from agent_rac.api.app import create_app
from agent_rac.api.auth import (
    CompositeAuthAdapter,
    HeaderDevAuthAdapter,
    JwtBearerAuthAdapter,
    encode_hs256_jwt,
)


def test_full_grant_lifecycle_and_point_in_time_simulate(oxigraph_tmp_path: Path) -> None:
    app = create_app(auth_adapter=HeaderDevAuthAdapter())
    proposer_headers = {"X-User-ID": "alice", "X-User-Roles": "developer"}
    approver_headers = {"X-User-ID": "bob", "X-User-Roles": "security_admin,reviewer"}

    with TestClient(app) as client:
        # 1. Propose a grant (proposed_by defaults to authenticated caller 'alice')
        r = client.post(
            "/api/permissions/grants/propose",
            headers=proposer_headers,
            json={
                "subject": "billing-bot",
                "action": "write",
                "resource": "table/invoices",
                "risk_level": "high",
                "evidence": "src/billing.py:42",
                "reasoning": "Needs to post invoice adjustments",
                "sensitivity": "confidential",
            },
        )
        assert r.status_code == 201
        g1 = r.json()
        assert g1["status"] == "proposed"
        assert g1["subject"] == "agent:billing-bot"
        assert g1["action"] == "write"
        assert g1["proposed_by"] == "alice"
        assert g1["risk_level"] == "high"
        g1_id = g1["grant_id"]

        # Proposed grant is visible in list_grants(status=proposed) and evaluates False in simulate
        listed = client.get(
            "/api/permissions/grants",
            headers=approver_headers,
            params={"status": "proposed", "subject": "billing-bot", "risk_level": "high"},
        )
        assert listed.status_code == 200
        assert [g["grant_id"] for g in listed.json()] == [g1_id]

        sim_before = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={"agent": "billing-bot", "action": "write", "resource": "table/invoices"},
        )
        assert sim_before.status_code == 200
        assert sim_before.json()["allowed"] is False
        assert sim_before.json()["matching_grants"] == []

        # 2. Approve indefinitely (approved by 'bob' != proposer 'alice')
        t_start = datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC)
        r = client.post(
            f"/api/permissions/grants/{g1_id}/approve",
            headers=approver_headers,
            json={"effective_from": t_start.isoformat()},
        )
        assert r.status_code == 200
        g1_approved = r.json()
        assert g1_approved["status"] == "approved"
        assert g1_approved["approved_by"] == "bob"
        assert g1_approved["effective_until"] is None

        # Simulate at t_start + 5m -> allowed with matching_grants
        sim_active = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={
                "agent": "billing-bot",
                "action": "read",
                "resource": "table/invoices",
                "at": (t_start + timedelta(minutes=5)).isoformat(),
            },
        )
        assert sim_active.status_code == 200
        sim_body = sim_active.json()
        assert sim_body["allowed"] is True
        assert sim_body["agent"] == "billing-bot"
        assert len(sim_body["matching_grants"]) == 1
        assert sim_body["matching_grants"][0]["grant_id"] == g1_id

        # 3. Edit-approve (narrow write -> read with TTL)
        r = client.post(
            f"/api/permissions/grants/{g1_id}/edit-approve",
            headers={"X-User-ID": "carol"},
            json={
                "action": "read",
                "ttl_seconds": 3600,
                "reasoning": "Narrowed to read-only for 1h",
            },
        )
        assert r.status_code == 200
        g2 = r.json()
        g2_id = g2["grant_id"]
        assert g2_id != g1_id
        assert g2["status"] == "approved"
        assert g2["action"] == "read"
        assert g2["supersedes"] == g1_id
        assert g2["approved_by"] == "carol"
        assert g2["effective_until"] is not None

        # History chain contains [g1, g2] regardless of which ID is queried
        hist1 = client.get(f"/api/permissions/grants/{g1_id}/history", headers=approver_headers)
        hist2 = client.get(f"/api/permissions/grants/{g2_id}/history", headers=approver_headers)
        assert hist1.status_code == 200
        assert hist2.status_code == 200
        assert [n["grant_id"] for n in hist1.json()] == [g1_id, g2_id]
        assert [n["grant_id"] for n in hist2.json()] == [g1_id, g2_id]

        # Now write is denied, read is allowed
        sim_write_now = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={"agent": "billing-bot", "action": "write", "resource": "table/invoices"},
        )
        assert sim_write_now.json()["allowed"] is False

        sim_read_now = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={"agent": "billing-bot", "action": "read", "resource": "table/invoices"},
        )
        assert sim_read_now.json()["allowed"] is True
        assert sim_read_now.json()["matching_grants"][0]["grant_id"] == g2_id

        # Simulate after TTL expires -> denied
        future_after_ttl = datetime.now(UTC) + timedelta(hours=2)
        sim_expired = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={
                "agent": "billing-bot",
                "action": "read",
                "resource": "table/invoices",
                "at": future_after_ttl.isoformat(),
            },
        )
        assert sim_expired.json()["allowed"] is False

        # 4. Revoke g2
        r = client.post(
            f"/api/permissions/grants/{g2_id}/revoke",
            headers={"X-User-ID": "dave"},
            json={"reason": "Incident containment"},
        )
        assert r.status_code == 200
        g2_revoked = r.json()
        assert g2_revoked["status"] == "revoked"
        assert g2_revoked["revoked_by"] == "dave"

        # Immediately denied after revoke
        sim_revoked = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={"agent": "billing-bot", "action": "read", "resource": "table/invoices"},
        )
        assert sim_revoked.json()["allowed"] is False

        # Point-in-time list_grants(as_of=...) still sees g1 as approved before edit-approve
        t_historical = datetime.fromisoformat(g1_approved["approved_at"]) + timedelta(
            microseconds=1
        )
        as_of_resp = client.get(
            "/api/permissions/grants",
            headers=approver_headers,
            params={"subject": "billing-bot", "as_of": t_historical.isoformat()},
        )
        assert as_of_resp.status_code == 200
        as_of_map = {g["grant_id"]: g["status"] for g in as_of_resp.json()}
        assert as_of_map[g1_id] == "approved"


def test_ttl_approve_and_reject_and_on_behalf_of_simulate(oxigraph_tmp_path: Path) -> None:
    app = create_app(auth_adapter=HeaderDevAuthAdapter())
    proposer_headers = {"X-User-ID": "alice"}
    approver_headers = {"X-User-ID": "bob"}

    with TestClient(app) as client:
        # Propose + reject
        r = client.post(
            "/api/permissions/grants/propose",
            headers=proposer_headers,
            json={
                "subject": "risky-bot",
                "action": "delete",
                "resource": "table/users",
                "proposed_by": "scanner",
            },
        )
        assert r.status_code == 201
        bad_id = r.json()["grant_id"]
        assert r.json()["proposed_by"] == "scanner"

        rej = client.post(
            f"/api/permissions/grants/{bad_id}/reject",
            headers=approver_headers,
            json={"reason": "Over-privileged"},
        )
        assert rej.status_code == 200
        assert rej.json()["status"] == "rejected"
        assert rej.json()["rejection_reason"] == "Over-privileged"

        # Propose + approve with TTL + on_behalf_of intersection
        t0 = datetime(2026, 8, 1, 12, 0, 0, tzinfo=UTC)
        r_agent = client.post(
            "/api/permissions/grants/propose",
            headers=proposer_headers,
            json={"subject": "rag-bot", "action": "read", "resource": "doc/payroll"},
        )
        agent_gid = r_agent.json()["grant_id"]
        app_agent = client.post(
            f"/api/permissions/grants/{agent_gid}/approve",
            headers=approver_headers,
            json={"effective_from": t0.isoformat(), "ttl_seconds": 1800},
        )
        assert app_agent.status_code == 200
        assert datetime.fromisoformat(app_agent.json()["effective_until"]) == t0 + timedelta(
            seconds=1800
        )

        r_user = client.post(
            "/api/permissions/grants/propose",
            headers=proposer_headers,
            json={"subject": "user:dana", "action": "read", "resource": "doc/payroll"},
        )
        app_user = client.post(
            f"/api/permissions/grants/{r_user.json()['grant_id']}/approve",
            headers=approver_headers,
            json={"effective_from": t0.isoformat()},
        )
        assert app_user.status_code == 200

        # Within TTL, on_behalf_of=dana -> allowed; on_behalf_of=eve -> denied
        t_mid = (t0 + timedelta(minutes=10)).isoformat()
        ok = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={
                "agent": "rag-bot",
                "action": "read",
                "resource": "doc/payroll",
                "on_behalf_of": "dana",
                "at": t_mid,
            },
        )
        assert ok.status_code == 200
        assert ok.json()["allowed"] is True
        assert ok.json()["on_behalf_of"] == "dana"

        denied = client.post(
            "/api/permissions/simulate",
            headers=approver_headers,
            json={
                "agent": "rag-bot",
                "action": "read",
                "resource": "doc/payroll",
                "on_behalf_of": "eve",
                "at": t_mid,
            },
        )
        assert denied.status_code == 200
        assert denied.json()["allowed"] is False


def test_auth_401_agent_403_not_found_404_and_invariant_422(oxigraph_tmp_path: Path) -> None:
    app = create_app(auth_adapter=HeaderDevAuthAdapter(allow_env_default=False))
    alice_headers = {"X-User-ID": "alice"}
    agent_headers = {"X-User-ID": "agent:self-approver"}

    with TestClient(app) as client:
        # 401 when unauthenticated
        assert client.get("/api/permissions/grants").status_code == 401
        assert (
            client.post(
                "/api/permissions/grants/propose",
                json={"subject": "bot", "action": "read", "resource": "table/x"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/permissions/simulate",
                json={"agent": "bot", "action": "read", "resource": "table/x"},
            ).status_code
            == 401
        )

        # Create a proposed grant by 'alice'
        r = client.post(
            "/api/permissions/grants/propose",
            headers=alice_headers,
            json={"subject": "bot", "action": "read", "resource": "table/orders"},
        )
        assert r.status_code == 201
        gid = r.json()["grant_id"]

        # 403 when agent:* tries to approve, edit-approve, reject, or revoke
        assert (
            client.post(f"/api/permissions/grants/{gid}/approve", headers=agent_headers).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/permissions/grants/{gid}/edit-approve",
                headers=agent_headers,
                json={"action": "read"},
            ).status_code
            == 403
        )
        assert (
            client.post(f"/api/permissions/grants/{gid}/reject", headers=agent_headers).status_code
            == 403
        )
        assert (
            client.post(f"/api/permissions/grants/{gid}/revoke", headers=agent_headers).status_code
            == 403
        )

        # 404 for unknown grant IDs
        assert (
            client.post(
                "/api/permissions/grants/does-not-exist/approve", headers=alice_headers
            ).status_code
            == 404
        )
        assert (
            client.get(
                "/api/permissions/grants/does-not-exist/history", headers=alice_headers
            ).status_code
            == 404
        )

        # 422 when PermissionInvariantViolation is triggered (separation-of-duties:
        # proposer 'alice' cannot self-approve or self-edit-approve her own grant)
        r_inv = client.post(
            f"/api/permissions/grants/{gid}/approve",
            headers=alice_headers,
            json={},
        )
        assert r_inv.status_code == 422
        assert "separation-of-duties" in r_inv.json()["detail"]

        r_edit_inv = client.post(
            f"/api/permissions/grants/{gid}/edit-approve",
            headers=alice_headers,
            json={"action": "write"},
        )
        assert r_edit_inv.status_code == 422
        assert "separation-of-duties" in r_edit_inv.json()["detail"]

        # Grant remains proposed after atomic rollback
        grants_after = client.get(
            "/api/permissions/grants", headers=alice_headers, params={"status": "proposed"}
        ).json()
        assert [g["grant_id"] for g in grants_after] == [gid]


def test_jwt_bearer_and_composite_auth_adapters(oxigraph_tmp_path: Path) -> None:
    secret = "super-secret-hs256-key-for-tests"
    jwt_adapter = JwtBearerAuthAdapter(
        secret,
        issuer="https://auth.example.com",
        audience="agent-rac-api",
    )
    app = create_app(auth_adapter=jwt_adapter)

    now = int(time.time())
    proposer_token = encode_hs256_jwt(
        {
            "sub": "jwt-alice",
            "roles": ["developer"],
            "iss": "https://auth.example.com",
            "aud": "agent-rac-api",
            "exp": now + 300,
        },
        secret,
    )
    approver_token = encode_hs256_jwt(
        {
            "sub": "jwt-bob",
            "roles": ["security_admin"],
            "iss": "https://auth.example.com",
            "aud": "agent-rac-api",
            "exp": now + 300,
        },
        secret,
    )
    expired_token = encode_hs256_jwt(
        {
            "sub": "jwt-alice",
            "iss": "https://auth.example.com",
            "aud": "agent-rac-api",
            "exp": now - 60,
        },
        secret,
    )
    bad_sig_token = encode_hs256_jwt(
        {
            "sub": "jwt-alice",
            "iss": "https://auth.example.com",
            "aud": "agent-rac-api",
            "exp": now + 300,
        },
        "wrong-secret",
    )
    agent_token = encode_hs256_jwt(
        {
            "sub": "agent:jwt-bot",
            "iss": "https://auth.example.com",
            "aud": "agent-rac-api",
            "exp": now + 300,
        },
        secret,
    )

    with TestClient(app) as client:
        # Missing Authorization header -> 401 (even if X-User-ID is sent)
        assert client.get("/api/permissions/grants", headers={"X-User-ID": "alice"}).status_code == 401

        # Expired JWT -> 401
        assert (
            client.get(
                "/api/permissions/grants",
                headers={"Authorization": f"Bearer {expired_token}"},
            ).status_code
            == 401
        )

        # Invalid signature -> 401
        assert (
            client.get(
                "/api/permissions/grants",
                headers={"Authorization": f"Bearer {bad_sig_token}"},
            ).status_code
            == 401
        )

        # Valid JWT -> 201 propose & 200 approve
        proposer_headers = {"Authorization": f"Bearer {proposer_token}"}
        approver_headers = {"Authorization": f"Bearer {approver_token}"}
        r = client.post(
            "/api/permissions/grants/propose",
            headers=proposer_headers,
            json={"subject": "jwt-worker", "action": "read", "resource": "api/orders"},
        )
        assert r.status_code == 201
        gid = r.json()["grant_id"]
        assert r.json()["proposed_by"] == "jwt-alice"

        # Agent JWT cannot approve -> 403
        assert (
            client.post(
                f"/api/permissions/grants/{gid}/approve",
                headers={"Authorization": f"Bearer {agent_token}"},
            ).status_code
            == 403
        )

        # Human JWT approves -> 200
        app_r = client.post(f"/api/permissions/grants/{gid}/approve", headers=approver_headers)
        assert app_r.status_code == 200
        assert app_r.json()["approved_by"] == "jwt-bob"

    # CompositeAuthAdapter: prefers Bearer JWT, falls back to dev header when no Bearer sent
    composite_app = create_app(
        auth_adapter=CompositeAuthAdapter(
            jwt_adapter=jwt_adapter,
            header_adapter=HeaderDevAuthAdapter(allow_env_default=False),
            allow_dev_header=True,
        )
    )
    with TestClient(composite_app) as client:
        # Bearer JWT works
        assert (
            client.get(
                "/api/permissions/grants",
                headers={"Authorization": f"Bearer {proposer_token}"},
            ).status_code
            == 200
        )
        # Dev header fallback works when no Bearer header
        assert (
            client.get("/api/permissions/grants", headers={"X-User-ID": "dev-alice"}).status_code
            == 200
        )
        # Invalid Bearer is NOT silently downgraded to dev header -> 401
        assert (
            client.get(
                "/api/permissions/grants",
                headers={
                    "Authorization": f"Bearer {bad_sig_token}",
                    "X-User-ID": "dev-alice",
                },
            ).status_code
            == 401
        )
