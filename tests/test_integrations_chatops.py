"""Unit tests for INT-02: ChatOps Approval Webhooks (Slack & Microsoft Teams)."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx

from agent_rac.grants import GrantStatus, RiskLevel
from agent_rac.graph import PermissionGraph
from agent_rac.integrations.chatops import (
    ChatOpsNotifier,
    NotificationDispatcher,
    SlackApprovalNotifier,
    TeamsApprovalNotifier,
    handle_slack_interaction,
    handle_teams_action,
    verify_slack_signature,
)


def _sign_slack(body: bytes, timestamp: str, secret: str) -> str:
    basestring = b"v0:" + timestamp.encode("utf-8") + b":" + body
    digest = hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    return f"v0={digest}"


# ── Slack Block Kit & Webhook POST ──────────────────────────────────────────


def test_slack_build_payload_and_webhook_post(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    grant = pg.propose_grant(
        "triage-bot",
        "write",
        "table/orders",
        proposed_by="scanner",
        risk_level=RiskLevel.HIGH,
        evidence="src/triage.py:42",
        reasoning="Needs to update order status after triage",
    )

    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "url": str(request.url),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(200, text="ok")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    notifier = SlackApprovalNotifier(
        "https://hooks.slack.com/services/T000/B000/XXXX",
        dashboard_url="https://rac.example.com/",
        client=client,
    )
    assert isinstance(notifier, ChatOpsNotifier)

    result = notifier.notify_proposal(grant)
    assert result["ok"] is True
    assert result["provider"] == "slack"
    assert result["status_code"] == 200
    assert result["grant_id"] == grant.grant_id

    assert len(captured) == 1
    assert captured[0]["url"] == "https://hooks.slack.com/services/T000/B000/XXXX"
    payload = captured[0]["body"]

    blocks = payload["blocks"]
    block_types = [b["type"] for b in blocks]
    assert "header" in block_types
    assert "section" in block_types
    assert "actions" in block_types

    serialized = json.dumps(payload)
    assert "agent:triage-bot" in serialized
    assert "write" in serialized
    assert "table/orders" in serialized
    assert "HIGH" in serialized
    assert "src/triage.py:42" in serialized
    assert "Needs to update order status after triage" in serialized

    actions_block = next(b for b in blocks if b["type"] == "actions")
    elements_by_id = {el["action_id"]: el for el in actions_block["elements"]}

    assert elements_by_id["rac_approve_1h"]["value"] == f"approve:{grant.grant_id}:3600"
    assert (
        elements_by_id["rac_approve_indefinite"]["value"]
        == f"approve:{grant.grant_id}:indefinite"
    )
    assert elements_by_id["rac_reject"]["value"] == f"reject:{grant.grant_id}"
    assert (
        elements_by_id["rac_view_dashboard"]["url"]
        == f"https://rac.example.com/?grant_id={grant.grant_id}"
    )

    # Without dashboard_url, no deep-link button is emitted
    no_dash = notifier.build_payload(grant, dashboard_url="")
    no_dash_actions = next(b for b in no_dash["blocks"] if b["type"] == "actions")
    assert all(el["action_id"] != "rac_view_dashboard" for el in no_dash_actions["elements"])


async def test_slack_notify_proposal_async(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    grant = pg.propose_grant(
        "async-bot",
        "read",
        "table/metrics",
        proposed_by="scanner",
        risk_level=RiskLevel.LOW,
    )

    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, text="ok")

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    notifier = SlackApprovalNotifier(
        "https://hooks.slack.com/services/T000/B000/ASYNC",
        async_client=async_client,
    )
    res = await notifier.notify_proposal_async(grant)
    await async_client.aclose()

    assert res["ok"] is True
    assert seen_urls == ["https://hooks.slack.com/services/T000/B000/ASYNC"]


# ── Teams Adaptive Card & Webhook POST ──────────────────────────────────────


def test_teams_build_payload_and_webhook_post(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    grant = pg.propose_grant(
        "deploy-bot",
        "delete",
        "infra/staging-cluster",
        proposed_by="scanner",
        risk_level=RiskLevel.CRITICAL,
        evidence="deploy/cleanup.py:88",
        reasoning="Tears down ephemeral staging cluster",
    )

    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "url": str(request.url),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(200, text="1")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    notifier = TeamsApprovalNotifier(
        "https://outlook.office.com/webhook/test-channel",
        dashboard_url="https://rac.example.com",
        client=client,
    )
    assert isinstance(notifier, ChatOpsNotifier)

    result = notifier.notify_proposal(grant)
    assert result["ok"] is True
    assert result["provider"] == "teams"
    assert result["status_code"] == 200

    assert len(captured) == 1
    payload = captured[0]["body"]
    assert payload["type"] == "message"
    assert len(payload["attachments"]) == 1

    attachment = payload["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard"
    assert card["version"] == "1.4"

    fact_set = next(b for b in card["body"] if b["type"] == "FactSet")
    facts = {f["title"]: f["value"] for f in fact_set["facts"]}
    assert facts["Agent"] == "agent:deploy-bot"
    assert facts["Action"] == "delete"
    assert facts["Resource"] == "infra/staging-cluster"
    assert facts["Risk"] == "CRITICAL"
    assert facts["Evidence"] == "deploy/cleanup.py:88"
    assert facts["Reasoning"] == "Tears down ephemeral staging cluster"

    actions = card["actions"]
    submit_actions = [a for a in actions if a["type"] == "Action.Submit"]
    open_actions = [a for a in actions if a["type"] == "Action.OpenUrl"]
    assert len(submit_actions) == 3
    assert len(open_actions) == 1

    by_title = {a["title"]: a for a in actions}
    assert by_title["Approve (1h)"]["data"] == {
        "action": "approve",
        "grant_id": grant.grant_id,
        "ttl_seconds": 3600,
    }
    assert by_title["Approve (Indefinite)"]["data"] == {
        "action": "approve",
        "grant_id": grant.grant_id,
        "ttl_seconds": None,
    }
    assert by_title["Reject"]["data"] == {
        "action": "reject",
        "grant_id": grant.grant_id,
    }
    assert (
        by_title["View in Dashboard"]["url"]
        == f"https://rac.example.com/?grant_id={grant.grant_id}"
    )


async def test_teams_notify_proposal_async(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    grant = pg.propose_grant("ops-bot", "execute", "script/check.sh", proposed_by="scanner")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(202, text="accepted")

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    notifier = TeamsApprovalNotifier(
        "https://outlook.office.com/webhook/async-channel",
        async_client=async_client,
    )
    res = await notifier.notify_proposal_async(grant)
    await async_client.aclose()

    assert res["ok"] is True
    assert res["status_code"] == 202


# ── Slack HMAC-SHA256 Signature Verification ────────────────────────────────


def test_verify_slack_signature_valid_invalid_and_replay() -> None:
    secret = "test_slack_signing_secret_123"
    body = b"payload=%7B%22type%22%3A%22block_actions%22%7D"
    now = 1_700_000_500
    ts = str(now - 30)
    valid_sig = _sign_slack(body, ts, secret)

    # Valid signature within replay window
    assert (
        verify_slack_signature(body, ts, valid_sig, signing_secret=secret, now=now)
        is True
    )

    # Tampered signature
    assert (
        verify_slack_signature(body, ts, "v0=deadbeef", signing_secret=secret, now=now)
        is False
    )

    # Wrong signing secret
    assert (
        verify_slack_signature(body, ts, valid_sig, signing_secret="wrong", now=now)
        is False
    )

    # Expired replay timestamp (> 300s old)
    stale_ts = str(now - 301)
    stale_sig = _sign_slack(body, stale_ts, secret)
    assert (
        verify_slack_signature(body, stale_ts, stale_sig, signing_secret=secret, now=now)
        is False
    )

    # Future timestamp outside replay window
    future_ts = str(now + 305)
    future_sig = _sign_slack(body, future_ts, secret)
    assert (
        verify_slack_signature(body, future_ts, future_sig, signing_secret=secret, now=now)
        is False
    )

    # Non-numeric timestamp
    assert (
        verify_slack_signature(body, "not-a-timestamp", valid_sig, signing_secret=secret, now=now)
        is False
    )


# ── End-to-End Slack Interaction Handler ────────────────────────────────────


def test_handle_slack_interaction_approve_1h_and_indefinite(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g1 = pg.propose_grant("triage-bot", "read", "table/orders", proposed_by="scanner")
    g2 = pg.propose_grant("billing-bot", "write", "table/invoices", proposed_by="scanner")

    secret = "slack_secret_xyz"
    now = 1_700_000_000
    ts = str(now)

    # 1. Approve with 1h TTL + signature verification
    payload_1h = {
        "type": "block_actions",
        "user": {"id": "U01ALICE", "username": "alice"},
        "actions": [
            {"action_id": "rac_approve_1h", "value": f"approve:{g1.grant_id}:3600"}
        ],
    }
    raw_body = json.dumps(payload_1h).encode("utf-8")
    sig = _sign_slack(raw_body, ts, secret)

    res_1h = handle_slack_interaction(
        payload_1h,
        pg,
        raw_body=raw_body,
        timestamp=ts,
        signature=sig,
        signing_secret=secret,
        now=now,
    )
    assert res_1h["ok"] is True
    assert res_1h["action"] == "approved"
    assert res_1h["approver_id"] == "slack:alice"
    assert res_1h["status"] == GrantStatus.APPROVED.value

    updated_g1 = pg.get_grant(g1.grant_id)
    assert updated_g1 is not None
    assert updated_g1.status == GrantStatus.APPROVED
    assert updated_g1.approved_by == "slack:alice"
    assert updated_g1.effective_from is not None
    assert updated_g1.effective_until == updated_g1.effective_from + timedelta(seconds=3600)
    assert pg.can_act("triage-bot", "read", "table/orders") is True

    # 2. Approve indefinitely (fallback to user.id when username absent)
    payload_indef = {
        "type": "block_actions",
        "user": {"id": "U02BOB"},
        "actions": [
            {
                "action_id": "rac_approve_indefinite",
                "value": f"approve:{g2.grant_id}:indefinite",
            }
        ],
    }
    res_indef = handle_slack_interaction(payload_indef, pg)
    assert res_indef["ok"] is True
    assert res_indef["approver_id"] == "slack:U02BOB"
    assert res_indef["effective_until"] is None

    updated_g2 = pg.get_grant(g2.grant_id)
    assert updated_g2 is not None
    assert updated_g2.status == GrantStatus.APPROVED
    assert updated_g2.effective_until is None
    assert pg.can_act("billing-bot", "write", "table/invoices") is True


def test_handle_slack_interaction_reject_and_bad_signature(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = pg.propose_grant("risk-bot", "delete", "table/users", proposed_by="scanner")

    payload = {
        "type": "block_actions",
        "user": {"id": "U03CAROL", "username": "carol"},
        "actions": [{"action_id": "rac_reject", "value": f"reject:{g.grant_id}"}],
    }
    raw_body = json.dumps(payload).encode("utf-8")

    # Invalid signature must be blocked and leave grant untouched
    bad_res = handle_slack_interaction(
        payload,
        pg,
        raw_body=raw_body,
        timestamp="1700000000",
        signature="v0=invalid",
        signing_secret="secret",
        now=1700000000,
    )
    assert bad_res["ok"] is False
    assert bad_res["error_type"] == "SignatureVerificationError"
    still_proposed = pg.get_grant(g.grant_id)
    assert still_proposed is not None
    assert still_proposed.status == GrantStatus.PROPOSED

    # Valid rejection
    res = handle_slack_interaction(payload, pg)
    assert res["ok"] is True
    assert res["action"] == "rejected"
    assert res["approver_id"] == "slack:carol"

    rejected = pg.get_grant(g.grant_id)
    assert rejected is not None
    assert rejected.status == GrantStatus.REJECTED
    assert rejected.rejected_by == "slack:carol"
    assert pg.can_act("risk-bot", "delete", "table/users") is False


def test_handle_slack_interaction_invariant_violation_graceful(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    # Self-escalation: agent writing to permissions/ violates NO_SELF_ESCALATION_QUERY
    g = pg.propose_grant(
        "rogue-bot",
        "write",
        "permissions/roles",
        proposed_by="scanner",
        risk_level=RiskLevel.CRITICAL,
    )
    payload = {
        "type": "block_actions",
        "user": {"id": "U01ALICE", "username": "alice"},
        "actions": [
            {"action_id": "rac_approve_1h", "value": f"approve:{g.grant_id}:3600"}
        ],
    }

    res = handle_slack_interaction(payload, pg)
    assert res["ok"] is False
    assert res["error_type"] == "PermissionInvariantViolation"
    assert res["grant_id"] == g.grant_id
    assert "blocks" in res
    assert any("Safety Invariant" in json.dumps(b) for b in res["blocks"])

    # Grant must remain proposed (rolled back atomically)
    unchanged = pg.get_grant(g.grant_id)
    assert unchanged is not None
    assert unchanged.status == GrantStatus.PROPOSED
    assert pg.can_act("rogue-bot", "write", "permissions/roles") is False


# ── End-to-End Teams Action Handler ─────────────────────────────────────────


def test_handle_teams_action_approve_and_reject(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g_approve = pg.propose_grant("ops-bot", "execute", "infra/restart.sh", proposed_by="scanner")
    g_reject = pg.propose_grant("risk-bot", "delete", "table/payments", proposed_by="scanner")

    # Approve via Teams Bot Framework style payload
    approve_payload = {
        "from": {"id": "29:1teamsUserAlice", "aadObjectId": "aad-alice-001", "name": "Alice"},
        "value": {
            "action": "approve",
            "grant_id": g_approve.grant_id,
            "ttl_seconds": 3600,
        },
    }
    res_approve = handle_teams_action(approve_payload, pg)
    assert res_approve["ok"] is True
    assert res_approve["action"] == "approved"
    assert res_approve["approver_id"] == "teams:aad-alice-001"
    assert res_approve["status"] == GrantStatus.APPROVED.value
    assert res_approve["card"]["type"] == "message"
    assert pg.can_act("ops-bot", "execute", "infra/restart.sh") is True

    # Reject via Teams
    reject_payload = {
        "from": {"id": "teams-bob"},
        "value": {
            "action": "reject",
            "grant_id": g_reject.grant_id,
            "reason": "Too risky for production",
        },
    }
    res_reject = handle_teams_action(reject_payload, pg)
    assert res_reject["ok"] is True
    assert res_reject["action"] == "rejected"
    assert res_reject["approver_id"] == "teams:teams-bob"
    assert res_reject["status"] == GrantStatus.REJECTED.value

    rejected = pg.get_grant(g_reject.grant_id)
    assert rejected is not None
    assert rejected.status == GrantStatus.REJECTED
    assert rejected.rejected_by == "teams:teams-bob"
    assert rejected.rejection_reason == "Too risky for production"
    assert pg.can_act("risk-bot", "delete", "table/payments") is False


# ── NotificationDispatcher Fan-Out ──────────────────────────────────────────


def test_notification_dispatcher_fan_out_and_error_isolation(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    grant = pg.propose_grant(
        "support-bot",
        "read",
        "table/tickets",
        proposed_by="scanner",
        risk_level=RiskLevel.MEDIUM,
        evidence="src/support.py:19",
    )

    delivered: list[str] = []

    def slack_handler(request: httpx.Request) -> httpx.Response:
        delivered.append("slack")
        return httpx.Response(200, text="ok")

    def teams_handler(request: httpx.Request) -> httpx.Response:
        delivered.append("teams")
        return httpx.Response(200, text="1")

    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="internal error")

    slack_notifier = SlackApprovalNotifier(
        "https://hooks.slack.com/services/T000/B000/FANOUT",
        client=httpx.Client(transport=httpx.MockTransport(slack_handler)),
    )
    teams_notifier = TeamsApprovalNotifier(
        "https://outlook.office.com/webhook/fanout",
        client=httpx.Client(transport=httpx.MockTransport(teams_handler)),
    )
    broken_notifier = SlackApprovalNotifier(
        "https://hooks.slack.com/services/T000/B000/BROKEN",
        client=httpx.Client(transport=httpx.MockTransport(failing_handler)),
    )

    dispatcher = NotificationDispatcher([slack_notifier, broken_notifier, teams_notifier])
    results = dispatcher.notify_proposal(grant)

    assert delivered == ["slack", "teams"]
    assert len(results) == 3
    assert results[0]["ok"] is True
    assert results[0]["notifier"] == "SlackApprovalNotifier"
    assert results[1]["ok"] is False
    assert "500" in results[1]["error"]
    assert results[2]["ok"] is True
    assert results[2]["notifier"] == "TeamsApprovalNotifier"
