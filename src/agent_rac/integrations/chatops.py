"""ChatOps approval webhooks and interactive callback handlers for Slack & Microsoft Teams.

Provides:
- :class:`ChatOpsNotifier` protocol for pluggable ChatOps notification sinks
- :class:`SlackApprovalNotifier` (Slack Block Kit messages via Incoming Webhooks)
- :class:`TeamsApprovalNotifier` (Microsoft Teams Adaptive Cards v1.4 via Webhooks)
- :func:`verify_slack_signature` (Slack HMAC-SHA256 signature & replay protection)
- :func:`handle_slack_interaction` (interactive button callback -> PermissionGraph)
- :func:`handle_teams_action` (Adaptive Card Action.Submit callback -> PermissionGraph)
- :class:`NotificationDispatcher` (fault-tolerant multi-channel fan-out)
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import httpx

from ..exceptions import PermissionInvariantViolation
from ..grants import GrantNode, RiskLevel

if TYPE_CHECKING:
    from ..graph import PermissionGraph

logger = logging.getLogger(__name__)

_RISK_BADGES: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "CRITICAL",
    RiskLevel.HIGH: "HIGH",
    RiskLevel.MEDIUM: "MEDIUM",
    RiskLevel.LOW: "LOW",
}

_TEAMS_RISK_COLORS: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "Attention",
    RiskLevel.HIGH: "Attention",
    RiskLevel.MEDIUM: "Warning",
    RiskLevel.LOW: "Good",
}


@runtime_checkable
class ChatOpsNotifier(Protocol):
    """Protocol for ChatOps approval notification sinks."""

    def notify_proposal(self, grant: GrantNode) -> dict[str, Any]:
        """Deliver a grant proposal notification and return delivery metadata."""
        ...


def _dashboard_link(dashboard_url: str | None, grant_id: str) -> str | None:
    if not dashboard_url:
        return None
    cleaned = dashboard_url.strip().rstrip("/")
    if not cleaned:
        return None
    return f"{cleaned}/?grant_id={grant_id}"


def _risk_badge(risk_level: RiskLevel | str) -> str:
    if isinstance(risk_level, RiskLevel):
        return _RISK_BADGES[risk_level]
    return str(risk_level).upper()


class SlackApprovalNotifier:
    """Sends interactive Slack Block Kit approval cards via Incoming Webhooks."""

    def __init__(
        self,
        webhook_url: str,
        *,
        dashboard_url: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not webhook_url or not webhook_url.strip():
            msg = "webhook_url must not be empty"
            raise ValueError(msg)
        self.webhook_url = webhook_url.strip()
        self.dashboard_url = dashboard_url
        self.timeout = timeout
        self._client = client
        self._async_client = async_client

    def build_payload(
        self,
        grant: GrantNode,
        *,
        dashboard_url: str | None = None,
    ) -> dict[str, Any]:
        """Build a Slack Block Kit message payload for a proposed GrantNode."""
        badge = _risk_badge(grant.risk_level)
        eff_dashboard = dashboard_url if dashboard_url is not None else self.dashboard_url
        deep_link = _dashboard_link(eff_dashboard, grant.grant_id)

        evidence_text = f"`{grant.evidence}`" if grant.evidence else "_Not provided_"
        reasoning_text = grant.reasoning or "_Not provided_"

        action_elements: list[dict[str, Any]] = [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Approve (1h)", "emoji": True},
                "style": "primary",
                "action_id": "rac_approve_1h",
                "value": f"approve:{grant.grant_id}:3600",
            },
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Approve (Indefinite)", "emoji": True},
                "style": "primary",
                "action_id": "rac_approve_indefinite",
                "value": f"approve:{grant.grant_id}:indefinite",
            },
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Reject", "emoji": True},
                "style": "danger",
                "action_id": "rac_reject",
                "value": f"reject:{grant.grant_id}",
            },
        ]
        if deep_link is not None:
            action_elements.append(
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "View in Dashboard", "emoji": True},
                    "action_id": "rac_view_dashboard",
                    "url": deep_link,
                }
            )

        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"[{badge}] Permission Grant Proposal",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Agent:*\n`{grant.subject}`"},
                    {"type": "mrkdwn", "text": f"*Risk:*\n`{badge}`"},
                    {"type": "mrkdwn", "text": f"*Action:*\n`{grant.action}`"},
                    {"type": "mrkdwn", "text": f"*Resource:*\n`{grant.resource}`"},
                ],
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Evidence:*\n{evidence_text}"},
                    {"type": "mrkdwn", "text": f"*Reasoning:*\n{reasoning_text}"},
                ],
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Grant ID: `{grant.grant_id}` | Proposed by: `{grant.proposed_by}`",
                    }
                ],
            },
            {
                "type": "actions",
                "block_id": f"rac_grant_actions:{grant.grant_id}",
                "elements": action_elements,
            },
        ]

        fallback_text = (
            f"[{badge}] Permission proposal for {grant.subject}: "
            f"{grant.action} on {grant.resource}"
        )
        return {"text": fallback_text, "blocks": blocks}

    def notify_proposal(
        self,
        grant: GrantNode,
        *,
        dashboard_url: str | None = None,
        client: httpx.Client | None = None,
    ) -> dict[str, Any]:
        """POST a Slack Block Kit proposal message synchronously."""
        payload = self.build_payload(grant, dashboard_url=dashboard_url)
        active_client = client or self._client
        if active_client is not None:
            response = active_client.post(self.webhook_url, json=payload)
            response.raise_for_status()
        else:
            with httpx.Client(timeout=self.timeout) as temp_client:
                response = temp_client.post(self.webhook_url, json=payload)
                response.raise_for_status()
        return {
            "ok": True,
            "provider": "slack",
            "status_code": response.status_code,
            "grant_id": grant.grant_id,
            "payload": payload,
        }

    async def notify_proposal_async(
        self,
        grant: GrantNode,
        *,
        dashboard_url: str | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        """POST a Slack Block Kit proposal message asynchronously."""
        payload = self.build_payload(grant, dashboard_url=dashboard_url)
        active_client = client or self._async_client
        if active_client is not None:
            response = await active_client.post(self.webhook_url, json=payload)
            response.raise_for_status()
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as temp_client:
                response = await temp_client.post(self.webhook_url, json=payload)
                response.raise_for_status()
        return {
            "ok": True,
            "provider": "slack",
            "status_code": response.status_code,
            "grant_id": grant.grant_id,
            "payload": payload,
        }


class TeamsApprovalNotifier:
    """Sends Microsoft Teams Adaptive Card v1.4 approval messages via Webhooks."""

    def __init__(
        self,
        webhook_url: str,
        *,
        dashboard_url: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not webhook_url or not webhook_url.strip():
            msg = "webhook_url must not be empty"
            raise ValueError(msg)
        self.webhook_url = webhook_url.strip()
        self.dashboard_url = dashboard_url
        self.timeout = timeout
        self._client = client
        self._async_client = async_client

    def build_payload(
        self,
        grant: GrantNode,
        *,
        dashboard_url: str | None = None,
    ) -> dict[str, Any]:
        """Build a Microsoft Teams Adaptive Card v1.4 webhook payload."""
        badge = _risk_badge(grant.risk_level)
        color = (
            _TEAMS_RISK_COLORS.get(grant.risk_level, "Default")
            if isinstance(grant.risk_level, RiskLevel)
            else "Default"
        )
        eff_dashboard = dashboard_url if dashboard_url is not None else self.dashboard_url
        deep_link = _dashboard_link(eff_dashboard, grant.grant_id)

        facts = [
            {"title": "Agent", "value": grant.subject},
            {"title": "Action", "value": grant.action},
            {"title": "Resource", "value": grant.resource},
            {"title": "Risk", "value": badge},
            {"title": "Evidence", "value": grant.evidence or "Not provided"},
            {"title": "Reasoning", "value": grant.reasoning or "Not provided"},
            {"title": "Grant ID", "value": grant.grant_id},
        ]

        actions: list[dict[str, Any]] = [
            {
                "type": "Action.Submit",
                "title": "Approve (1h)",
                "style": "positive",
                "data": {
                    "action": "approve",
                    "grant_id": grant.grant_id,
                    "ttl_seconds": 3600,
                },
            },
            {
                "type": "Action.Submit",
                "title": "Approve (Indefinite)",
                "style": "positive",
                "data": {
                    "action": "approve",
                    "grant_id": grant.grant_id,
                    "ttl_seconds": None,
                },
            },
            {
                "type": "Action.Submit",
                "title": "Reject",
                "style": "destructive",
                "data": {
                    "action": "reject",
                    "grant_id": grant.grant_id,
                },
            },
        ]
        if deep_link is not None:
            actions.append(
                {
                    "type": "Action.OpenUrl",
                    "title": "View in Dashboard",
                    "url": deep_link,
                }
            )

        card: dict[str, Any] = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": [
                {
                    "type": "TextBlock",
                    "size": "Large",
                    "weight": "Bolder",
                    "color": color,
                    "text": f"[{badge}] Permission Grant Proposal",
                },
                {
                    "type": "FactSet",
                    "facts": facts,
                },
            ],
            "actions": actions,
        }

        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": card,
                }
            ],
        }

    def notify_proposal(
        self,
        grant: GrantNode,
        *,
        dashboard_url: str | None = None,
        client: httpx.Client | None = None,
    ) -> dict[str, Any]:
        """POST a Teams Adaptive Card proposal message synchronously."""
        payload = self.build_payload(grant, dashboard_url=dashboard_url)
        active_client = client or self._client
        if active_client is not None:
            response = active_client.post(self.webhook_url, json=payload)
            response.raise_for_status()
        else:
            with httpx.Client(timeout=self.timeout) as temp_client:
                response = temp_client.post(self.webhook_url, json=payload)
                response.raise_for_status()
        return {
            "ok": True,
            "provider": "teams",
            "status_code": response.status_code,
            "grant_id": grant.grant_id,
            "payload": payload,
        }

    async def notify_proposal_async(
        self,
        grant: GrantNode,
        *,
        dashboard_url: str | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        """POST a Teams Adaptive Card proposal message asynchronously."""
        payload = self.build_payload(grant, dashboard_url=dashboard_url)
        active_client = client or self._async_client
        if active_client is not None:
            response = await active_client.post(self.webhook_url, json=payload)
            response.raise_for_status()
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as temp_client:
                response = await temp_client.post(self.webhook_url, json=payload)
                response.raise_for_status()
        return {
            "ok": True,
            "provider": "teams",
            "status_code": response.status_code,
            "grant_id": grant.grant_id,
            "payload": payload,
        }


def verify_slack_signature(
    body: bytes,
    timestamp: str,
    signature: str,
    *,
    signing_secret: str,
    max_age_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Verify Slack's ``v0=HMAC-SHA256(signing_secret, f"v0:{timestamp}:{body}")`` signature.

    Rejects requests whose timestamp is older or newer than ``max_age_seconds``
    relative to ``now`` (replay protection) and uses constant-time comparison.
    """
    if not signing_secret or not timestamp or not signature:
        return False
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False

    current_ts = int(time.time()) if now is None else int(now)
    if abs(current_ts - ts_int) > max_age_seconds:
        return False

    basestring = b"v0:" + timestamp.encode("utf-8") + b":" + body
    digest = hmac.new(signing_secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    expected = f"v0={digest}"
    return hmac.compare_digest(expected, signature)


def _slack_error_blocks(
    title: str,
    message: str,
    *,
    grant_id: str | None = None,
    error_type: str = "Error",
) -> dict[str, Any]:
    detail = f"*Grant:* `{grant_id}`\n*Reason:* {message}" if grant_id else message
    return {
        "ok": False,
        "error": message,
        "error_type": error_type,
        "grant_id": grant_id,
        "response_type": "ephemeral",
        "replace_original": False,
        "text": f"{title}: {message}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": title, "emoji": True},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": detail},
            },
        ],
    }


def _extract_slack_approver(payload: dict[str, Any]) -> str | None:
    user = payload.get("user")
    if not isinstance(user, dict):
        return None
    raw = user.get("username") or user.get("name") or user.get("id")
    if not raw or not str(raw).strip():
        return None
    cleaned = str(raw).strip()
    return cleaned if cleaned.startswith("slack:") else f"slack:{cleaned}"


def handle_slack_interaction(
    payload: dict[str, Any],
    graph: PermissionGraph,
    *,
    raw_body: bytes | None = None,
    timestamp: str | None = None,
    signature: str | None = None,
    signing_secret: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Process a Slack interactive block_actions callback against *graph*.

    Verifies the Slack HMAC-SHA256 signature when ``signing_secret`` is provided,
    extracts the human approver (prefixed with ``slack:``), and executes
    ``approve_grant`` or ``reject_grant``. Catches ``PermissionInvariantViolation``
    and returns an informative Block Kit error payload.
    """
    if signing_secret is not None and (
        raw_body is None
        or timestamp is None
        or signature is None
        or not verify_slack_signature(
            raw_body,
            timestamp,
            signature,
            signing_secret=signing_secret,
            now=now,
        )
    ):
        return _slack_error_blocks(
            "Invalid Request Signature",
            "Slack request signature verification failed.",
            error_type="SignatureVerificationError",
        )

    approver_id = _extract_slack_approver(payload)
    if approver_id is None:
        return _slack_error_blocks(
            "Missing User Identity",
            "Slack interaction payload is missing user.username / user.id.",
            error_type="ValueError",
        )

    actions = payload.get("actions")
    if not isinstance(actions, list) or not actions:
        return _slack_error_blocks(
            "Missing Action",
            "Slack interaction payload contains no actions.",
            error_type="ValueError",
        )

    action_obj = actions[0] if isinstance(actions[0], dict) else {}
    raw_value = str(action_obj.get("value") or "").strip()
    parts = raw_value.split(":")
    if len(parts) < 2:
        return _slack_error_blocks(
            "Invalid Action Value",
            f"Unrecognized action value: {raw_value!r}",
            error_type="ValueError",
        )

    verb = parts[0].lower()
    grant_id = parts[1]

    try:
        if verb == "approve":
            ttl_raw = parts[2].lower() if len(parts) >= 3 else "indefinite"
            ttl_seconds: int | None = None if ttl_raw in ("", "indefinite") else int(ttl_raw)
            updated = graph.approve_grant(grant_id, approver_id, ttl_seconds=ttl_seconds)
            scope_desc = f"{ttl_seconds}s TTL" if ttl_seconds is not None else "indefinite"
            summary = f"Approved grant `{updated.grant_id}` ({scope_desc}) by `{approver_id}`."
            return {
                "ok": True,
                "action": "approved",
                "grant_id": updated.grant_id,
                "status": updated.status.value,
                "approver_id": approver_id,
                "effective_until": (
                    updated.effective_until.isoformat() if updated.effective_until else None
                ),
                "replace_original": True,
                "text": summary,
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": "Permission Grant Approved",
                            "emoji": True,
                        },
                    },
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": summary},
                    },
                ],
            }

        if verb == "reject":
            reason = str(payload.get("reason") or "Rejected via Slack")
            updated = graph.reject_grant(grant_id, approver_id, reason=reason)
            summary = f"Rejected grant `{updated.grant_id}` by `{approver_id}`."
            return {
                "ok": True,
                "action": "rejected",
                "grant_id": updated.grant_id,
                "status": updated.status.value,
                "approver_id": approver_id,
                "replace_original": True,
                "text": summary,
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": "Permission Grant Rejected",
                            "emoji": True,
                        },
                    },
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": summary},
                    },
                ],
            }

        return _slack_error_blocks(
            "Unsupported Action",
            f"Unsupported action verb: {verb!r}",
            grant_id=grant_id,
            error_type="ValueError",
        )
    except PermissionInvariantViolation as exc:
        return _slack_error_blocks(
            "Approval Blocked by Safety Invariant",
            str(exc),
            grant_id=grant_id,
            error_type="PermissionInvariantViolation",
        )
    except (LookupError, ValueError) as exc:
        return _slack_error_blocks(
            "Grant Action Failed",
            str(exc),
            grant_id=grant_id,
            error_type=type(exc).__name__,
        )


def _extract_teams_approver(payload: dict[str, Any]) -> str | None:
    raw: Any = None
    sender = payload.get("from")
    if isinstance(sender, dict):
        raw = sender.get("aadObjectId") or sender.get("id") or sender.get("name")
    if not raw:
        user = payload.get("user")
        if isinstance(user, dict):
            raw = user.get("id") or user.get("email") or user.get("username") or user.get("name")
    if not raw:
        raw = payload.get("user_id")
    if not raw or not str(raw).strip():
        return None
    cleaned = str(raw).strip()
    return cleaned if cleaned.startswith("teams:") else f"teams:{cleaned}"


def _teams_status_card(title: str, message: str, *, color: str = "Default") -> dict[str, Any]:
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "color": color,
                            "text": title,
                        },
                        {
                            "type": "TextBlock",
                            "wrap": True,
                            "text": message,
                        },
                    ],
                },
            }
        ],
    }


def handle_teams_action(
    payload: dict[str, Any],
    graph: PermissionGraph,
) -> dict[str, Any]:
    """Process a Microsoft Teams Adaptive Card ``Action.Submit`` callback against *graph*."""
    approver_id = _extract_teams_approver(payload)
    if approver_id is None:
        return {
            "ok": False,
            "error": "Teams action payload is missing user identity.",
            "error_type": "ValueError",
            "card": _teams_status_card(
                "Missing User Identity",
                "Teams action payload is missing user identity.",
                color="Attention",
            ),
        }

    action_data = payload.get("value")
    if not isinstance(action_data, dict):
        action_data = payload.get("data")
    if not isinstance(action_data, dict):
        action_data = payload

    verb = str(action_data.get("action") or "").strip().lower()
    grant_id = str(action_data.get("grant_id") or "").strip()
    if not verb or not grant_id:
        return {
            "ok": False,
            "error": "Teams action payload must include 'action' and 'grant_id'.",
            "error_type": "ValueError",
            "card": _teams_status_card(
                "Invalid Action Payload",
                "Teams action payload must include 'action' and 'grant_id'.",
                color="Attention",
            ),
        }

    try:
        if verb == "approve":
            ttl_raw = action_data.get("ttl_seconds")
            ttl_seconds: int | None = int(ttl_raw) if ttl_raw is not None else None
            updated = graph.approve_grant(grant_id, approver_id, ttl_seconds=ttl_seconds)
            scope_desc = f"{ttl_seconds}s TTL" if ttl_seconds is not None else "indefinite"
            summary = f"Approved grant {updated.grant_id} ({scope_desc}) by {approver_id}."
            return {
                "ok": True,
                "action": "approved",
                "grant_id": updated.grant_id,
                "status": updated.status.value,
                "approver_id": approver_id,
                "effective_until": (
                    updated.effective_until.isoformat() if updated.effective_until else None
                ),
                "card": _teams_status_card("Permission Grant Approved", summary, color="Good"),
            }

        if verb == "reject":
            reason = str(action_data.get("reason") or "Rejected via Microsoft Teams")
            updated = graph.reject_grant(grant_id, approver_id, reason=reason)
            summary = f"Rejected grant {updated.grant_id} by {approver_id}."
            return {
                "ok": True,
                "action": "rejected",
                "grant_id": updated.grant_id,
                "status": updated.status.value,
                "approver_id": approver_id,
                "card": _teams_status_card("Permission Grant Rejected", summary, color="Warning"),
            }

        return {
            "ok": False,
            "error": f"Unsupported action: {verb!r}",
            "error_type": "ValueError",
            "grant_id": grant_id,
            "card": _teams_status_card(
                "Unsupported Action",
                f"Unsupported action: {verb!r}",
                color="Attention",
            ),
        }
    except PermissionInvariantViolation as exc:
        return {
            "ok": False,
            "error": str(exc),
            "error_type": "PermissionInvariantViolation",
            "grant_id": grant_id,
            "card": _teams_status_card(
                "Approval Blocked by Safety Invariant",
                str(exc),
                color="Attention",
            ),
        }
    except (LookupError, ValueError) as exc:
        return {
            "ok": False,
            "error": str(exc),
            "error_type": type(exc).__name__,
            "grant_id": grant_id,
            "card": _teams_status_card(
                "Grant Action Failed",
                str(exc),
                color="Attention",
            ),
        }


class NotificationDispatcher:
    """Dispatches grant proposal notifications across multiple ChatOpsNotifiers."""

    def __init__(self, notifiers: Sequence[ChatOpsNotifier] | None = None) -> None:
        self._notifiers: list[ChatOpsNotifier] = list(notifiers or [])

    @property
    def notifiers(self) -> list[ChatOpsNotifier]:
        """Return a shallow copy of registered notifiers."""
        return list(self._notifiers)

    def add_notifier(self, notifier: ChatOpsNotifier) -> None:
        """Register an additional ChatOpsNotifier."""
        self._notifiers.append(notifier)

    def notify_proposal(self, grant: GrantNode) -> list[dict[str, Any]]:
        """Fan out *grant* to all registered notifiers, capturing any delivery errors."""
        results: list[dict[str, Any]] = []
        for notifier in self._notifiers:
            try:
                res = notifier.notify_proposal(grant)
                results.append(
                    {
                        "ok": True,
                        "notifier": type(notifier).__name__,
                        "result": res,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "ChatOps notifier %s failed for grant %s: %s",
                    type(notifier).__name__,
                    grant.grant_id,
                    exc,
                )
                results.append(
                    {
                        "ok": False,
                        "notifier": type(notifier).__name__,
                        "error": str(exc),
                    }
                )
        return results

    async def notify_proposal_async(self, grant: GrantNode) -> list[dict[str, Any]]:
        """Asynchronously fan out *grant* to all registered notifiers, capturing errors."""
        results: list[dict[str, Any]] = []
        for notifier in self._notifiers:
            try:
                async_fn = getattr(notifier, "notify_proposal_async", None)
                if callable(async_fn):
                    res = await async_fn(grant)
                else:
                    res = notifier.notify_proposal(grant)
                results.append(
                    {
                        "ok": True,
                        "notifier": type(notifier).__name__,
                        "result": res,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "ChatOps notifier %s failed for grant %s: %s",
                    type(notifier).__name__,
                    grant.grant_id,
                    exc,
                )
                results.append(
                    {
                        "ok": False,
                        "notifier": type(notifier).__name__,
                        "error": str(exc),
                    }
                )
        return results
