"""Remote Control Plane client for Agent RAC Cloud (managed SaaS).

Provides ``RemotePermissionClient`` — a drop-in enforcement backend for
``RacGuard`` and ``McpPolicyProxy`` that evaluates permissions against a
Managed Control Plane HTTP API instead of accessing Oxigraph directly.

Key properties:
- **Live API by default:** ``POST /v1/check`` with scoped per-agent Bearer token.
- **Hold-and-wait ``Review`` mode:** When the control plane responds with
  ``202 Accepted`` (``pending_approval``), waits via SSE / long-poll up to
  ``approval_wait_seconds`` for a human decision from the Web UI or Slack.
- **Optional short-TTL signed snapshot cache:** Fetches
  ``GET /v1/agents/{agent_id}/snapshot`` and verifies its **FIPS 204 ML-DSA**
  (or Ed25519) signature and monotonic revocation sequence against trusted
  tenant public keys. Fail-closed on miss, expiry, signature mismatch, or
  revocation rollback. ``Review`` grants, ``run_id`` workflow checks, and
  parameterized calls always evaluate live.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from httpx_sse import EventSource

from .decision_log import (
    CAND_MATCHED,
    CandidateOutcome,
    DecisionRecord,
    new_decision_id,
)
from .signing import (
    ApproverPublicKey,
    SignedPolicySnapshot,
    parse_trusted_public_keys,
)
from .vocabulary import action_satisfies

logger = logging.getLogger(__name__)

ENV_API_URL = "AGENT_RAC_API_URL"
ENV_API_KEY = "AGENT_RAC_API_KEY"
ENV_TENANT_ID = "AGENT_RAC_TENANT_ID"
ENV_SNAPSHOT_TTL = "AGENT_RAC_SNAPSHOT_TTL_SECONDS"
ENV_APPROVAL_WAIT = "AGENT_RAC_APPROVAL_WAIT_SECONDS"


class RemoteControlPlaneError(RuntimeError):
    """Raised on unrecoverable control-plane pairing or management errors."""


class RemotePermissionClient:
    """HTTP/SSE client for the Agent RAC Managed Control Plane API."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        api_key: str | None = None,
        tenant_id: str | None = None,
        trusted_approver_keys: Any = None,
        cache_ttl_seconds: int | None = None,
        approval_wait_seconds: float | None = None,
        request_timeout_seconds: float = 10.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        resolved_url = (api_url or os.getenv(ENV_API_URL) or "").strip().rstrip("/")
        if not resolved_url:
            msg = (
                "RemotePermissionClient requires api_url or "
                f"{ENV_API_URL} environment variable"
            )
            raise ValueError(msg)
        resolved_key = (api_key or os.getenv(ENV_API_KEY) or "").strip()
        if not resolved_key:
            msg = (
                "RemotePermissionClient requires api_key or "
                f"{ENV_API_KEY} environment variable"
            )
            raise ValueError(msg)

        self._api_url = resolved_url
        self._api_key = resolved_key
        self._tenant_id = (tenant_id or os.getenv(ENV_TENANT_ID) or "").strip() or None
        self._trusted_keys: dict[str, ApproverPublicKey] = parse_trusted_public_keys(
            trusted_approver_keys
        )

        if cache_ttl_seconds is None:
            raw_ttl = (os.getenv(ENV_SNAPSHOT_TTL) or "").strip()
            cache_ttl_seconds = int(raw_ttl) if raw_ttl else 0
        self._cache_ttl_seconds = max(0, int(cache_ttl_seconds))

        if approval_wait_seconds is None:
            raw_wait = (os.getenv(ENV_APPROVAL_WAIT) or "").strip()
            approval_wait_seconds = float(raw_wait) if raw_wait else 90.0
        self._approval_wait_seconds = max(0.0, float(approval_wait_seconds))
        self._request_timeout = float(request_timeout_seconds)

        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=self._api_url,
            timeout=self._request_timeout,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Accept": "application/json",
                "User-Agent": "agent-rac-remote-client/1",
            },
        )
        self._lock = threading.Lock()
        self._snapshots: dict[str, SignedPolicySnapshot] = {}
        self._revocation_watermarks: dict[str, int] = {}

    @property
    def api_url(self) -> str:
        return self._api_url

    @property
    def tenant_id(self) -> str | None:
        return self._tenant_id

    @property
    def trusted_keys(self) -> dict[str, ApproverPublicKey]:
        return dict(self._trusted_keys)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _auth_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
        }

    def fetch_public_keys(self) -> dict[str, ApproverPublicKey]:
        """Fetch the tenant's active FIPS 204 / Ed25519 public keys from ``GET /v1/keys/public``."""
        resp = self._client.get("/v1/keys/public", headers=self._auth_headers())
        resp.raise_for_status()
        body = resp.json()
        pems: list[str] = []
        if isinstance(body, dict):
            raw_keys = body.get("keys") or body.get("public_keys") or []
            for entry in raw_keys:
                if isinstance(entry, str):
                    pems.append(entry)
                elif isinstance(entry, dict) and entry.get("public_key_pem"):
                    pems.append(str(entry["public_key_pem"]))
            if not pems and body.get("public_key_pem"):
                pems.append(str(body["public_key_pem"]))
        parsed = parse_trusted_public_keys(pems)
        with self._lock:
            self._trusted_keys.update(parsed)
        return parsed

    def refresh_snapshot(
        self,
        agent_id: str,
        *,
        now: datetime | None = None,
    ) -> SignedPolicySnapshot | None:
        """Fetch, cryptographically verify, and cache a short-TTL ``SignedPolicySnapshot``."""
        if not self._trusted_keys:
            try:
                self.fetch_public_keys()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to fetch tenant public keys: %s", exc)
                return None
        if not self._trusted_keys:
            return None

        try:
            resp = self._client.get(
                f"/v1/agents/{agent_id}/snapshot",
                headers=self._auth_headers(),
            )
            resp.raise_for_status()
            snap = SignedPolicySnapshot.model_validate(resp.json())
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to fetch policy snapshot for %s: %s", agent_id, exc)
            return None

        with self._lock:
            min_seq = self._revocation_watermarks.get(snap.store_id, 0)
            ok = snap.verify(
                self._trusted_keys,
                expected_tenant_id=self._tenant_id,
                expected_agent_id=agent_id,
                min_revocation_sequence=min_seq,
                now=now,
            )
            if not ok:
                logger.error(
                    "Snapshot verification failed (failing closed) for agent=%s", agent_id
                )
                return None
            if snap.revocation_list is not None:
                self._revocation_watermarks[snap.store_id] = max(
                    min_seq, snap.revocation_list.sequence
                )
            self._snapshots[agent_id] = snap
            return snap

    def _try_snapshot_allow(
        self,
        agent_id: str,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        run_id: str | None = None,
        params: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> DecisionRecord | None:
        """Attempt fast local evaluation against a verified, unexpired snapshot.

        Returns a ``DecisionRecord(decision='allow')`` ONLY when a verified
        unexpired standing grant with no step/parameter conditions matches.
        Returns ``None`` on any miss, expiry, Review grant, or stateful check so
        the caller falls through to the live API.
        """
        if self._cache_ttl_seconds <= 0:
            return None
        # Stateful workflow deps, parameter ABAC, and delegated checks always go live.
        if run_id is not None or params is not None or on_behalf_of is not None:
            return None

        # A question about another point in time is not for the cache, and expiry is always
        # checked against the real clock.
        ts = datetime.now(UTC)
        if now is not None:
            asked = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
            if abs((asked - ts).total_seconds()) > 5:
                return None
        with self._lock:
            snap = self._snapshots.get(agent_id)
            min_seq = self._revocation_watermarks.get(snap.store_id, 0) if snap else 0

        if snap is None or not snap.verify(
            self._trusted_keys,
            expected_tenant_id=self._tenant_id,
            expected_agent_id=agent_id,
            min_revocation_sequence=min_seq,
            now=ts,
        ):
            snap = self.refresh_snapshot(agent_id, now=ts)
            if snap is None:
                return None

        revoked = snap.revocation_list.revoked_grants if snap.revocation_list else {}
        req_resource = resource.strip().rstrip("/")

        # A Review grant that covers the resource wins over any standing grant: go live.
        for g in snap.grants:
            if g.get("execution_mode") == "standing" or str(g.get("grant_id") or "") in revoked:
                continue
            if not action_satisfies(str(g.get("action") or ""), action):
                continue
            base = str(g.get("resource") or "").strip().removesuffix("*").rstrip("/").casefold()
            req = req_resource.casefold()
            if not base or req == base or req.startswith(base + "/"):
                return None

        for g in snap.grants:
            gid = str(g.get("grant_id") or "")
            if not gid or gid in revoked:
                continue
            if g.get("status", "approved") != "approved":
                continue
            # Review grants, step conditions, or param constraints MUST evaluate live.
            if g.get("execution_mode") != "standing":
                continue
            if g.get("step_conditions") or g.get("param_constraints"):
                continue
            grant_res = str(g.get("resource") or "").strip().rstrip("/")
            if grant_res != req_resource:
                continue
            grant_act = str(g.get("action") or "")
            if not action_satisfies(grant_act, action):
                continue
            return DecisionRecord(
                decision_id=new_decision_id(),
                timestamp=ts,
                evaluated_at=ts,
                agent_id=agent_id,
                action=action,
                resource=req_resource,
                decision="allow",
                decided_by="agent",
                matched_grants=[gid],
                candidates=[
                    CandidateOutcome(
                        grant_id=gid,
                        grant_resource=grant_res,
                        code=CAND_MATCHED,
                        execution_mode="standing",
                    )
                ],
                policy={"source": "signed_snapshot_cache", "key_id": snap.key_id},
            )
        return None

    def _wait_for_approval(
        self,
        *,
        approval_id: str,
        stream_url: str,
        agent_id: str,
        action: str,
        resource: str,
        on_behalf_of: str | None,
    ) -> DecisionRecord:
        """Hold-and-wait on ``GET /v1/approvals/{id}/wait`` (SSE or JSON long-poll)."""
        try:
            with self._client.stream(
                "GET",
                stream_url,
                headers={
                    **self._auth_headers(),
                    "Accept": "text/event-stream, application/json",
                },
                timeout=self._approval_wait_seconds,
            ) as resp:
                resp.raise_for_status()
                ctype = (resp.headers.get("content-type") or "").lower()
                if "application/json" in ctype:
                    body = json.loads(resp.read().decode("utf-8"))
                    return self._parse_decision_payload(
                        body,
                        agent_id=agent_id,
                        action=action,
                        resource=resource,
                        on_behalf_of=on_behalf_of,
                    )
                for sse in EventSource(resp).iter_sse():
                    raw = (sse.data or "").strip()
                    if not raw:
                        continue
                    event = json.loads(raw)
                    status = str(event.get("status") or event.get("decision") or "").lower()
                    if status in {"allow", "approved", "approve_once", "approve_auto"}:
                        return self._parse_decision_payload(
                            {**event, "decision": "allow"},
                            agent_id=agent_id,
                            action=action,
                            resource=resource,
                            on_behalf_of=on_behalf_of,
                        )
                    if status in {"deny", "denied", "rejected", "timeout", "expired"}:
                        return self._parse_decision_payload(
                            {
                                **event,
                                "decision": "deny",
                                "rule": event.get("rule") or f"APPROVAL_{status.upper()}",
                            },
                            agent_id=agent_id,
                            action=action,
                            resource=resource,
                            on_behalf_of=on_behalf_of,
                        )
        except httpx.TimeoutException:
            return DecisionRecord(
                agent_id=agent_id,
                on_behalf_of=on_behalf_of,
                action=action,
                resource=resource,
                decision="deny",
                decided_by="agent",
                rule="APPROVAL_TIMEOUT",
                rule_detail=f"Approval request {approval_id} timed out after {self._approval_wait_seconds}s",
            )
        except Exception as exc:  # noqa: BLE001
            return DecisionRecord(
                agent_id=agent_id,
                on_behalf_of=on_behalf_of,
                action=action,
                resource=resource,
                decision="deny",
                decided_by="agent",
                rule="APPROVAL_STREAM_ERROR",
                rule_detail=str(exc),
            )

        return DecisionRecord(
            agent_id=agent_id,
            on_behalf_of=on_behalf_of,
            action=action,
            resource=resource,
            decision="deny",
            decided_by="agent",
            rule="APPROVAL_CLOSED_WITHOUT_DECISION",
            rule_detail=f"Approval stream for {approval_id} closed without a decision",
        )

    def _parse_decision_payload(
        self,
        body: dict[str, Any],
        *,
        agent_id: str,
        action: str,
        resource: str,
        on_behalf_of: str | None,
    ) -> DecisionRecord:
        raw_dec = str(body.get("decision") or "deny").lower()
        decision = raw_dec if raw_dec in {"allow", "approval_required", "deny"} else "deny"
        decided_by_raw = str(body.get("decided_by") or "agent")
        decided_by = (
            decided_by_raw
            if decided_by_raw in {"agent", "user", "user_fallback_can", "input_rejected"}
            else "agent"
        )
        return DecisionRecord(
            decision_id=str(body.get("decision_id") or new_decision_id()),
            agent_id=agent_id,
            on_behalf_of=on_behalf_of,
            action=action,
            resource=resource,
            decision=decision,  # type: ignore[arg-type]
            decided_by=decided_by,  # type: ignore[arg-type]
            rule=body.get("rule"),
            rule_detail=body.get("rule_detail"),
            matched_grants=list(body.get("matched_grants") or []),
            policy=dict(body.get("policy") or {"source": "remote_control_plane"}),
        )

    def explain_access(
        self,
        agent_id: str,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        at: datetime | None = None,
        run_id: str | None = None,
        params: dict[str, Any] | None = None,
        arguments: dict[str, Any] | None = None,
        wait_for_approval: bool = True,
    ) -> DecisionRecord:
        """Evaluate access via verified snapshot cache (if enabled) or live Control Plane API.

        *arguments* are the runtime tool arguments (the name ``PermissionGraph`` uses). They
        are sent as ``params``, so the control plane can enforce argument limits.
        """
        cached = self._try_snapshot_allow(
            agent_id,
            action,
            resource,
            on_behalf_of=on_behalf_of,
            run_id=run_id,
            params=params,
            now=at,
        )
        if cached is not None:
            return cached

        payload: dict[str, Any] = {
            "agent_id": agent_id,
            "action": action,
            "resource": resource,
        }
        if on_behalf_of is not None:
            payload["on_behalf_of"] = on_behalf_of
        if at is not None:
            payload["at"] = at.isoformat()
        if run_id is not None:
            payload["run_id"] = run_id
        if params is None:
            params = arguments
        if params is not None:
            payload["params"] = json.loads(json.dumps(params, default=str))

        try:
            resp = self._client.post(
                "/v1/check",
                json=payload,
                headers=self._auth_headers(),
            )
        except Exception as exc:  # noqa: BLE001
            return DecisionRecord(
                agent_id=agent_id,
                on_behalf_of=on_behalf_of,
                action=action,
                resource=resource,
                decision="deny",
                decided_by="agent",
                rule="REMOTE_CONTROL_PLANE_UNAVAILABLE",
                rule_detail=str(exc),
            )

        if resp.status_code == 202:
            body = resp.json()
            approval_id = str(body.get("approval_id") or "")
            stream_url = str(
                body.get("stream_url") or f"/v1/approvals/{approval_id}/wait"
            )
            if wait_for_approval and approval_id and self._approval_wait_seconds > 0:
                return self._wait_for_approval(
                    approval_id=approval_id,
                    stream_url=stream_url,
                    agent_id=agent_id,
                    action=action,
                    resource=resource,
                    on_behalf_of=on_behalf_of,
                )
            return self._parse_decision_payload(
                {**body, "decision": "approval_required"},
                agent_id=agent_id,
                action=action,
                resource=resource,
                on_behalf_of=on_behalf_of,
            )

        if resp.status_code != 200:
            return DecisionRecord(
                agent_id=agent_id,
                on_behalf_of=on_behalf_of,
                action=action,
                resource=resource,
                decision="deny",
                decided_by="agent",
                rule=f"REMOTE_HTTP_{resp.status_code}",
                rule_detail=resp.text[:300],
            )

        return self._parse_decision_payload(
            resp.json(),
            agent_id=agent_id,
            action=action,
            resource=resource,
            on_behalf_of=on_behalf_of,
        )

    def can_act(
        self,
        agent_id: str,
        action: str,
        resource: str,
        *,
        on_behalf_of: str | None = None,
        at: datetime | None = None,
        run_id: str | None = None,
        params: dict[str, Any] | None = None,
        arguments: dict[str, Any] | None = None,
        wait_for_approval: bool = True,
    ) -> bool:
        """Return ``True`` iff the remote control plane (or verified snapshot) allows access."""
        record = self.explain_access(
            agent_id,
            action,
            resource,
            on_behalf_of=on_behalf_of,
            at=at,
            run_id=run_id,
            params=params,
            arguments=arguments,
            wait_for_approval=wait_for_approval,
        )
        return record.decision == "allow"

    def propose_grant(
        self,
        *,
        subject: str,
        action: str,
        resource: str,
        proposed_by: str,
        evidence: str | None = None,
        execution_mode: str | None = None,
    ) -> dict[str, Any]:
        """Stage a ``proposed`` grant on the remote control plane (never auto-approves)."""
        payload: dict[str, Any] = {
            "subject": subject,
            "action": action,
            "resource": resource,
            "proposed_by": proposed_by,
        }
        if evidence:
            payload["evidence"] = evidence
        if execution_mode:
            payload["execution_mode"] = execution_mode
        resp = self._client.post(
            "/v1/grants/propose",
            json=payload,
            headers=self._auth_headers(),
        )
        resp.raise_for_status()
        return dict(resp.json())

    @classmethod
    def pair_device(
        cls,
        *,
        api_url: str,
        pairing_code: str,
        machine_name: str | None = None,
        discovered_payload: dict[str, Any] | None = None,
        http_client: httpx.Client | None = None,
    ) -> dict[str, Any]:
        """Exchange a one-time Web UI pairing code (``rac connect --code <xyz>``)
        and upload local MCP/folder/codebase discovery results to the SaaS wizard."""
        base = api_url.strip().rstrip("/")
        client = http_client or httpx.Client(base_url=base, timeout=15.0)
        owns = http_client is None
        try:
            pair_resp = client.post(
                "/v1/connect/pair",
                json={
                    "pairing_code": pairing_code.strip(),
                    "machine_name": machine_name or os.uname().nodename,
                },
            )
            if pair_resp.status_code >= 400:
                msg = f"Pairing failed (HTTP {pair_resp.status_code}): {pair_resp.text[:300]}"
                raise RemoteControlPlaneError(msg)
            pair_data = dict(pair_resp.json())
            connect_token = str(pair_data.get("connect_token") or pair_data.get("api_key") or "")

            if discovered_payload is not None and connect_token:
                sync_resp = client.post(
                    "/v1/connect/sync",
                    json=discovered_payload,
                    headers={"Authorization": f"Bearer {connect_token}"},
                )
                if sync_resp.status_code >= 400:
                    msg = f"Discovery sync failed (HTTP {sync_resp.status_code}): {sync_resp.text[:300]}"
                    raise RemoteControlPlaneError(msg)
                pair_data["sync"] = dict(sync_resp.json())
            return pair_data
        finally:
            if owns:
                client.close()


def save_cloud_credentials(
    *,
    api_url: str,
    api_key: str,
    tenant_id: str | None = None,
    public_key_pem: str | None = None,
    config_path: Path | None = None,
) -> Path:
    """Persist cloud connection credentials with mode 0600 to ``~/.agent_rac/cloud.json``."""
    target = config_path or (Path.home() / ".agent_rac" / "cloud.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "api_url": api_url.strip().rstrip("/"),
        "api_key": api_key.strip(),
        "tenant_id": tenant_id,
        "public_key_pem": public_key_pem,
    }
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return target


def load_cloud_credentials(config_path: Path | None = None) -> dict[str, Any] | None:
    """Load saved cloud credentials from ``~/.agent_rac/cloud.json`` if present."""
    target = config_path or (Path.home() / ".agent_rac" / "cloud.json")
    if not target.is_file():
        return None
    try:
        return dict(json.loads(target.read_text(encoding="utf-8")))
    except Exception:  # noqa: BLE001
        return None


__all__ = [
    "ENV_API_KEY",
    "ENV_API_URL",
    "ENV_APPROVAL_WAIT",
    "ENV_SNAPSHOT_TTL",
    "ENV_TENANT_ID",
    "RemoteControlPlaneError",
    "RemotePermissionClient",
    "load_cloud_credentials",
    "save_cloud_credentials",
]
