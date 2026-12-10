"""HMAC-SHA256 signed, short-lived Scoped Capability Tokens.

Each capability token binds an authorization decision to a specific
``(agent_id, action, resource, args_hash, exp)`` tuple (plus optional
``on_behalf_of``, ``iat``, and ``jti`` claims) in a compact URL-safe
``<base64url(payload)>.<base64url(signature)>`` format.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import uuid
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from .vocabulary import normalize_action


class CapabilityTokenError(Exception):
    """Base exception for Scoped Capability Token errors."""


class ExpiredTokenError(CapabilityTokenError):
    """Raised when a capability token has passed its expiration timestamp."""


class InvalidTokenError(CapabilityTokenError):
    """Raised when a capability token is malformed, tampered, or mismatched."""


class ReplayTokenError(InvalidTokenError):
    """Raised when a single-use capability token (jti) is replayed."""


class ReplayCacheFullError(ReplayTokenError):
    """Raised when the replay cache is full of unexpired JTIs (fail closed, B25).

    Evicting a live JTI would let a replay of that token succeed, so the cache
    rejects new tokens instead until existing entries expire.
    """


class TokenReplayCache:
    """Thread-safe bounded cache of consumed capability token JTIs with expiry pruning.

    Only expired entries are ever evicted. When the cache holds ``max_entries``
    unexpired JTIs, new tokens are rejected with ``ReplayCacheFullError`` rather
    than evicting a live JTI (which would re-enable its replay).
    """

    def __init__(self, *, max_entries: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}  # jti -> exp timestamp
        self._max_entries = max(1, max_entries)

    def check_and_record(self, jti: str, exp: float, *, now_ts: float) -> None:
        """Atomically record *jti* or raise ``ReplayTokenError`` if already consumed."""
        with self._lock:
            expired = [k for k, v in self._seen.items() if v <= now_ts]
            for k in expired:
                del self._seen[k]
            if jti in self._seen:
                msg = f"Capability token replay detected (jti={jti!r})"
                raise ReplayTokenError(msg)
            if len(self._seen) >= self._max_entries:
                msg = (
                    f"Capability token replay cache is full ({self._max_entries} unexpired "
                    "entries); rejecting new token rather than evicting a live jti"
                )
                raise ReplayCacheFullError(msg)
            self._seen[jti] = exp


class CapabilityTokenPayload(BaseModel):
    """Validated claims carried by a Scoped Capability Token."""

    agent_id: str
    action: str
    resource: str
    args_hash: str
    exp: float
    iat: float
    jti: str = Field(default_factory=lambda: uuid.uuid4().hex)
    on_behalf_of: str | None = None


def _json_default(obj: Any) -> Any:
    """Deterministic JSON fallback serializer for common Python types."""
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, datetime):
        dt = obj if obj.tzinfo is not None else obj.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat()
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json")
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=lambda item: repr(item))
    if isinstance(obj, bytes):
        return base64.urlsafe_b64encode(obj).rstrip(b"=").decode("ascii")
    return repr(obj)


def _norm_action(action: str) -> str:
    """Normalize an action via the vocabulary lattice, falling back to lowercase."""
    try:
        return normalize_action(action).value
    except ValueError:
        cleaned = action.strip().lower()
        if not cleaned:
            msg = "action must not be empty"
            raise ValueError(msg) from None
        return cleaned


def _secret_bytes(secret: str | bytes) -> bytes:
    raw = secret.encode("utf-8") if isinstance(secret, str) else secret
    if not raw:
        msg = "secret must not be empty"
        raise ValueError(msg)
    return raw


def _to_timestamp(value: datetime | float | None) -> float:
    if value is None:
        return datetime.now(UTC).timestamp()
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).timestamp()
    return float(value)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment:
        msg = "Empty base64url segment"
        raise InvalidTokenError(msg)
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except Exception as exc:
        msg = f"Invalid base64url encoding: {exc}"
        raise InvalidTokenError(msg) from exc


def compute_args_hash(
    args: tuple[Any, ...] | list[Any] = (),
    kwargs: dict[str, Any] | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON of call arguments."""
    canonical = json.dumps(
        {"args": list(args), "kwargs": kwargs or {}},
        sort_keys=True,
        separators=(",", ":"),
        default=_json_default,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def issue_capability_token(
    agent_id: str,
    action: str,
    resource: str,
    *,
    secret: str | bytes,
    args: tuple[Any, ...] | list[Any] = (),
    kwargs: dict[str, Any] | None = None,
    ttl_seconds: float = 60,
    on_behalf_of: str | None = None,
    now: datetime | float | None = None,
) -> str:
    """Issue an HMAC-SHA256 signed Scoped Capability Token.

    Returns a compact base64url token string of the form ``<payload>.<signature>``.
    """
    cleaned_agent = agent_id.strip()
    if not cleaned_agent:
        msg = "agent_id must not be empty"
        raise ValueError(msg)
    cleaned_resource = resource.strip()
    if not cleaned_resource:
        msg = "resource must not be empty"
        raise ValueError(msg)
    if ttl_seconds <= 0:
        msg = "ttl_seconds must be positive"
        raise ValueError(msg)

    key = _secret_bytes(secret)
    issued_at = _to_timestamp(now)
    payload = CapabilityTokenPayload(
        agent_id=cleaned_agent,
        action=_norm_action(action),
        resource=cleaned_resource,
        args_hash=compute_args_hash(args, kwargs),
        iat=issued_at,
        exp=issued_at + float(ttl_seconds),
        on_behalf_of=on_behalf_of,
    )
    payload_json = json.dumps(
        payload.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    payload_b64 = _b64url_encode(payload_json)
    sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig)
    return f"{payload_b64}.{sig_b64}"


def verify_capability_token(
    token: str,
    *,
    secret: str | bytes,
    expected_agent_id: str | None = None,
    expected_action: str | None = None,
    expected_resource: str | None = None,
    expected_on_behalf_of: str | None = None,
    args: tuple[Any, ...] | list[Any] | None = None,
    kwargs: dict[str, Any] | None = None,
    now: datetime | float | None = None,
    replay_cache: TokenReplayCache | None = None,
) -> CapabilityTokenPayload:
    """Verify a Scoped Capability Token and return its validated payload.

    Deterministically rejects:
      - malformed tokens or tampered HMAC-SHA256 signatures (``InvalidTokenError``)
      - expired tokens where ``now >= exp`` (``ExpiredTokenError``)
      - mismatched ``agent_id``, ``action``, ``resource``, or ``on_behalf_of``
      - tampered call arguments whose canonical hash does not match ``args_hash``
      - replayed JTIs when *replay_cache* is supplied (``ReplayTokenError``)
    """
    if not isinstance(token, str) or token.count(".") != 1:
        msg = "Malformed capability token: expected '<payload>.<signature>'"
        raise InvalidTokenError(msg)

    key = _secret_bytes(secret)
    payload_b64, sig_b64 = token.split(".", 1)
    if not payload_b64 or not sig_b64:
        msg = "Malformed capability token: empty payload or signature"
        raise InvalidTokenError(msg)

    provided_sig = _b64url_decode(sig_b64)
    expected_sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        msg = "Capability token signature verification failed"
        raise InvalidTokenError(msg)

    raw_payload = _b64url_decode(payload_b64)
    try:
        data = json.loads(raw_payload.decode("utf-8"))
        payload = CapabilityTokenPayload.model_validate(data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        msg = f"Invalid capability token payload: {exc}"
        raise InvalidTokenError(msg) from exc

    now_ts = _to_timestamp(now)
    if now_ts >= payload.exp:
        msg = f"Capability token expired at {payload.exp} (current time {now_ts})"
        raise ExpiredTokenError(msg)

    if expected_agent_id is not None and payload.agent_id != expected_agent_id.strip():
        msg = (
            f"Capability token agent_id mismatch: expected {expected_agent_id!r}, "
            f"got {payload.agent_id!r}"
        )
        raise InvalidTokenError(msg)

    if expected_action is not None and _norm_action(payload.action) != _norm_action(
        expected_action
    ):
        msg = (
            f"Capability token action mismatch: expected {expected_action!r}, "
            f"got {payload.action!r}"
        )
        raise InvalidTokenError(msg)

    if expected_resource is not None and payload.resource != expected_resource.strip():
        msg = (
            f"Capability token resource mismatch: expected {expected_resource!r}, "
            f"got {payload.resource!r}"
        )
        raise InvalidTokenError(msg)

    if expected_on_behalf_of is not None and payload.on_behalf_of != expected_on_behalf_of:
        msg = (
            f"Capability token on_behalf_of mismatch: expected {expected_on_behalf_of!r}, "
            f"got {payload.on_behalf_of!r}"
        )
        raise InvalidTokenError(msg)

    if args is not None or kwargs is not None:
        actual_hash = compute_args_hash(args if args is not None else (), kwargs)
        if not hmac.compare_digest(payload.args_hash, actual_hash):
            msg = "Capability token arguments hash mismatch (possible argument tampering)"
            raise InvalidTokenError(msg)

    if replay_cache is not None:
        replay_cache.check_and_record(payload.jti, payload.exp, now_ts=now_ts)

    return payload


__all__ = [
    "CapabilityTokenError",
    "CapabilityTokenPayload",
    "ExpiredTokenError",
    "InvalidTokenError",
    "ReplayCacheFullError",
    "ReplayTokenError",
    "TokenReplayCache",
    "compute_args_hash",
    "issue_capability_token",
    "verify_capability_token",
]
