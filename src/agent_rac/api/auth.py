"""Pluggable authentication adapters for the Agent RAC FastAPI admin API.

Provides zero-dependency HS256 JWT Bearer verification alongside a development
header adapter (``X-User-ID`` / ``X-User-Roles``) and a composite adapter that
prefers Bearer JWTs while optionally falling back to dev headers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import json
import os
import time
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field


class AuthPrincipal(BaseModel):
    """Authenticated caller resolved by an :class:`AuthAdapter`."""

    user_id: str
    roles: list[str] = Field(default_factory=list)
    auth_method: str = "header"
    claims: dict[str, Any] = Field(default_factory=dict)


@runtime_checkable
class AuthAdapter(Protocol):
    """Protocol for pluggable FastAPI request authentication adapters."""

    def authenticate(self, request: Request) -> AuthPrincipal | None:
        """Return an :class:`AuthPrincipal` for *request*, or ``None`` if unauthenticated."""
        ...


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def encode_hs256_jwt(
    payload: dict[str, Any],
    secret: str | bytes,
    *,
    headers: dict[str, Any] | None = None,
) -> str:
    """Encode an HS256 JWT using only the Python standard library."""
    hdr: dict[str, Any] = {"alg": "HS256", "typ": "JWT"}
    if headers:
        hdr.update(headers)
    header_b64 = _b64url_encode(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    sig = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


class HeaderDevAuthAdapter:
    """Development auth adapter reading ``X-User-ID`` and optional ``X-User-Roles``."""

    def __init__(
        self,
        *,
        user_header: str = "X-User-ID",
        roles_header: str = "X-User-Roles",
        default_user_id: str | None = None,
        allow_env_default: bool = True,
    ) -> None:
        self.user_header = user_header
        self.roles_header = roles_header
        self.default_user_id = default_user_id
        self.allow_env_default = allow_env_default

    def authenticate(self, request: Request) -> AuthPrincipal | None:
        raw_user = request.headers.get(self.user_header)
        if raw_user is not None:
            raw_user = raw_user.strip()
        if not raw_user:
            raw_user = self.default_user_id
        if not raw_user and self.allow_env_default:
            raw_user = (os.getenv("AGENT_RAC_DEFAULT_CALLER_ID") or "").strip() or None
        if not raw_user:
            return None

        raw_roles = request.headers.get(self.roles_header, "")
        roles = [r.strip() for r in raw_roles.split(",") if r.strip()]
        return AuthPrincipal(
            user_id=raw_user,
            roles=roles,
            auth_method="header",
        )


class JwtBearerAuthAdapter:
    """Zero-dependency HS256 ``Authorization: Bearer <token>`` auth adapter."""

    def __init__(
        self,
        secret: str | bytes,
        *,
        issuer: str | None = None,
        audience: str | None = None,
        leeway_seconds: int = 0,
    ) -> None:
        if not secret:
            msg = "JWT secret must not be empty"
            raise ValueError(msg)
        self._secret = secret.encode("utf-8") if isinstance(secret, str) else secret
        self.issuer = issuer
        self.audience = audience
        self.leeway_seconds = leeway_seconds

    def _verify_token(self, token: str) -> dict[str, Any] | None:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            if not isinstance(header, dict) or header.get("alg") != "HS256":
                return None

            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = _b64url_encode(
                hmac.new(self._secret, signing_input, hashlib.sha256).digest()
            )
            if not hmac.compare_digest(expected_sig, sig_b64):
                return None

            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            if not isinstance(payload, dict):
                return None
        except (ValueError, UnicodeDecodeError, TypeError):
            return None

        now = time.time()
        if "exp" in payload:
            exp = payload["exp"]
            if not isinstance(exp, (int, float)) or now > exp + self.leeway_seconds:
                return None
        if "nbf" in payload:
            nbf = payload["nbf"]
            if not isinstance(nbf, (int, float)) or now + self.leeway_seconds < nbf:
                return None
        if self.issuer is not None and payload.get("iss") != self.issuer:
            return None
        if self.audience is not None:
            aud = payload.get("aud")
            if isinstance(aud, list):
                if self.audience not in aud:
                    return None
            elif aud != self.audience:
                return None

        return payload

    def authenticate(self, request: Request) -> AuthPrincipal | None:
        auth_header = request.headers.get("authorization")
        if not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if not token:
            return None

        payload = self._verify_token(token)
        if payload is None:
            return None

        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            return None

        raw_roles = payload.get("roles")
        if isinstance(raw_roles, list):
            roles = [str(r).strip() for r in raw_roles if str(r).strip()]
        elif isinstance(raw_roles, str):
            roles = [r.strip() for r in raw_roles.split(",") if r.strip()]
        else:
            roles = []

        return AuthPrincipal(
            user_id=sub.strip(),
            roles=roles,
            auth_method="jwt",
            claims=payload,
        )


class CompositeAuthAdapter:
    """Tries Bearer JWT authentication first, optionally falling back to dev headers."""

    def __init__(
        self,
        *,
        jwt_adapter: JwtBearerAuthAdapter | None = None,
        header_adapter: HeaderDevAuthAdapter | None = None,
        allow_dev_header: bool = True,
    ) -> None:
        self.jwt_adapter = jwt_adapter
        self.header_adapter = header_adapter or HeaderDevAuthAdapter()
        self.allow_dev_header = allow_dev_header

    def authenticate(self, request: Request) -> AuthPrincipal | None:
        auth_header = request.headers.get("authorization", "")
        has_bearer = auth_header.lower().startswith("bearer ")
        if self.jwt_adapter is not None and has_bearer:
            return self.jwt_adapter.authenticate(request)
        if self.allow_dev_header and self.header_adapter is not None:
            return self.header_adapter.authenticate(request)
        return None


def create_auth_dependency(adapter: AuthAdapter) -> Callable[..., Any]:
    """Create a FastAPI dependency resolving :class:`AuthPrincipal` or raising 401."""

    async def _require_principal(request: Request) -> AuthPrincipal:
        result = adapter.authenticate(request)
        if inspect.isawaitable(result):
            result = await result
        if result is None:
            raise HTTPException(
                status_code=401,
                detail="Authentication required.",
            )
        return result

    return _require_principal


def create_caller_id_dependency(adapter: AuthAdapter) -> Callable[..., Any]:
    """Create a FastAPI dependency returning ``principal.user_id`` or raising 401."""
    principal_dep = create_auth_dependency(adapter)

    async def _require_caller_id(
        principal: AuthPrincipal = Depends(principal_dep),
    ) -> str:
        return principal.user_id

    return _require_caller_id


def default_auth_adapter() -> AuthAdapter:
    """Build the default auth adapter (env JWT secret if configured + dev header fallback)."""
    jwt_secret = os.getenv("AGENT_RAC_JWT_SECRET")
    jwt_adapter = (
        JwtBearerAuthAdapter(
            jwt_secret,
            issuer=os.getenv("AGENT_RAC_JWT_ISSUER") or None,
            audience=os.getenv("AGENT_RAC_JWT_AUDIENCE") or None,
        )
        if jwt_secret
        else None
    )
    return CompositeAuthAdapter(
        jwt_adapter=jwt_adapter,
        header_adapter=HeaderDevAuthAdapter(),
        allow_dev_header=True,
    )


__all__ = [
    "AuthAdapter",
    "AuthPrincipal",
    "CompositeAuthAdapter",
    "HeaderDevAuthAdapter",
    "JwtBearerAuthAdapter",
    "create_auth_dependency",
    "create_caller_id_dependency",
    "default_auth_adapter",
    "encode_hs256_jwt",
]
