"""OIDC / JWKS enterprise SSO authentication adapter for Agent RAC.

Implements the :class:`~agent_rac.api.auth.AuthAdapter` protocol with zero
mandatory third-party cryptographic dependencies:

- **RS256** (RSA PKCS#1 v1.5 + SHA-256) verified in pure Python using stdlib
  ``pow(sig_int, e, n)`` and the RFC 8017 SHA-256 DigestInfo ASN.1 DER prefix.
- **HS256** (HMAC-SHA256) verified using stdlib ``hmac``.
- **ES256** (ECDSA P-256 + SHA-256) verified when the optional ``cryptography``
  package is installed.

Supports OIDC discovery (``/.well-known/openid-configuration``), TTL-cached
JWKS lookup, seamless key rotation on unknown ``kid`` with rate-limit
protection, and configurable claim extraction for Keycloak, Okta, Entra ID,
Auth0, and Google Workspace tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import threading
import time
from collections.abc import Iterable, Sequence
from typing import Any

import httpx
from fastapi import Request

from ..api.auth import AuthPrincipal

logger = logging.getLogger(__name__)

# RFC 8017 Section 9.2 Note 1 — ASN.1 DER DigestInfo prefix for SHA-256
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

SUPPORTED_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256", "HS256"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        msg = "Base64url segment must be a non-empty string"
        raise ValueError(msg)
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _int_to_b64url(value: int) -> str:
    if value < 0:
        msg = "JWK integer value must be non-negative"
        raise ValueError(msg)
    byte_len = max(1, (value.bit_length() + 7) // 8)
    return _b64url_encode(value.to_bytes(byte_len, "big"))


def _b64url_to_int(segment: str) -> int:
    return int.from_bytes(_b64url_decode(segment), "big")


def _emsa_pkcs1_v1_5_sha256(message: bytes, em_len: int) -> bytes:
    """Encode *message* using EMSA-PKCS1-v1_5 with SHA-256 (RFC 8017 Section 9.2)."""
    digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()
    if em_len < len(digest_info) + 11:
        msg = "RSA modulus is too small for PKCS#1 v1.5 SHA-256 encoding"
        raise ValueError(msg)
    ps = b"\xff" * (em_len - len(digest_info) - 3)
    return b"\x00\x01" + ps + b"\x00" + digest_info


def build_rsa_jwk(
    n: int,
    e: int,
    kid: str,
    *,
    alg: str = "RS256",
    use: str = "sig",
) -> dict[str, Any]:
    """Build an RFC 7517 RSA public JWK dictionary from modulus *n* and exponent *e*."""
    if n <= 0 or e <= 0:
        msg = "RSA modulus n and exponent e must be positive integers"
        raise ValueError(msg)
    if not kid or not kid.strip():
        msg = "JWK kid must be a non-empty string"
        raise ValueError(msg)
    return {
        "kty": "RSA",
        "use": use,
        "alg": alg,
        "kid": kid,
        "n": _int_to_b64url(n),
        "e": _int_to_b64url(e),
    }


def sign_rs256_jwt(
    claims: dict[str, Any],
    *,
    n: int,
    d: int,
    kid: str,
    headers: dict[str, Any] | None = None,
) -> str:
    """Sign a JWT using pure-Python RS256 (RSA PKCS#1 v1.5 + SHA-256).

    Intended as a zero-dependency helper for testing and local tooling.
    """
    hdr: dict[str, Any] = {"alg": "RS256", "typ": "JWT", "kid": kid}
    if headers:
        hdr.update(headers)
    header_b64 = _b64url_encode(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    k = (n.bit_length() + 7) // 8
    em = _emsa_pkcs1_v1_5_sha256(signing_input, k)
    sig_int = pow(int.from_bytes(em, "big"), d, n)
    sig_bytes = sig_int.to_bytes(k, "big")
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig_bytes)}"


def verify_rs256_signature(
    signing_input: bytes,
    signature: bytes,
    jwk: dict[str, Any],
) -> bool:
    """Verify an RS256 signature against an RSA JWK using pure Python."""
    if jwk.get("kty") != "RSA":
        return False
    n_b64 = jwk.get("n")
    e_b64 = jwk.get("e")
    if not isinstance(n_b64, str) or not isinstance(e_b64, str):
        return False
    try:
        n = _b64url_to_int(n_b64)
        e = _b64url_to_int(e_b64)
    except (ValueError, TypeError):
        return False
    if n <= 0 or e < 3:
        return False

    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False

    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False

    try:
        expected_em = _emsa_pkcs1_v1_5_sha256(signing_input, k)
    except ValueError:
        return False

    em = pow(sig_int, e, n).to_bytes(k, "big")
    return hmac.compare_digest(em, expected_em)


def verify_hs256_signature(
    signing_input: bytes,
    signature: bytes,
    jwk: dict[str, Any],
) -> bool:
    """Verify an HS256 signature against a symmetric ``oct`` JWK."""
    if jwk.get("kty") != "oct":
        return False
    k_b64 = jwk.get("k")
    if not isinstance(k_b64, str):
        return False
    try:
        secret = _b64url_decode(k_b64)
    except (ValueError, TypeError):
        return False
    if not secret:
        return False
    expected = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(expected, signature)


def verify_es256_signature(
    signing_input: bytes,
    signature: bytes,
    jwk: dict[str, Any],
) -> bool:
    """Verify an ES256 (P-256) signature when optional ``cryptography`` is installed."""
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return False
    x_b64 = jwk.get("x")
    y_b64 = jwk.get("y")
    if not isinstance(x_b64, str) or not isinstance(y_b64, str):
        return False
    if len(signature) != 64:
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
    except ImportError:
        logger.warning(
            "ES256 verification requested but optional 'cryptography' package is not installed"
        )
        return False

    try:
        x = _b64url_to_int(x_b64)
        y = _b64url_to_int(y_b64)
        public_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        public_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _jwk_matches_alg(jwk: dict[str, Any], alg: str | None) -> bool:
    use = jwk.get("use")
    if use is not None and use != "sig":
        return False
    key_alg = jwk.get("alg")
    if alg is not None and key_alg is not None and key_alg != alg:
        return False
    if alg == "RS256":
        return jwk.get("kty") == "RSA"
    if alg == "ES256":
        return jwk.get("kty") == "EC"
    if alg == "HS256":
        return jwk.get("kty") == "oct"
    return True


def _extract_claim(payload: dict[str, Any], claim_path: str) -> Any:
    """Extract a claim by literal key first, falling back to dot-separated path."""
    if claim_path in payload:
        return payload[claim_path]
    current: Any = payload
    for part in claim_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _normalize_roles(raw_roles: Any) -> list[str]:
    if isinstance(raw_roles, (list, tuple, set)):
        return [str(r).strip() for r in raw_roles if str(r).strip()]
    if isinstance(raw_roles, str):
        parts = raw_roles.split(",") if "," in raw_roles else raw_roles.split()
        return [r.strip() for r in parts if r.strip()]
    return []


class JwksCache:
    """TTL-cached JWKS resolver with OIDC discovery and key-rotation refresh.

    Accepts either:
    - ``issuer`` (discovers ``jwks_uri`` from ``/.well-known/openid-configuration``)
    - explicit ``jwks_uri``
    - static ``jwks`` dict (``{"keys": [...]}``) for offline / unit-test use
    """

    def __init__(
        self,
        *,
        issuer: str | None = None,
        jwks_uri: str | None = None,
        jwks: dict[str, Any] | None = None,
        http_client: httpx.Client | None = None,
        cache_ttl_seconds: float = 300.0,
        min_refresh_interval_seconds: float = 5.0,
        timeout_seconds: float = 10.0,
    ) -> None:
        if issuer is None and jwks_uri is None and jwks is None:
            msg = "JwksCache requires at least one of issuer, jwks_uri, or jwks"
            raise ValueError(msg)
        if cache_ttl_seconds < 0:
            msg = "cache_ttl_seconds must be non-negative"
            raise ValueError(msg)
        if min_refresh_interval_seconds < 0:
            msg = "min_refresh_interval_seconds must be non-negative"
            raise ValueError(msg)

        self.issuer = issuer
        self._jwks_uri = jwks_uri
        self.cache_ttl_seconds = cache_ttl_seconds
        self.min_refresh_interval_seconds = min_refresh_interval_seconds
        self._timeout_seconds = timeout_seconds

        self._http_client = http_client
        self._owns_client = http_client is None
        self._static = jwks is not None

        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._all_keys: list[dict[str, Any]] = []
        self._fetched_at: float | None = None
        self._last_forced_refresh_at: float | None = None

        if jwks is not None:
            self._load_jwks_dict(jwks)
            self._fetched_at = time.monotonic()

    @property
    def jwks_uri(self) -> str | None:
        """Resolved JWKS URI (may be ``None`` until OIDC discovery runs)."""
        return self._jwks_uri

    def _get_client(self) -> httpx.Client:
        if self._http_client is None:
            self._http_client = httpx.Client(timeout=self._timeout_seconds)
            self._owns_client = True
        return self._http_client

    def close(self) -> None:
        """Close the internally managed ``httpx.Client``, if any."""
        if self._owns_client and self._http_client is not None:
            self._http_client.close()
            self._http_client = None

    def _load_jwks_dict(self, data: dict[str, Any]) -> None:
        raw_keys = data.get("keys")
        if not isinstance(raw_keys, list):
            msg = "JWKS document must contain a 'keys' list"
            raise TypeError(msg)
        keys_by_kid: dict[str, dict[str, Any]] = {}
        all_keys: list[dict[str, Any]] = []
        for entry in raw_keys:
            if not isinstance(entry, dict):
                continue
            all_keys.append(entry)
            kid = entry.get("kid")
            if isinstance(kid, str) and kid:
                keys_by_kid[kid] = entry
        self._keys_by_kid = keys_by_kid
        self._all_keys = all_keys

    def discover_jwks_uri(self) -> str:
        """Resolve ``jwks_uri`` from ``{issuer}/.well-known/openid-configuration``."""
        if self._jwks_uri:
            return self._jwks_uri
        if not self.issuer:
            msg = "Cannot discover jwks_uri without an issuer"
            raise ValueError(msg)
        discovery_url = f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
        response = self._get_client().get(discovery_url)
        response.raise_for_status()
        doc = response.json()
        if not isinstance(doc, dict) or not isinstance(doc.get("jwks_uri"), str) or not doc["jwks_uri"]:
            msg = f"OIDC discovery document at {discovery_url} missing 'jwks_uri'"
            raise ValueError(msg)
        self._jwks_uri = doc["jwks_uri"]
        return self._jwks_uri

    def _refresh_unlocked(self) -> None:
        if self._static:
            return
        uri = self._jwks_uri or self.discover_jwks_uri()
        response = self._get_client().get(uri)
        response.raise_for_status()
        doc = response.json()
        if not isinstance(doc, dict):
            msg = f"JWKS response from {uri} is not a JSON object"
            raise TypeError(msg)
        self._load_jwks_dict(doc)
        self._fetched_at = time.monotonic()

    def refresh(self) -> None:
        """Force a synchronous refresh of the JWKS cache."""
        with self._lock:
            self._refresh_unlocked()

    def _lookup_unlocked(self, kid: str | None, alg: str | None) -> dict[str, Any] | None:
        if kid is not None:
            candidate = self._keys_by_kid.get(kid)
            if candidate is not None and _jwk_matches_alg(candidate, alg):
                return candidate
            return None
        matches = [k for k in self._all_keys if _jwk_matches_alg(k, alg)]
        if len(matches) == 1:
            return matches[0]
        return None

    def get_key(
        self,
        kid: str | None = None,
        *,
        alg: str | None = None,
    ) -> dict[str, Any] | None:
        """Look up a JWK by *kid* (and optional *alg*), refreshing on TTL expiry or key rotation."""
        with self._lock:
            now = time.monotonic()
            if not self._static:
                expired = (
                    self._fetched_at is None
                    or (now - self._fetched_at) >= self.cache_ttl_seconds
                )
                if expired:
                    self._refresh_unlocked()

            key = self._lookup_unlocked(kid, alg)
            if key is not None or self._static or kid is None:
                return key

            # Unknown kid: attempt one rate-limited refresh to handle seamless key rotation.
            can_force_refresh = (
                self._last_forced_refresh_at is None
                or (now - self._last_forced_refresh_at) >= self.min_refresh_interval_seconds
            )
            if can_force_refresh:
                self._last_forced_refresh_at = now
                self._refresh_unlocked()
                return self._lookup_unlocked(kid, alg)

            return None


class OidcJwksAuthAdapter:
    """Enterprise OIDC / JWKS ``Authorization: Bearer <token>`` auth adapter."""

    def __init__(
        self,
        *,
        issuer: str | None = None,
        audience: str | Sequence[str] | set[str] | None = None,
        jwks_uri: str | None = None,
        jwks: dict[str, Any] | None = None,
        jwks_cache: JwksCache | None = None,
        http_client: httpx.Client | None = None,
        cache_ttl_seconds: float = 300.0,
        min_refresh_interval_seconds: float = 5.0,
        allowed_algorithms: Iterable[str] = ("RS256", "ES256"),
        user_id_claim: str = "sub",
        role_claim: str = "roles",
        leeway_seconds: int = 0,
        require_exp: bool = False,
    ) -> None:
        alg_set = frozenset(allowed_algorithms)
        if not alg_set:
            msg = "allowed_algorithms must not be empty"
            raise ValueError(msg)
        unsupported = alg_set - SUPPORTED_ALGORITHMS
        if unsupported:
            msg = f"Unsupported JWT algorithms: {sorted(unsupported)}"
            raise ValueError(msg)

        if jwks_cache is not None:
            self.jwks_cache = jwks_cache
        else:
            self.jwks_cache = JwksCache(
                issuer=issuer,
                jwks_uri=jwks_uri,
                jwks=jwks,
                http_client=http_client,
                cache_ttl_seconds=cache_ttl_seconds,
                min_refresh_interval_seconds=min_refresh_interval_seconds,
            )

        self.issuer = issuer
        if audience is None:
            self.audiences: frozenset[str] | None = None
        elif isinstance(audience, str):
            self.audiences = frozenset({audience})
        else:
            self.audiences = frozenset(audience)

        self.allowed_algorithms = alg_set
        self.user_id_claim = user_id_claim
        self.role_claim = role_claim
        self.leeway_seconds = leeway_seconds
        self.require_exp = require_exp

    def _verify_signature(
        self,
        alg: str,
        signing_input: bytes,
        signature: bytes,
        jwk: dict[str, Any],
    ) -> bool:
        if alg == "RS256":
            return verify_rs256_signature(signing_input, signature, jwk)
        if alg == "HS256":
            return verify_hs256_signature(signing_input, signature, jwk)
        if alg == "ES256":
            return verify_es256_signature(signing_input, signature, jwk)
        return False

    def verify_token(self, token: str) -> dict[str, Any] | None:
        """Verify a compact JWT against the JWKS and return its claims, or ``None``."""
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            if not isinstance(header, dict):
                return None
            alg = header.get("alg")
            if not isinstance(alg, str) or alg not in self.allowed_algorithms:
                return None

            kid = header.get("kid")
            if kid is not None and not isinstance(kid, str):
                return None

            signature = _b64url_decode(sig_b64)
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            if not isinstance(payload, dict):
                return None
        except (ValueError, UnicodeDecodeError, TypeError):
            return None

        try:
            jwk = self.jwks_cache.get_key(kid, alg=alg)
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            logger.warning("JWKS lookup failed during OIDC authentication: %s", exc)
            return None

        if jwk is None:
            return None

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if not self._verify_signature(alg, signing_input, signature, jwk):
            return None

        now = time.time()
        if "exp" in payload:
            exp = payload["exp"]
            if isinstance(exp, bool) or not isinstance(exp, (int, float)):
                return None
            if now > exp + self.leeway_seconds:
                return None
        elif self.require_exp:
            return None

        if "nbf" in payload:
            nbf = payload["nbf"]
            if isinstance(nbf, bool) or not isinstance(nbf, (int, float)):
                return None
            if now + self.leeway_seconds < nbf:
                return None

        if self.issuer is not None and payload.get("iss") != self.issuer:
            return None

        if self.audiences is not None:
            aud = payload.get("aud")
            if isinstance(aud, str):
                if aud not in self.audiences:
                    return None
            elif isinstance(aud, list):
                if not any(isinstance(item, str) and item in self.audiences for item in aud):
                    return None
            else:
                return None

        return payload

    def authenticate(self, request: Request) -> AuthPrincipal | None:
        """Authenticate *request* via ``Authorization: Bearer <OIDC JWT>``."""
        auth_header = request.headers.get("authorization")
        if not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1].strip()
        if not token:
            return None

        payload = self.verify_token(token)
        if payload is None:
            return None

        raw_user_id = _extract_claim(payload, self.user_id_claim)
        if not isinstance(raw_user_id, str) or not raw_user_id.strip():
            return None

        roles = _normalize_roles(_extract_claim(payload, self.role_claim))
        return AuthPrincipal(
            user_id=raw_user_id.strip(),
            roles=roles,
            auth_method="oidc",
            claims=payload,
        )


__all__ = [
    "SUPPORTED_ALGORITHMS",
    "JwksCache",
    "OidcJwksAuthAdapter",
    "build_rsa_jwk",
    "sign_rs256_jwt",
    "verify_es256_signature",
    "verify_hs256_signature",
    "verify_rs256_signature",
]
