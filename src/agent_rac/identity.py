"""Verified company logins: who an agent works for.

Agent RAC limits rows to "the person the agent works for", so that person must be proven,
never taken from the agent. Only standard company logins are supported: OpenID Connect ID
tokens (Okta, Microsoft Entra, Google Workspace, Auth0 and the like). Any other login is
refused with ``LOGIN_NOT_VERIFIED``.

A login becomes a person in three steps:

1. **Check the signature** against the issuer's published keys (JWKS, found through
   ``/.well-known/openid-configuration``) and check issuer, audience and expiry.
2. **Read the person** from a claim (``email`` by default).
3. **Match the person** to how the customer's database names them, through an optional
   ``person_map`` (for example ``alice@example.com`` -> ``42``).

Supported signature algorithms: RS256, ES256, and HS256 (only when a shared secret is
configured, for tests and private issuers). ``none`` and every other algorithm are refused.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from .row_scope import LOGIN_NOT_VERIFIED

SUPPORTED_ALGORITHMS = frozenset({"RS256", "ES256", "HS256"})
_JWKS_MIN_REFRESH_SECONDS = 60.0


class LoginNotVerifiedError(ValueError):
    """The login could not be verified; the request must be refused."""

    code = LOGIN_NOT_VERIFIED


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        msg = "empty token segment"
        raise LoginNotVerifiedError(msg)
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (ValueError, TypeError) as exc:
        msg = "token segment is not base64url"
        raise LoginNotVerifiedError(msg) from exc


def _b64url_int(segment: str) -> int:
    return int.from_bytes(_b64url_decode(segment), "big")


def _verify_rs256(signing_input: bytes, signature: bytes, jwk: Mapping[str, Any]) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    try:
        pub = rsa.RSAPublicNumbers(_b64url_int(jwk["e"]), _b64url_int(jwk["n"])).public_key()
        if pub.key_size < 2048:
            return False
        pub.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, KeyError, ValueError, LoginNotVerifiedError):
        return False


def _verify_es256(signing_input: bytes, signature: bytes, jwk: Mapping[str, Any]) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        if jwk.get("crv") != "P-256" or len(signature) != 64:
            return False
        pub = ec.EllipticCurvePublicNumbers(
            _b64url_int(jwk["x"]), _b64url_int(jwk["y"]), ec.SECP256R1()
        ).public_key()
        der = encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        )
        pub.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, KeyError, ValueError, LoginNotVerifiedError):
        return False


def _claim(payload: Mapping[str, Any], path: str) -> Any:
    cur: Any = payload
    for part in path.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur


class OidcLoginVerifier:
    """Verify OpenID Connect ID tokens and return the person they name.

    Pass the issuer's keys as ``jwks`` (a JWKS dict), or a ``jwks_uri``, or neither to
    discover the URI from ``{issuer}/.well-known/openid-configuration``. ``fetch`` lets
    tests or a proxy supply the HTTP GET (it returns parsed JSON).
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | list[str],
        jwks: Mapping[str, Any] | None = None,
        jwks_uri: str | None = None,
        hs256_secret: bytes | str | None = None,
        person_claim: str = "email",
        person_map: Mapping[str, str] | Callable[[str], str | None] | None = None,
        leeway_seconds: int = 60,
        jwks_ttl_seconds: int = 3600,
        fetch: Callable[[str], Any] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not issuer or not issuer.strip():
            msg = "issuer is required"
            raise ValueError(msg)
        self.issuer = issuer.strip().rstrip("/")
        self.audiences = [audience] if isinstance(audience, str) else list(audience)
        if not self.audiences or not all(self.audiences):
            msg = "audience is required"
            raise ValueError(msg)
        self._jwks: list[dict[str, Any]] = list((jwks or {}).get("keys", []))
        self._static = jwks is not None
        self._jwks_uri = jwks_uri
        self._secret = hs256_secret.encode() if isinstance(hs256_secret, str) else hs256_secret
        self.person_claim = person_claim
        self.person_map = person_map
        self.leeway = leeway_seconds
        self._ttl = jwks_ttl_seconds
        self._fetch = fetch or _https_get_json
        self._clock = clock
        self._loaded_at = 0.0 if not self._static else clock()
        self._lock = threading.Lock()

    # ── keys ──────────────────────────────────────────────────────────────

    def _refresh(self, *, force: bool = False) -> None:
        if self._static:
            return
        now = self._clock()
        if not force and self._jwks and now - self._loaded_at < self._ttl:
            return
        if force and now - self._loaded_at < _JWKS_MIN_REFRESH_SECONDS:
            return  # rate-limit refreshes triggered by unknown key IDs
        uri = self._jwks_uri
        if uri is None:
            conf = self._fetch(f"{self.issuer}/.well-known/openid-configuration")
            if not isinstance(conf, Mapping) or not isinstance(conf.get("jwks_uri"), str):
                msg = "issuer has no jwks_uri"
                raise LoginNotVerifiedError(msg)
            if str(conf.get("issuer", self.issuer)).rstrip("/") != self.issuer:
                msg = "issuer configuration names a different issuer"
                raise LoginNotVerifiedError(msg)
            uri = self._jwks_uri = conf["jwks_uri"]
        data = self._fetch(uri)
        keys = data.get("keys") if isinstance(data, Mapping) else None
        if not isinstance(keys, list):
            msg = "issuer keys (JWKS) are unreadable"
            raise LoginNotVerifiedError(msg)
        self._jwks = [k for k in keys if isinstance(k, dict)]
        self._loaded_at = now

    def _keys_for(self, kid: str | None, alg: str) -> list[dict[str, Any]]:
        kty = {"RS256": "RSA", "ES256": "EC"}[alg]

        def pick() -> list[dict[str, Any]]:
            return [
                k
                for k in self._jwks
                if k.get("kty") == kty
                and k.get("use", "sig") == "sig"
                and k.get("alg", alg) == alg
                and (kid is None or k.get("kid") == kid)
            ]

        with self._lock:
            self._refresh()
            found = pick()
            if not found and kid is not None:
                self._refresh(force=True)
                found = pick()
        return found

    # ── tokens ────────────────────────────────────────────────────────────

    def verify_token(self, token: str) -> dict[str, Any]:
        """Return the verified claims of *token*, or raise ``LoginNotVerifiedError``."""
        if not isinstance(token, str) or token.count(".") != 2 or not token.isascii():
            msg = "not a standard (OpenID Connect) login token"
            raise LoginNotVerifiedError(msg)
        h64, p64, s64 = token.split(".")
        try:
            header = json.loads(_b64url_decode(h64))
            payload = json.loads(_b64url_decode(p64))
        except (ValueError, TypeError) as exc:
            msg = "login token is unreadable"
            raise LoginNotVerifiedError(msg) from exc
        if not isinstance(header, dict) or not isinstance(payload, dict):
            msg = "login token is unreadable"
            raise LoginNotVerifiedError(msg)
        alg = header.get("alg")
        if alg not in SUPPORTED_ALGORITHMS:
            msg = f"login token algorithm {alg!r} is not supported"
            raise LoginNotVerifiedError(msg)
        signing_input = f"{h64}.{p64}".encode("ascii")
        sig = _b64url_decode(s64)
        if alg == "HS256":
            if not self._secret:
                msg = "HS256 login tokens need a configured shared secret"
                raise LoginNotVerifiedError(msg)
            ok = hmac.compare_digest(
                hmac.new(self._secret, signing_input, hashlib.sha256).digest(), sig
            )
        else:
            kid = header.get("kid") if isinstance(header.get("kid"), str) else None
            verify = _verify_rs256 if alg == "RS256" else _verify_es256
            ok = any(verify(signing_input, sig, k) for k in self._keys_for(kid, alg))
        if not ok:
            msg = "login token signature did not verify"
            raise LoginNotVerifiedError(msg)
        self._check_claims(payload)
        return payload

    def _check_claims(self, payload: Mapping[str, Any]) -> None:
        now = self._clock()
        if str(payload.get("iss", "")).rstrip("/") != self.issuer:
            msg = "login token is from another issuer"
            raise LoginNotVerifiedError(msg)
        aud = payload.get("aud")
        auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if not any(a in self.audiences for a in auds):
            msg = "login token is for another application (audience)"
            raise LoginNotVerifiedError(msg)
        exp = payload.get("exp")
        if not isinstance(exp, int | float) or now > exp + self.leeway:
            msg = "login token has expired"
            raise LoginNotVerifiedError(msg)
        nbf = payload.get("nbf")
        if isinstance(nbf, int | float) and now + self.leeway < nbf:
            msg = "login token is not valid yet"
            raise LoginNotVerifiedError(msg)

    def person(self, token: str) -> str:
        """The verified person for *token*, as the customer's database names them."""
        claims = self.verify_token(token)
        raw = _claim(claims, self.person_claim)
        if not isinstance(raw, str) or not raw.strip():
            msg = f"login token has no {self.person_claim!r} claim"
            raise LoginNotVerifiedError(msg)
        person = raw.strip()
        if self.person_map is not None:
            mapped = (
                self.person_map(person)
                if callable(self.person_map)
                else self.person_map.get(person)
            )
            if not isinstance(mapped, str) or not mapped.strip():
                msg = "the signed-in person has no match in this database"
                raise LoginNotVerifiedError(msg)
            person = mapped.strip()
        return person

    def resolver(self, token_arg: str = "login_token") -> Callable[..., str | None]:
        """An ``on_behalf_of`` resolver for ``@rac.guard`` reading the token from *token_arg*.

        Refuses (raises) when the token is missing or does not verify.
        """

        def _resolve(_args: tuple[Any, ...], kwargs: dict[str, Any]) -> str | None:
            token = kwargs.get(token_arg)
            if not isinstance(token, str) or not token:
                msg = f"no login token in {token_arg!r}"
                raise LoginNotVerifiedError(msg)
            return self.person(token)

        return _resolve


def _https_get_json(url: str) -> Any:
    import httpx

    if not url.lower().startswith("https://"):
        msg = "issuer URLs must use https"
        raise LoginNotVerifiedError(msg)
    try:
        resp = httpx.get(url, timeout=5.0, follow_redirects=False)
        resp.raise_for_status()
        return resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        msg = f"could not fetch issuer keys: {type(exc).__name__}"
        raise LoginNotVerifiedError(msg) from exc


__all__ = [
    "SUPPORTED_ALGORITHMS",
    "LoginNotVerifiedError",
    "OidcLoginVerifier",
]
