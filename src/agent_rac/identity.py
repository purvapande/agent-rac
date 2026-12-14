"""Prove who an agent works for, from a standard company login (OpenID Connect).

Agent RAC accepts only standard OIDC logins: a signed JWT (ID or access token)
from a configured issuer, verified against that issuer's published public keys.
Anything else is refused. A person name supplied by the agent is never trusted;
the person comes only from a verified claim, then through a ``PersonMapper``.

Also holds "Setup A" helpers for databases that already know their users
(Supabase / plain Postgres roles): they turn a mapped person into the claims or
statements the database needs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pydantic import BaseModel, ConfigDict, Field, field_validator

__all__ = [
    "LOGIN_EXPIRED",
    "LOGIN_INVALID",
    "LOGIN_UNSUPPORTED",
    "PERSON_UNMAPPED",
    "IdentityError",
    "OidcLoginConfig",
    "OidcVerifier",
    "PersonMapper",
    "VerifiedLogin",
    "mint_supabase_jwt",
    "postgres_role_statements",
    "supabase_claims",
    "supabase_session_statements",
]

LOGIN_INVALID = "LOGIN_INVALID"
LOGIN_EXPIRED = "LOGIN_EXPIRED"
LOGIN_UNSUPPORTED = "LOGIN_UNSUPPORTED"
PERSON_UNMAPPED = "PERSON_UNMAPPED"

MAX_TOKEN_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_JWKS_KEYS = 100
MAX_PERSON_CHARS = 256
MIN_RSA_BITS = 2048
REFETCH_MIN_INTERVAL_SECONDS = 60.0
HTTP_TIMEOUT = httpx.Timeout(5.0, connect=3.0)

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_FORBIDDEN_ROLES = frozenset(
    {
        "postgres",
        "rds_superuser",
        "rdsadmin",
        "supabase_admin",
        "supabase_auth_admin",
        "supabase_storage_admin",
        "service_role",
        "cloudsqlsuperuser",
        "azure_superuser",
    }
)

_RSA_PKCS1 = {"RS256": hashes.SHA256, "RS384": hashes.SHA384, "RS512": hashes.SHA512}
_RSA_PSS = {"PS256": hashes.SHA256, "PS384": hashes.SHA384, "PS512": hashes.SHA512}
# alg -> (curve name in JWK, curve, hash, coordinate size in bytes)
_ECDSA = {
    "ES256": ("P-256", ec.SECP256R1, hashes.SHA256, 32),
    "ES384": ("P-384", ec.SECP384R1, hashes.SHA384, 48),
    "ES512": ("P-521", ec.SECP521R1, hashes.SHA512, 66),
}
_SUPPORTED_ALGS = frozenset(_RSA_PKCS1) | frozenset(_RSA_PSS) | frozenset(_ECDSA)


class IdentityError(ValueError):
    """A login could not prove who the agent works for. ``code`` says why."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_local_http(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "http" and (parts.hostname or "") in _LOCAL_HOSTS


def _is_private_ip_literal(host: str) -> bool:
    """True for an IP-literal host that is not a public address (metadata, private, loopback).

    Covers canonical IPv4/IPv6 literals and non-canonical IPv4 forms that resolvers accept
    (decimal ``2852039166``, hex ``0xa9fea9fe``, octal ``012.0.0.1``, short ``127.1``); a
    malformed numeric host is refused. Ordinary host names are allowed (on-premises
    providers often use internal names).
    """
    import ipaddress

    from agent_rac.netsafety import (
        UnsafeHostError,
        _looks_numeric_ipv4,
        is_global_ip,
        parse_inet_aton,
    )

    candidate = host.strip("[]")
    try:
        return not is_global_ip(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if not _looks_numeric_ipv4(candidate):
        return False
    try:
        return not is_global_ip(parse_inet_aton(candidate))
    except UnsafeHostError:
        return True


def _is_allowed_url(url: str) -> bool:
    parts = urlsplit(url)
    if not parts.hostname or parts.username or parts.password:
        return False
    if parts.scheme == "https":
        return not _is_private_ip_literal(parts.hostname)
    return _is_local_http(url)


class OidcLoginConfig(BaseModel):
    """One trusted login provider (issuer) and what its tokens must look like."""

    model_config = ConfigDict(frozen=True)

    issuer: str
    audience: str | list[str]
    person_claim: str = "sub"
    jwks: dict[str, Any] | None = None
    allowed_algs: tuple[str, ...] = ("RS256", "RS384", "RS512", "PS256", "ES256", "ES384")
    leeway_seconds: int = Field(default=60, ge=0, le=600)
    max_token_age_seconds: int | None = Field(default=None, gt=0)

    @field_validator("issuer")
    @classmethod
    def _check_issuer(cls, v: str) -> str:
        parts = urlsplit(v)
        if not _is_allowed_url(v) or parts.query or parts.fragment:
            raise ValueError("issuer must be an https URL (http only for localhost)")
        return v

    @field_validator("audience")
    @classmethod
    def _check_audience(cls, v: str | list[str]) -> str | list[str]:
        values = [v] if isinstance(v, str) else v
        if not values or any(not isinstance(a, str) or not a for a in values):
            raise ValueError("audience must be a non-empty string or list of strings")
        return v

    @field_validator("person_claim")
    @classmethod
    def _check_person_claim(cls, v: str) -> str:
        if not v:
            raise ValueError("person_claim must not be empty")
        return v

    @field_validator("allowed_algs")
    @classmethod
    def _check_algs(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if not v:
            raise ValueError("allowed_algs must not be empty")
        bad = [a for a in v if a not in _SUPPORTED_ALGS]
        if bad:
            raise ValueError(f"unsupported or symmetric algorithms not allowed: {bad}")
        return tuple(v)

    @property
    def audiences(self) -> list[str]:
        return [self.audience] if isinstance(self.audience, str) else list(self.audience)


class VerifiedLogin(BaseModel):
    """A login whose signature and claims were verified."""

    model_config = ConfigDict(frozen=True)

    issuer: str
    subject: str
    claims: dict[str, Any]
    expires_at: datetime


# --- decoding helpers -------------------------------------------------------


def _b64url_decode(segment: str) -> bytes:
    if not _B64URL_RE.match(segment) or len(segment) % 4 == 1:
        raise IdentityError(LOGIN_INVALID, "token is not base64url encoded")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _json_object(raw: bytes, what: str, code: str = LOGIN_INVALID) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:
        raise IdentityError(code, f"{what} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise IdentityError(code, f"{what} must be a JSON object")
    return value


def _is_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return math.isfinite(value)


def _has_control_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in ("Cc", "Cf") for ch in value)


# --- key handling -----------------------------------------------------------


def _b64_int(jwk: Mapping[str, Any], name: str) -> int:
    value = jwk.get(name)
    if not isinstance(value, str) or not value:
        raise IdentityError(LOGIN_UNSUPPORTED, f"signing key is missing {name!r}")
    return int.from_bytes(_b64url_decode(value), "big")


def _public_key(jwk: Mapping[str, Any], alg: str) -> Any:
    """Build a cryptography public key from a JWK, checking it fits ``alg``."""
    if jwk.get("use") not in (None, "sig"):
        raise IdentityError(LOGIN_UNSUPPORTED, "signing key is not for signatures")
    if jwk.get("alg") not in (None, alg):
        raise IdentityError(LOGIN_UNSUPPORTED, "signing key is for a different algorithm")
    kty = jwk.get("kty")
    try:
        if alg in _RSA_PKCS1 or alg in _RSA_PSS:
            if kty != "RSA":
                raise IdentityError(LOGIN_UNSUPPORTED, "key type does not match algorithm")
            key = rsa.RSAPublicNumbers(_b64_int(jwk, "e"), _b64_int(jwk, "n")).public_key()
            if key.key_size < MIN_RSA_BITS:
                raise IdentityError(LOGIN_UNSUPPORTED, "RSA signing key is too small")
            return key
        crv_name, curve, _, size = _ECDSA[alg]
        if kty != "EC" or jwk.get("crv") != crv_name:
            raise IdentityError(LOGIN_UNSUPPORTED, "key type does not match algorithm")
        x_raw = _b64url_decode(str(jwk.get("x", "")))
        y_raw = _b64url_decode(str(jwk.get("y", "")))
        if len(x_raw) != size or len(y_raw) != size:
            raise IdentityError(LOGIN_UNSUPPORTED, "EC key coordinates have the wrong size")
        numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x_raw, "big"), int.from_bytes(y_raw, "big"), curve()
        )
        return numbers.public_key()
    except IdentityError:
        raise
    except (ValueError, TypeError) as exc:
        raise IdentityError(LOGIN_UNSUPPORTED, "signing key is malformed") from exc


def _verify_signature(key: Any, alg: str, signing_input: bytes, signature: bytes) -> None:
    try:
        if alg in _RSA_PKCS1:
            key.verify(signature, signing_input, padding.PKCS1v15(), _RSA_PKCS1[alg]())
        elif alg in _RSA_PSS:
            hash_alg = _RSA_PSS[alg]()
            pss = padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size)
            key.verify(signature, signing_input, pss, hash_alg)
        else:
            _, _, hash_cls, size = _ECDSA[alg]
            # JWS carries ECDSA signatures as raw r||s; cryptography wants DER.
            if len(signature) != 2 * size:
                raise InvalidSignature
            r = int.from_bytes(signature[:size], "big")
            s = int.from_bytes(signature[size:], "big")
            key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hash_cls()))
    except InvalidSignature as exc:
        raise IdentityError(LOGIN_INVALID, "signature does not verify") from exc


def _parse_jwks(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    keys = doc.get("keys")
    if not isinstance(keys, list) or len(keys) > MAX_JWKS_KEYS:
        raise IdentityError(LOGIN_UNSUPPORTED, "JWKS must hold a 'keys' list")
    # Symmetric ("oct") and unknown key types are dropped: never usable here.
    return [k for k in keys if isinstance(k, dict) and k.get("kty") in ("RSA", "EC")]


class _KeyCache:
    __slots__ = ("fetched_at", "keys", "last_refetch")

    def __init__(self, keys: list[dict[str, Any]], fetched_at: float) -> None:
        self.keys = keys
        self.fetched_at = fetched_at
        self.last_refetch = float("-inf")


# --- verifier ---------------------------------------------------------------


class OidcVerifier:
    """Verify OIDC logins (JWTs) from one or more configured issuers."""

    def __init__(
        self,
        configs: OidcLoginConfig | Iterable[OidcLoginConfig],
        *,
        http_client: httpx.Client | None = None,
        jwks_cache_seconds: int = 3600,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        items = [configs] if isinstance(configs, OidcLoginConfig) else list(configs)
        if not items:
            raise ValueError("at least one OidcLoginConfig is required")
        self._configs: dict[str, OidcLoginConfig] = {}
        for cfg in items:
            if cfg.issuer in self._configs:
                raise ValueError(f"duplicate issuer {cfg.issuer!r}")
            self._configs[cfg.issuer] = cfg
        self._http = http_client
        self._cache_seconds = jwks_cache_seconds
        self._clock = clock
        self._cache: dict[str, _KeyCache] = {}
        self._lock = threading.Lock()

    @property
    def issuers(self) -> list[str]:
        return list(self._configs)

    # -- network ------------------------------------------------------------

    def _get_json(self, url: str, what: str) -> dict[str, Any]:
        if not _is_allowed_url(url):
            raise IdentityError(LOGIN_UNSUPPORTED, f"{what} URL must be https")
        client = self._http or httpx.Client(timeout=HTTP_TIMEOUT)
        try:
            with client.stream(
                "GET", url, headers={"Accept": "application/json"}, follow_redirects=False,
                timeout=HTTP_TIMEOUT,
            ) as resp:
                if resp.status_code != 200:
                    raise IdentityError(
                        LOGIN_UNSUPPORTED, f"{what} returned HTTP {resp.status_code}"
                    )
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                    raise IdentityError(LOGIN_UNSUPPORTED, f"{what} response is too large")
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise IdentityError(LOGIN_UNSUPPORTED, f"{what} response is too large")
        except httpx.HTTPError as exc:
            raise IdentityError(LOGIN_UNSUPPORTED, f"could not fetch {what}") from exc
        finally:
            if self._http is None:
                client.close()
        return _json_object(bytes(body), what, LOGIN_UNSUPPORTED)

    def _fetch_keys(self, cfg: OidcLoginConfig) -> list[dict[str, Any]]:
        discovery_url = cfg.issuer.rstrip("/") + "/.well-known/openid-configuration"
        meta = self._get_json(discovery_url, "discovery document")
        if meta.get("issuer") != cfg.issuer:
            raise IdentityError(LOGIN_UNSUPPORTED, "discovery document names another issuer")
        jwks_uri = meta.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not _is_allowed_url(jwks_uri):
            raise IdentityError(LOGIN_UNSUPPORTED, "jwks_uri must be an https URL")
        # A remote (https) provider may not point key fetching at this machine.
        if cfg.issuer.startswith("https:") and _is_local_http(jwks_uri):
            raise IdentityError(
                LOGIN_UNSUPPORTED, "jwks_uri of an https issuer must also be https"
            )
        return _parse_jwks(self._get_json(jwks_uri, "JWKS"))

    def _keys(self, cfg: OidcLoginConfig, *, refresh: bool = False) -> list[dict[str, Any]]:
        if cfg.jwks is not None:
            return _parse_jwks(cfg.jwks)
        with self._lock:
            now = self._clock()
            entry = self._cache.get(cfg.issuer)
            if entry is not None:
                if not refresh and now - entry.fetched_at < self._cache_seconds:
                    return entry.keys
                # Unknown kid: refetch at most once per interval, so forged
                # tokens cannot make us hammer the identity provider.
                if refresh and now - entry.last_refetch < REFETCH_MIN_INTERVAL_SECONDS:
                    return entry.keys
            keys = self._fetch_keys(cfg)
            new_entry = _KeyCache(keys, now)
            if refresh:
                new_entry.last_refetch = now
            self._cache[cfg.issuer] = new_entry
            return keys

    def _select_key(self, cfg: OidcLoginConfig, header: Mapping[str, Any]) -> dict[str, Any]:
        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise IdentityError(LOGIN_INVALID, "kid must be a string")

        def pick(keys: list[dict[str, Any]]) -> dict[str, Any] | None:
            if kid is None:
                return keys[0] if len(keys) == 1 else None
            matches = [k for k in keys if k.get("kid") == kid]
            return matches[0] if len(matches) == 1 else None

        found = pick(self._keys(cfg))
        if found is None and cfg.jwks is None:
            found = pick(self._keys(cfg, refresh=True))
        if found is None:
            raise IdentityError(LOGIN_UNSUPPORTED, "no published signing key matches the token")
        return found

    # -- verification -------------------------------------------------------

    def verify(self, token: str, *, at: datetime | None = None) -> VerifiedLogin:
        """Verify ``token`` and return who it proves. Raises ``IdentityError``."""
        if not isinstance(token, str) or not token:
            raise IdentityError(LOGIN_INVALID, "token must be a non-empty string")
        if len(token) > MAX_TOKEN_BYTES:
            raise IdentityError(LOGIN_INVALID, "token is too large")
        parts = token.split(".")
        if len(parts) == 5:
            raise IdentityError(LOGIN_UNSUPPORTED, "encrypted tokens (JWE) are not supported")
        if len(parts) != 3:
            raise IdentityError(LOGIN_INVALID, "token is not a compact JWS")
        header_b64, payload_b64, sig_b64 = parts

        header = _json_object(_b64url_decode(header_b64), "token header")
        alg = header.get("alg")
        if not isinstance(alg, str):
            raise IdentityError(LOGIN_INVALID, "token header has no alg")
        if alg.lower() == "none" or alg.upper().startswith("HS") or alg not in _SUPPORTED_ALGS:
            raise IdentityError(LOGIN_UNSUPPORTED, f"algorithm {alg!r} is not a standard login")
        if "crit" in header:
            raise IdentityError(LOGIN_UNSUPPORTED, "critical header extensions are not supported")

        claims = _json_object(_b64url_decode(payload_b64), "token claims")
        iss = claims.get("iss")
        if not isinstance(iss, str) or not iss:
            raise IdentityError(LOGIN_UNSUPPORTED, "token has no issuer")
        cfg = self._configs.get(iss)
        if cfg is None:
            raise IdentityError(LOGIN_UNSUPPORTED, "token issuer is not configured")
        if alg not in cfg.allowed_algs:
            raise IdentityError(LOGIN_INVALID, f"algorithm {alg!r} is not allowed for issuer")

        signature = _b64url_decode(sig_b64)
        if not signature:
            raise IdentityError(LOGIN_INVALID, "token has no signature")
        key = _public_key(self._select_key(cfg, header), alg)
        _verify_signature(key, alg, f"{header_b64}.{payload_b64}".encode("ascii"), signature)

        expires_at = self._check_claims(cfg, claims, at)
        subject = claims.get(cfg.person_claim)
        if not isinstance(subject, str) or not subject.strip():
            raise IdentityError(LOGIN_INVALID, f"token has no {cfg.person_claim!r} claim")
        if len(subject) > MAX_PERSON_CHARS or _has_control_chars(subject):
            raise IdentityError(LOGIN_INVALID, f"{cfg.person_claim!r} claim is malformed")
        return VerifiedLogin(issuer=iss, subject=subject, claims=claims, expires_at=expires_at)

    @staticmethod
    def _check_claims(
        cfg: OidcLoginConfig, claims: Mapping[str, Any], at: datetime | None
    ) -> datetime:
        now_dt = at or datetime.now(UTC)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=UTC)
        now = now_dt.timestamp()
        leeway = cfg.leeway_seconds

        aud = claims.get("aud")
        token_auds = [aud] if isinstance(aud, str) else aud
        if not isinstance(token_auds, list) or not any(
            isinstance(a, str) and a in cfg.audiences for a in token_auds
        ):
            raise IdentityError(LOGIN_INVALID, "token is not for this audience")

        exp = claims.get("exp")
        if not _is_number(exp):
            raise IdentityError(LOGIN_INVALID, "token has no valid exp claim")
        if now >= exp + leeway:
            raise IdentityError(LOGIN_EXPIRED, "token has expired")
        for name in ("nbf", "iat"):
            value = claims.get(name)
            if value is None:
                continue
            if not _is_number(value):
                raise IdentityError(LOGIN_INVALID, f"{name} claim must be a number")
            if value > now + leeway:
                raise IdentityError(LOGIN_INVALID, f"token {name} is in the future")
        if cfg.max_token_age_seconds is not None:
            iat = claims.get("iat")
            if not _is_number(iat):
                raise IdentityError(LOGIN_INVALID, "token has no iat claim to check its age")
            if now - iat > cfg.max_token_age_seconds + leeway:
                raise IdentityError(LOGIN_EXPIRED, "token is older than allowed")
        try:
            return datetime.fromtimestamp(exp, UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise IdentityError(LOGIN_INVALID, "exp claim is out of range") from exc


# --- person mapping ---------------------------------------------------------


class PersonMapper:
    """Map a verified login to the value the database uses for that person.

    Set exactly one of ``mapping`` (login subject -> db value), ``fn`` or
    ``identity=True`` (use the subject as-is).
    """

    def __init__(
        self,
        *,
        mapping: Mapping[str, str] | None = None,
        fn: Callable[[VerifiedLogin], str | None] | None = None,
        identity: bool = False,
    ) -> None:
        chosen = sum([mapping is not None, fn is not None, bool(identity)])
        if chosen != 1:
            raise ValueError("set exactly one of mapping, fn or identity")
        self._mapping = dict(mapping) if mapping is not None else None
        self._fn = fn
        self._identity = bool(identity)

    def map(self, login: VerifiedLogin) -> str:
        if self._identity:
            person: Any = login.subject
        elif self._mapping is not None:
            person = self._mapping.get(login.subject)
        else:
            assert self._fn is not None
            person = self._fn(login)
        if not isinstance(person, str) or not person or _has_control_chars(person):
            raise IdentityError(PERSON_UNMAPPED, "login does not map to a known person")
        return person

    __call__ = map


# --- Setup A: databases that already know their users -------------------------


def _check_role(role: str) -> str:
    if not isinstance(role, str) or not _IDENT_RE.match(role):
        raise ValueError("role must be a lowercase SQL identifier ([a-z_][a-z0-9_]*)")
    if role in _FORBIDDEN_ROLES or role.startswith("pg_") or "superuser" in role:
        raise ValueError(f"refusing privileged database role {role!r}")
    return role


def _check_person(person: str) -> str:
    if (
        not isinstance(person, str)
        or not person.strip()
        or len(person) > MAX_PERSON_CHARS
        or _has_control_chars(person)
    ):
        raise ValueError("person must be a non-empty string without control characters")
    return person


def supabase_claims(
    person: str, *, role: str = "authenticated", extra: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Claims Supabase/PostgREST RLS policies read via ``auth.uid()`` / ``auth.jwt()``."""
    _check_person(person)
    _check_role(role)
    reserved = {"sub", "role", "aud", "exp", "iat"}
    if extra and reserved & set(extra):
        raise ValueError(f"extra must not set {sorted(reserved & set(extra))}")
    return {**(extra or {}), "sub": person, "role": role, "aud": "authenticated"}


def supabase_session_statements(
    person: str, role: str = "authenticated"
) -> list[tuple[str, tuple[Any, ...]]]:
    """Statements to run inside a transaction on a direct Postgres connection."""
    claims = supabase_claims(person, role=role)
    claims_json = json.dumps(claims, separators=(",", ":"), sort_keys=True)
    return [
        ("SELECT set_config('request.jwt.claims', %s, true)", (claims_json,)),
        (f'SET LOCAL ROLE "{role}"', ()),
    ]


def mint_supabase_jwt(
    person: str,
    secret: str | bytes,
    *,
    ttl_seconds: int = 300,
    role: str = "authenticated",
    now: datetime | None = None,
) -> str:
    """Mint a short-lived HS256 JWT with the customer's own project secret.

    For calling PostgREST as the person. Incoming logins are never verified
    with HS*; this is only for minting.
    """
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if len(key) < 32:
        raise ValueError("JWT secret must be at least 32 bytes")
    if not 1 <= ttl_seconds <= 3600:
        raise ValueError("ttl_seconds must be between 1 and 3600")
    issued = int((now or datetime.now(UTC)).timestamp())
    claims = {**supabase_claims(person, role=role), "iat": issued, "exp": issued + ttl_seconds}
    header = {"alg": "HS256", "typ": "JWT"}
    signing_input = ".".join(
        _b64url_encode(json.dumps(part, separators=(",", ":")).encode("utf-8"))
        for part in (header, claims)
    )
    sig = hmac.new(key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def postgres_role_statements(db_role: str) -> list[tuple[str, tuple[Any, ...]]]:
    """``SET LOCAL ROLE`` for databases where each person has their own role."""
    _check_role(db_role)
    return [(f'SET LOCAL ROLE "{db_role}"', ())]
