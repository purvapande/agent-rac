"""Tests for OIDC login verification, person mapping and Setup A helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from agent_rac.identity import (
    LOGIN_EXPIRED,
    LOGIN_INVALID,
    LOGIN_UNSUPPORTED,
    PERSON_UNMAPPED,
    IdentityError,
    OidcLoginConfig,
    OidcVerifier,
    PersonMapper,
    VerifiedLogin,
    mint_supabase_jwt,
    postgres_role_statements,
    supabase_claims,
    supabase_session_statements,
)

ISSUER = "https://login.example.com"
AUD = "agent-rac"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TS = int(NOW.timestamp())


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64_int(n: int, size: int | None = None) -> str:
    size = size or (n.bit_length() + 7) // 8
    return b64(n.to_bytes(size, "big"))


# --- keys and tokens ----------------------------------------------------------


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def rsa_jwk(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    pub = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "n": b64_int(pub.n), "e": b64_int(pub.e)}


def ec_jwk(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    pub = key.public_key().public_numbers()
    return {"kty": "EC", "kid": kid, "crv": "P-256", "x": b64_int(pub.x, 32),
            "y": b64_int(pub.y, 32)}


def sign(key: Any, alg: str, signing_input: bytes) -> bytes:
    if alg == "RS256":
        return key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    if alg == "PS256":
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        return key.sign(signing_input, pss, hashes.SHA256())
    if alg == "ES256":
        r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    raise AssertionError(alg)


def make_token(
    key: Any,
    alg: str = "RS256",
    kid: str | None = "k1",
    *,
    claims: dict[str, Any] | None = None,
    drop: tuple[str, ...] = (),
    header_extra: dict[str, Any] | None = None,
) -> str:
    header: dict[str, Any] = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    header.update(header_extra or {})
    body = {"iss": ISSUER, "aud": AUD, "sub": "user-123", "iat": TS - 10, "exp": TS + 600}
    body.update(claims or {})
    for name in drop:
        body.pop(name, None)
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(body).encode())}"
    return f"{signing_input}.{b64(sign(key, alg, signing_input.encode()))}"


class FakeIdp:
    """Discovery + JWKS endpoints served through httpx.MockTransport."""

    def __init__(self, keys: list[dict[str, Any]], *, issuer: str = ISSUER,
                 jwks_uri: str = ISSUER + "/jwks") -> None:
        self.keys = keys
        self.issuer = issuer
        self.jwks_uri = jwks_uri
        self.jwks_body: bytes | None = None
        self.calls: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.calls.append(url)
        if url == ISSUER + "/.well-known/openid-configuration":
            return httpx.Response(200, json={"issuer": self.issuer, "jwks_uri": self.jwks_uri})
        if url == self.jwks_uri:
            body = self.jwks_body or json.dumps({"keys": self.keys}).encode()
            return httpx.Response(200, content=body)
        return httpx.Response(404)

    @property
    def jwks_calls(self) -> int:
        return sum(1 for c in self.calls if c == self.jwks_uri)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def make_verifier(idp: FakeIdp, clock: Clock | None = None, **cfg: Any) -> OidcVerifier:
    config = OidcLoginConfig(issuer=ISSUER, audience=AUD, **cfg)
    return OidcVerifier(config, http_client=idp.client(), clock=clock or Clock())


def code_of(verifier: OidcVerifier, token: str) -> str:
    with pytest.raises(IdentityError) as info:
        verifier.verify(token, at=NOW)
    return info.value.code


# --- happy paths ----------------------------------------------------------------


def test_rs256_happy_path(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    login = make_verifier(idp).verify(make_token(rsa_key), at=NOW)
    assert isinstance(login, VerifiedLogin)
    assert login.issuer == ISSUER
    assert login.subject == "user-123"
    assert login.expires_at == datetime.fromtimestamp(TS + 600, UTC)
    assert login.claims["aud"] == AUD


def test_es256_happy_path(ec_key: ec.EllipticCurvePrivateKey) -> None:
    idp = FakeIdp([ec_jwk(ec_key, "e1")])
    login = make_verifier(idp).verify(make_token(ec_key, "ES256", "e1"), at=NOW)
    assert login.subject == "user-123"


def test_ps256_happy_path(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    login = make_verifier(idp).verify(make_token(rsa_key, "PS256"), at=NOW)
    assert login.subject == "user-123"


def test_static_jwks_single_key_without_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    config = OidcLoginConfig(issuer=ISSUER, audience=[AUD, "other"],
                             jwks={"keys": [rsa_jwk(rsa_key, "k1")]})
    login = OidcVerifier(config).verify(make_token(rsa_key, kid=None), at=NOW)
    assert login.subject == "user-123"


def test_custom_person_claim(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp, person_claim="email")
    login = verifier.verify(make_token(rsa_key, claims={"email": "a@example.com"}), at=NOW)
    assert login.subject == "a@example.com"


def test_jwks_is_cached(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp)
    for _ in range(3):
        verifier.verify(make_token(rsa_key), at=NOW)
    assert idp.jwks_calls == 1


# --- refusals ---------------------------------------------------------------------


def test_wrong_signature(rsa_key: rsa.RSAPrivateKey, other_rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    assert code_of(make_verifier(idp), make_token(other_rsa_key)) == LOGIN_INVALID


def test_tampered_claims(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    header, _, sig = make_token(rsa_key).split(".")
    forged = b64(json.dumps({"iss": ISSUER, "aud": AUD, "sub": "admin", "exp": TS + 600}).encode())
    assert code_of(make_verifier(idp), f"{header}.{forged}.{sig}") == LOGIN_INVALID


def test_alg_none_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    header = b64(json.dumps({"alg": "none"}).encode())
    body = b64(json.dumps({"iss": ISSUER, "aud": AUD, "sub": "x", "exp": TS + 60}).encode())
    assert code_of(make_verifier(idp), f"{header}.{body}.") == LOGIN_UNSUPPORTED
    assert idp.calls == []


def test_hs256_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    header = b64(json.dumps({"alg": "HS256", "kid": "k1"}).encode())
    body = b64(json.dumps({"iss": ISSUER, "aud": AUD, "sub": "x", "exp": TS + 60}).encode())
    signing_input = f"{header}.{body}"
    sig = hmac.new(b"k" * 32, signing_input.encode(), hashlib.sha256).digest()
    assert code_of(make_verifier(idp), f"{signing_input}.{b64(sig)}") == LOGIN_UNSUPPORTED


def test_hs_alg_cannot_be_configured() -> None:
    with pytest.raises(ValueError):
        OidcLoginConfig(issuer=ISSUER, audience=AUD, allowed_algs=("HS256",))


def test_alg_not_allowed_for_issuer(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp, allowed_algs=("ES256",))
    assert code_of(verifier, make_token(rsa_key)) == LOGIN_INVALID


def test_malformed_tokens(rsa_key: rsa.RSAPrivateKey) -> None:
    verifier = make_verifier(FakeIdp([rsa_jwk(rsa_key, "k1")]))
    assert code_of(verifier, "a.b") == LOGIN_INVALID
    assert code_of(verifier, "not!b64.x.y") == LOGIN_INVALID
    assert code_of(verifier, "a.b.c.d.e") == LOGIN_UNSUPPORTED


def test_unknown_issuer(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, claims={"iss": "https://evil.example.com"})
    assert code_of(make_verifier(idp), token) == LOGIN_UNSUPPORTED
    assert idp.calls == []


def test_missing_issuer(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    assert code_of(make_verifier(idp), make_token(rsa_key, drop=("iss",))) == LOGIN_UNSUPPORTED


def test_discovery_issuer_mismatch(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")], issuer="https://login.example.com/")
    assert code_of(make_verifier(idp), make_token(rsa_key)) == LOGIN_UNSUPPORTED
    assert idp.jwks_calls == 0


def test_wrong_audience(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, claims={"aud": ["someone-else"]})
    assert code_of(make_verifier(idp), token) == LOGIN_INVALID


def test_expired(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, claims={"exp": TS - 61})
    assert code_of(make_verifier(idp), token) == LOGIN_EXPIRED


def test_expired_within_leeway_is_accepted(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, claims={"exp": TS - 30})
    assert make_verifier(idp).verify(token, at=NOW).subject == "user-123"


def test_max_token_age(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp, max_token_age_seconds=300)
    token = make_token(rsa_key, claims={"iat": TS - 1000})
    assert code_of(verifier, token) == LOGIN_EXPIRED


def test_nbf_in_future(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, claims={"nbf": TS + 3600})
    assert code_of(make_verifier(idp), token) == LOGIN_INVALID


def test_iat_in_future(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, claims={"iat": TS + 3600})
    assert code_of(make_verifier(idp), token) == LOGIN_INVALID


def test_missing_exp(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    assert code_of(make_verifier(idp), make_token(rsa_key, drop=("exp",))) == LOGIN_INVALID


def test_missing_person_claim(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    assert code_of(make_verifier(idp), make_token(rsa_key, drop=("sub",))) == LOGIN_INVALID


@pytest.mark.parametrize("bad", ["", "a\nb", "x" * 257, 42])
def test_malformed_person_claim(rsa_key: rsa.RSAPrivateKey, bad: Any) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    assert code_of(make_verifier(idp), make_token(rsa_key, claims={"sub": bad})) == LOGIN_INVALID


def test_crit_header_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    token = make_token(rsa_key, header_extra={"crit": ["exp"]})
    assert code_of(make_verifier(idp), token) == LOGIN_UNSUPPORTED


def test_ec_key_cannot_verify_rsa_alg(rsa_key: rsa.RSAPrivateKey,
                                      ec_key: ec.EllipticCurvePrivateKey) -> None:
    idp = FakeIdp([ec_jwk(ec_key, "k1")])
    assert code_of(make_verifier(idp), make_token(rsa_key)) == LOGIN_UNSUPPORTED


# --- key fetching -----------------------------------------------------------------


def test_unknown_kid_refetches_once_then_refuses(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp)
    assert code_of(verifier, make_token(rsa_key, kid="rotated")) == LOGIN_UNSUPPORTED
    assert idp.jwks_calls == 2  # initial fetch + one refetch


def test_unknown_kid_refetch_finds_rotated_key(rsa_key: rsa.RSAPrivateKey,
                                               other_rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp)
    verifier.verify(make_token(rsa_key), at=NOW)
    idp.keys.append(rsa_jwk(other_rsa_key, "k2"))
    assert verifier.verify(make_token(other_rsa_key, kid="k2"), at=NOW).subject == "user-123"
    assert idp.jwks_calls == 2


def test_refetch_rate_limited(rsa_key: rsa.RSAPrivateKey) -> None:
    clock = Clock()
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp, clock)
    bad = make_token(rsa_key, kid="nope")
    for _ in range(5):
        assert code_of(verifier, bad) == LOGIN_UNSUPPORTED
    assert idp.jwks_calls == 2
    clock.t += 61
    assert code_of(verifier, bad) == LOGIN_UNSUPPORTED
    assert idp.jwks_calls == 3


def test_cache_expiry_refetches(rsa_key: rsa.RSAPrivateKey) -> None:
    clock = Clock()
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    verifier = make_verifier(idp, clock)
    verifier.verify(make_token(rsa_key), at=NOW)
    clock.t += 3601
    verifier.verify(make_token(rsa_key), at=NOW)
    assert idp.jwks_calls == 2


def test_oversized_jwks_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")])
    idp.jwks_body = json.dumps(
        {"keys": [rsa_jwk(rsa_key, "k1")], "pad": "x" * (300 * 1024)}
    ).encode()
    assert code_of(make_verifier(idp), make_token(rsa_key)) == LOGIN_UNSUPPORTED


def test_non_https_jwks_uri_refused(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([rsa_jwk(rsa_key, "k1")], jwks_uri="http://login.example.com/jwks")
    assert code_of(make_verifier(idp), make_token(rsa_key)) == LOGIN_UNSUPPORTED
    assert idp.jwks_calls == 0


def test_symmetric_keys_in_jwks_are_ignored(rsa_key: rsa.RSAPrivateKey) -> None:
    idp = FakeIdp([{"kty": "oct", "kid": "k1", "k": b64(b"s" * 32)}])
    assert code_of(make_verifier(idp), make_token(rsa_key)) == LOGIN_UNSUPPORTED


def test_issuer_must_be_https() -> None:
    with pytest.raises(ValueError):
        OidcLoginConfig(issuer="http://login.example.com", audience=AUD)
    assert OidcLoginConfig(issuer="http://localhost:8080", audience=AUD)
    assert OidcLoginConfig(issuer="http://127.0.0.1:9000/realm", audience=AUD)


# --- person mapping -----------------------------------------------------------------


def _login(subject: str = "user-123") -> VerifiedLogin:
    return VerifiedLogin(issuer=ISSUER, subject=subject, claims={"sub": subject},
                         expires_at=NOW)


def test_person_mapper_mapping() -> None:
    mapper = PersonMapper(mapping={"user-123": "alice"})
    assert mapper.map(_login()) == "alice"
    with pytest.raises(IdentityError) as info:
        mapper.map(_login("stranger"))
    assert info.value.code == PERSON_UNMAPPED


def test_person_mapper_fn() -> None:
    mapper = PersonMapper(fn=lambda login: "db-" + login.subject if login.subject != "x" else None)
    assert mapper(_login()) == "db-user-123"
    with pytest.raises(IdentityError) as info:
        mapper(_login("x"))
    assert info.value.code == PERSON_UNMAPPED


def test_person_mapper_identity() -> None:
    assert PersonMapper(identity=True).map(_login()) == "user-123"


def test_person_mapper_requires_exactly_one_option() -> None:
    with pytest.raises(ValueError):
        PersonMapper()
    with pytest.raises(ValueError):
        PersonMapper(mapping={}, identity=True)


# --- Setup A helpers ----------------------------------------------------------------


def test_supabase_claims() -> None:
    claims = supabase_claims("uuid-1", extra={"email": "a@example.com"})
    assert claims == {"sub": "uuid-1", "role": "authenticated", "aud": "authenticated",
                      "email": "a@example.com"}
    with pytest.raises(ValueError):
        supabase_claims("uuid-1", extra={"sub": "someone-else"})
    with pytest.raises(ValueError):
        supabase_claims("uuid-1", role="service_role")


def test_supabase_session_statements() -> None:
    stmts = supabase_session_statements("uuid-1")
    assert stmts[0][0] == "SELECT set_config('request.jwt.claims', %s, true)"
    assert json.loads(stmts[0][1][0]) == {"sub": "uuid-1", "role": "authenticated",
                                          "aud": "authenticated"}
    assert stmts[1] == ('SET LOCAL ROLE "authenticated"', ())
    with pytest.raises(ValueError):
        supabase_session_statements("uuid-1", role='x"; DROP TABLE t; --')


def test_mint_supabase_jwt_verifies_with_secret() -> None:
    secret = "super-secret-jwt-token-with-at-least-32-characters"
    token = mint_supabase_jwt("uuid-1", secret, ttl_seconds=120, now=NOW)
    header_b64, body_b64, sig_b64 = token.split(".")
    expected = hmac.new(secret.encode(), f"{header_b64}.{body_b64}".encode(),
                        hashlib.sha256).digest()
    assert hmac.compare_digest(b64(expected), sig_b64)

    def decode(seg: str) -> dict[str, Any]:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))

    assert decode(header_b64) == {"alg": "HS256", "typ": "JWT"}
    body = decode(body_b64)
    assert body["sub"] == "uuid-1" and body["role"] == "authenticated"
    assert body["aud"] == "authenticated"
    assert body["exp"] - body["iat"] == 120 and body["iat"] == TS
    with pytest.raises(ValueError):
        mint_supabase_jwt("uuid-1", "short")


def test_minted_hs256_is_not_accepted_as_login(rsa_key: rsa.RSAPrivateKey) -> None:
    token = mint_supabase_jwt("uuid-1", "s" * 40, now=NOW)
    assert code_of(make_verifier(FakeIdp([rsa_jwk(rsa_key, "k1")])), token) == LOGIN_UNSUPPORTED


def test_postgres_role_statements() -> None:
    assert postgres_role_statements("app_user") == [('SET LOCAL ROLE "app_user"', ())]


@pytest.mark.parametrize(
    "role",
    ["postgres", "rds_superuser", "supabase_admin", "service_role", "pg_read_all_data",
     "Bad", "1abc", 'a"b', "a b", "", "x" * 64],
)
def test_postgres_role_statements_refuses(role: str) -> None:
    with pytest.raises(ValueError):
        postgres_role_statements(role)
