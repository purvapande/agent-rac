"""Tests for INT-03: OIDC / JWKS Enterprise SSO Auth Adapter."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from agent_rac.api.app import create_app
from agent_rac.api.auth import AuthAdapter, encode_hs256_jwt
from agent_rac.integrations.oidc import (
    JwksCache,
    OidcJwksAuthAdapter,
    build_rsa_jwk,
    sign_rs256_jwt,
)

# Deterministic 512-bit primes yielding two real 1024-bit RSA keypairs for fast,
# zero-dependency RS256 testing.
_P0 = 0xAA26D7604DD4CA58112E91CDD6CC2EF35A5EC961993E740C5D640B95B7F8D25E2DF0766C081D7780C8B699A587A358C4338FDFE348DF905C1D6B171C31F1AE17
_P1 = 0xF51BB3956ACD10A4F5F6F739848F611C76BAD76C26156D7EB0D4B9BF82D54FC844E0938C47DAEADC48165411383639F8D6F28303FC5C69C77B4214DEBDABB98F
_P2 = 0x8F68E2DF8D2C28946C680E2CFD5D2F3ADE43694CB1CAF65C9D66F7C59ABF1D6DBAE0D92CBBBDA43CFDE0A774CF8A866B8046FA190CFDDA3FDE77DB9898E9B1CD
_P3 = 0xEAA7C6A7DFC684F86F94D1AA6934064DAF6024515AF85423A0158B80924B805572166863CCFBB78B350EEFA101EF1FCA98CC3209B53CB0BC8935B1CB7AB4C579


def _make_rsa_keypair(p: int, q: int, kid: str) -> dict[str, Any]:
    e = 65537
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return {
        "n": n,
        "e": e,
        "d": d,
        "kid": kid,
        "jwk": build_rsa_jwk(n, e, kid),
    }


KEY_1 = _make_rsa_keypair(_P0, _P1, "rsa-key-1")
KEY_2 = _make_rsa_keypair(_P2, _P3, "rsa-key-2")

ISSUER = "https://idp.example.com/realms/acme"
JWKS_URI = "https://idp.example.com/realms/acme/protocol/openid-connect/certs"
AUDIENCE = "agent-rac-api"


def _make_request(token: str | None) -> Request:
    headers: list[tuple[bytes, bytes]] = []
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode("latin-1")))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/permissions/grants",
        "headers": headers,
    }
    return Request(scope)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_mock_oidc_client(
    jwks_state: dict[str, Any],
    call_counts: dict[str, int] | None = None,
) -> httpx.Client:
    counts = call_counts if call_counts is not None else {"discovery": 0, "jwks": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{ISSUER}/.well-known/openid-configuration":
            counts["discovery"] += 1
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "jwks_uri": JWKS_URI,
                },
            )
        if url == JWKS_URI:
            counts["jwks"] += 1
            return httpx.Response(200, json={"keys": list(jwks_state["keys"])})
        return httpx.Response(404, json={"error": "not found"})

    return httpx.Client(transport=httpx.MockTransport(_handler))


def test_oidc_discovery_and_rs256_verification() -> None:
    counts = {"discovery": 0, "jwks": 0}
    client = _make_mock_oidc_client({"keys": [KEY_1["jwk"]]}, counts)

    adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        http_client=client,
    )
    assert isinstance(adapter, AuthAdapter)

    now = int(time.time())
    token = sign_rs256_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "alice-oidc",
            "roles": ["security_admin", "reviewer"],
            "iat": now,
            "exp": now + 600,
        },
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )

    principal = adapter.authenticate(_make_request(token))
    assert principal is not None
    assert principal.user_id == "alice-oidc"
    assert principal.roles == ["security_admin", "reviewer"]
    assert principal.auth_method == "oidc"
    assert principal.claims["iss"] == ISSUER
    assert adapter.jwks_cache.jwks_uri == JWKS_URI
    assert counts == {"discovery": 1, "jwks": 1}

    # Second call uses cached JWKS without additional HTTP calls
    principal2 = adapter.authenticate(_make_request(token))
    assert principal2 is not None
    assert principal2.user_id == "alice-oidc"
    assert counts == {"discovery": 1, "jwks": 1}


def test_key_rotation_refreshes_jwks_on_unknown_kid_with_rate_limit() -> None:
    counts = {"discovery": 0, "jwks": 0}
    jwks_state = {"keys": [KEY_1["jwk"]]}
    client = _make_mock_oidc_client(jwks_state, counts)

    adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        http_client=client,
        cache_ttl_seconds=300.0,
        min_refresh_interval_seconds=60.0,
    )

    now = int(time.time())
    token_v1 = sign_rs256_jwt(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "alice", "exp": now + 300},
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(token_v1)) is not None
    assert counts == {"discovery": 1, "jwks": 1}

    # Rotate keys on the IdP: publish KEY_2 alongside KEY_1
    jwks_state["keys"] = [KEY_1["jwk"], KEY_2["jwk"]]

    token_v2 = sign_rs256_jwt(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "bob", "exp": now + 300},
        n=KEY_2["n"],
        d=KEY_2["d"],
        kid=KEY_2["kid"],
    )
    principal_v2 = adapter.authenticate(_make_request(token_v2))
    assert principal_v2 is not None
    assert principal_v2.user_id == "bob"
    assert counts == {"discovery": 1, "jwks": 2}

    # Rapid unknown kid flood must be rate-limited (no 3rd JWKS fetch)
    unknown_token = sign_rs256_jwt(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "mallory", "exp": now + 300},
        n=KEY_2["n"],
        d=KEY_2["d"],
        kid="unknown-kid-999",
    )
    assert adapter.authenticate(_make_request(unknown_token)) is None
    assert counts["jwks"] == 2


def test_rejects_invalid_signature_tampered_payload_expiry_issuer_audience_and_alg_none() -> None:
    adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks={"keys": [KEY_1["jwk"]]},
    )
    now = int(time.time())
    valid_claims = {
        "iss": ISSUER,
        "aud": [AUDIENCE, "other-service"],
        "sub": "alice",
        "exp": now + 300,
        "nbf": now - 10,
    }
    valid_token = sign_rs256_jwt(
        valid_claims,
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    # Sanity check: list audience containing AUDIENCE is accepted
    assert adapter.authenticate(_make_request(valid_token)) is not None

    # 1. Invalid signature (signed with KEY_2 private key but claiming KEY_1 kid)
    wrong_sig_token = sign_rs256_jwt(
        valid_claims,
        n=KEY_2["n"],
        d=KEY_2["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(wrong_sig_token)) is None

    # 2. Tampered payload with original signature
    header_b64, _payload_b64, sig_b64 = valid_token.split(".")
    tampered_payload_b64 = _b64url(
        json.dumps({**valid_claims, "sub": "superadmin"}, separators=(",", ":")).encode("utf-8")
    )
    tampered_token = f"{header_b64}.{tampered_payload_b64}.{sig_b64}"
    assert adapter.authenticate(_make_request(tampered_token)) is None

    # 3. Expired token
    expired_token = sign_rs256_jwt(
        {**valid_claims, "exp": now - 60},
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(expired_token)) is None

    # 4. Not yet valid (nbf in future)
    future_nbf_token = sign_rs256_jwt(
        {**valid_claims, "nbf": now + 600},
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(future_nbf_token)) is None

    # 5. Wrong issuer
    wrong_iss_token = sign_rs256_jwt(
        {**valid_claims, "iss": "https://evil.example.com"},
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(wrong_iss_token)) is None

    # 6. Wrong audience (string and list)
    wrong_aud_str = sign_rs256_jwt(
        {**valid_claims, "aud": "wrong-api"},
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(wrong_aud_str)) is None

    wrong_aud_list = sign_rs256_jwt(
        {**valid_claims, "aud": ["wrong-api", "another-api"]},
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    assert adapter.authenticate(_make_request(wrong_aud_list)) is None

    # 7. Disallowed algorithm: alg=none
    none_header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    none_payload = _b64url(json.dumps(valid_claims).encode("utf-8"))
    none_token = f"{none_header}.{none_payload}."
    assert adapter.authenticate(_make_request(none_token)) is None

    # 8. Disallowed algorithm: HS256 when adapter only allows RS256/ES256
    hs_token = encode_hs256_jwt(valid_claims, "some-secret", headers={"kid": KEY_1["kid"]})
    assert adapter.authenticate(_make_request(hs_token)) is None

    # 9. Constructor rejects alg="none" in allowed_algorithms
    with pytest.raises(ValueError, match="Unsupported JWT algorithms"):
        OidcJwksAuthAdapter(
            jwks={"keys": [KEY_1["jwk"]]},
            allowed_algorithms=("none",),
        )


def test_hs256_jwk_verification_when_explicitly_allowed() -> None:
    secret = b"enterprise-shared-hmac-secret-32b"
    hs_jwk = {
        "kty": "oct",
        "use": "sig",
        "alg": "HS256",
        "kid": "hmac-1",
        "k": _b64url(secret),
    }
    adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks={"keys": [hs_jwk]},
        allowed_algorithms=("HS256",),
    )
    now = int(time.time())
    token = encode_hs256_jwt(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "svc-bot", "roles": ["reader"], "exp": now + 300},
        secret,
        headers={"kid": "hmac-1"},
    )
    principal = adapter.authenticate(_make_request(token))
    assert principal is not None
    assert principal.user_id == "svc-bot"
    assert principal.roles == ["reader"]
    assert principal.auth_method == "oidc"


def test_custom_user_id_and_nested_role_claims() -> None:
    now = int(time.time())

    # Keycloak-style: email + realm_access.roles
    keycloak_adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks={"keys": [KEY_1["jwk"]]},
        user_id_claim="email",
        role_claim="realm_access.roles",
    )
    kc_token = sign_rs256_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "uuid-1234",
            "email": "alice@acme.io",
            "realm_access": {"roles": ["rac_admin", "grant_approver"]},
            "exp": now + 300,
        },
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    kc_principal = keycloak_adapter.authenticate(_make_request(kc_token))
    assert kc_principal is not None
    assert kc_principal.user_id == "alice@acme.io"
    assert kc_principal.roles == ["rac_admin", "grant_approver"]

    # Okta-style: preferred_username + groups
    okta_adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks={"keys": [KEY_1["jwk"]]},
        user_id_claim="preferred_username",
        role_claim="groups",
    )
    okta_token = sign_rs256_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "preferred_username": "bob@acme.io",
            "groups": ["Platform-Security", "SRE"],
            "exp": now + 300,
        },
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    okta_principal = okta_adapter.authenticate(_make_request(okta_token))
    assert okta_principal is not None
    assert okta_principal.user_id == "bob@acme.io"
    assert okta_principal.roles == ["Platform-Security", "SRE"]

    # Space-separated OAuth scope claim
    scope_adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks={"keys": [KEY_1["jwk"]]},
        role_claim="scope",
    )
    scope_token = sign_rs256_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "carol",
            "scope": "openid profile grants:approve",
            "exp": now + 300,
        },
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    scope_principal = scope_adapter.authenticate(_make_request(scope_token))
    assert scope_principal is not None
    assert scope_principal.roles == ["openid", "profile", "grants:approve"]


def test_fastapi_e2e_grants_list_and_approve_with_oidc_adapter(
    oxigraph_tmp_path: Path,
) -> None:
    client = _make_mock_oidc_client({"keys": [KEY_1["jwk"]]})
    adapter = OidcJwksAuthAdapter(
        issuer=ISSUER,
        audience=AUDIENCE,
        http_client=client,
        user_id_claim="email",
        role_claim="realm_access.roles",
    )
    app = create_app(auth_adapter=adapter)

    now = int(time.time())
    proposer_token = sign_rs256_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "email": "alice@acme.io",
            "realm_access": {"roles": ["developer"]},
            "exp": now + 600,
        },
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )
    approver_token = sign_rs256_jwt(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "email": "bob@acme.io",
            "realm_access": {"roles": ["security_admin"]},
            "exp": now + 600,
        },
        n=KEY_1["n"],
        d=KEY_1["d"],
        kid=KEY_1["kid"],
    )

    with TestClient(app) as tc:
        # Unauthenticated request -> 401
        unauth = tc.get("/api/permissions/grants")
        assert unauth.status_code == 401

        # Authenticated GET /api/permissions/grants -> 200
        initial = tc.get(
            "/api/permissions/grants",
            headers={"Authorization": f"Bearer {proposer_token}"},
        )
        assert initial.status_code == 200
        assert initial.json() == []

        # Propose a grant as alice@acme.io
        propose = tc.post(
            "/api/permissions/grants/propose",
            headers={"Authorization": f"Bearer {proposer_token}"},
            json={
                "subject": "support-agent",
                "action": "read",
                "resource": "table/tickets",
                "risk_level": "medium",
                "reasoning": "Read support tickets",
            },
        )
        assert propose.status_code == 201
        grant = propose.json()
        grant_id = grant["grant_id"]
        assert grant["proposed_by"] == "alice@acme.io"
        assert grant["status"] == "proposed"

        # Approve grant as bob@acme.io via POST /api/permissions/grants/{id}/approve
        approve = tc.post(
            f"/api/permissions/grants/{grant_id}/approve",
            headers={"Authorization": f"Bearer {approver_token}"},
            json={},
        )
        assert approve.status_code == 200
        approved = approve.json()
        assert approved["status"] == "approved"
        assert approved["approved_by"] == "bob@acme.io"

        # Verify grant is listed as approved
        listed = tc.get(
            "/api/permissions/grants",
            headers={"Authorization": f"Bearer {approver_token}"},
            params={"status": "approved"},
        )
        assert listed.status_code == 200
        assert [g["grant_id"] for g in listed.json()] == [grant_id]


def test_jwks_cache_validation_errors() -> None:
    with pytest.raises(ValueError, match="at least one of"):
        JwksCache()
    with pytest.raises(ValueError, match="non-negative"):
        JwksCache(jwks={"keys": []}, cache_ttl_seconds=-1)
    with pytest.raises(ValueError, match="non-negative"):
        JwksCache(jwks={"keys": []}, min_refresh_interval_seconds=-1)
