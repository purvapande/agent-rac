"""Ed25519 asymmetric approval signing, signed revocation lists, and verification.

Enables cryptographic separation between the **human approval authority** (which
holds the Ed25519 private signing key — e.g. passphrase-encrypted PEM, OS keychain,
hardware key, or separate approver service) and the **enforcement runtime**
(`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`), which only holds the
corresponding **public key(s)**.

When trusted approver public keys are configured:
- Any unsigned grant, grant signed by an untrusted key, or grant tampered with
  directly in Oxigraph is ignored (`DENY`) by enforcement.
- Revocations and supersedes update a **Signed Monotonic Revocation List**
  (`SignedRevocationList`) with a strictly increasing sequence number. Deleting
  revocation triples or rolling back the revocation list fails closed (`DENY`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, Field

_DOMAIN_PREFIX = b"agent-rac:approval:v1\n"
_REVOCATION_DOMAIN_PREFIX = b"agent-rac:revocation-list:v1\n"

ENV_TRUSTED_PUBKEYS = "AGENT_RAC_TRUSTED_APPROVER_PUBKEYS"
ENV_REQUIRE_SIGNED = "AGENT_RAC_REQUIRE_SIGNED_APPROVALS"
ENV_MAX_APPROVAL_TTL = "AGENT_RAC_MAX_APPROVAL_TTL_SECONDS"
ENV_REVOCATION_WATERMARK = "AGENT_RAC_REVOCATION_WATERMARK_PATH"


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def public_key_id(pub: Ed25519PublicKey) -> str:
    """Return a stable fingerprint ID ``ed25519:<16-hex>`` for *pub*."""
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"


def generate_approver_keypair(
    *,
    passphrase: str | bytes | None = None,
) -> tuple[str, str, str]:
    """Generate a new Ed25519 approver keypair ``(private_pem, public_pem, key_id)``.

    Pass *passphrase* to encrypt the private key PEM with BestAvailableEncryption
    so an agent running as the same OS user cannot use the key file without the
    human's passphrase.
    """
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    if passphrase is not None:
        pw_bytes = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
        if not pw_bytes:
            msg = "passphrase must not be empty when provided"
            raise ValueError(msg)
        enc: serialization.KeySerializationEncryption = serialization.BestAvailableEncryption(
            pw_bytes
        )
    else:
        enc = serialization.NoEncryption()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    ).decode("utf-8")
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem, public_key_id(pub)


def is_encrypted_pem(source: str | bytes | Path) -> bool:
    """Return True if *source* appears to be a passphrase-encrypted PKCS8 PEM."""
    if isinstance(source, Path):
        text = source.read_text(encoding="utf-8", errors="ignore")
    elif isinstance(source, bytes):
        text = source.decode("utf-8", errors="ignore")
    else:
        s = source.strip()
        text = s if "BEGIN" in s else Path(s).read_text(encoding="utf-8", errors="ignore")
    return "BEGIN ENCRYPTED PRIVATE KEY" in text


def load_private_key(
    source: str | bytes | Path | Ed25519PrivateKey,
    *,
    passphrase: str | bytes | None = None,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM string/bytes, file path, or key object."""
    if isinstance(source, Ed25519PrivateKey):
        return source
    if isinstance(source, Path):
        raw = source.read_bytes()
    elif isinstance(source, bytes):
        raw = source
    else:
        s = source.strip()
        raw = s.encode("utf-8") if "BEGIN" in s else Path(s).read_bytes()
    pw_bytes = (
        passphrase.encode("utf-8")
        if isinstance(passphrase, str)
        else (bytes(passphrase) if passphrase is not None else None)
    )
    key = serialization.load_pem_private_key(raw, password=pw_bytes)
    if not isinstance(key, Ed25519PrivateKey):
        msg = f"Expected an Ed25519 private key, got {type(key).__name__}"
        raise TypeError(msg)
    return key


def load_public_key(source: str | bytes | Path | Ed25519PublicKey) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM string/bytes, file path, or key object."""
    if isinstance(source, Ed25519PublicKey):
        return source
    if isinstance(source, Path):
        raw = source.read_bytes()
    elif isinstance(source, bytes):
        raw = source
    else:
        s = source.strip()
        raw = s.encode("utf-8") if "BEGIN" in s else Path(s).read_bytes()
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        msg = f"Expected an Ed25519 public key, got {type(key).__name__}"
        raise TypeError(msg)
    return key


def parse_trusted_public_keys(
    sources: (
        str
        | bytes
        | Path
        | Ed25519PublicKey
        | Sequence[str | bytes | Path | Ed25519PublicKey]
        | Mapping[str, str | bytes | Path | Ed25519PublicKey]
        | None
    ),
) -> dict[str, Ed25519PublicKey]:
    """Normalize one or more Ed25519 public key sources into ``{key_id: Ed25519PublicKey}``."""
    if sources is None:
        return {}

    result: dict[str, Ed25519PublicKey] = {}
    if isinstance(sources, Mapping):
        for explicit_id, val in sources.items():
            pub = load_public_key(val)
            result[explicit_id] = pub
            result.setdefault(public_key_id(pub), pub)
        return result

    items: list[str | bytes | Path | Ed25519PublicKey]
    if isinstance(sources, (Path, bytes, Ed25519PublicKey)):
        items = [sources]
    elif isinstance(sources, str):
        s = sources.strip()
        if not s:
            return {}
        if "BEGIN PUBLIC KEY" in s:
            blocks = [
                f"{part.strip()}\n-----END PUBLIC KEY-----"
                for part in s.split("-----END PUBLIC KEY-----")
                if "BEGIN PUBLIC KEY" in part
            ]
            items = blocks
        else:
            items = [p.strip() for p in s.split(",") if p.strip()]
    else:
        items = list(sources)

    for item in items:
        pub = load_public_key(item)
        result[public_key_id(pub)] = pub
    return result


def load_trusted_public_keys_from_env(
    env_var: str = ENV_TRUSTED_PUBKEYS,
) -> dict[str, Ed25519PublicKey]:
    """Load trusted Ed25519 public keys from ``AGENT_RAC_TRUSTED_APPROVER_PUBKEYS``."""
    raw = (os.getenv(env_var) or "").strip()
    if not raw:
        return {}
    return parse_trusted_public_keys(raw)


def canonical_approval_payload(
    *,
    grant_id: str,
    subject: str,
    action: str,
    resource: str,
    approved_by: str,
    approved_at: datetime,
    effective_from: datetime | None,
    approved_effective_until: datetime | None,
    risk_level: str | None = None,
    sensitivity: str | None = None,
    status: str = "approved",
    store_id: str | None = None,
    execution_mode: str = "standing",
    include_execution_mode: bool = True,
    data_scope: str | None = None,
    step_conditions: str | None = None,
    param_constraints: str | None = None,
) -> bytes:
    """Build the canonical, domain-separated byte payload signed for a grant approval."""
    obj: dict[str, str | None] = {
        "grant_id": grant_id,
        "subject": subject,
        "action": action,
        "resource": resource,
        "approved_by": approved_by,
        "approved_at": _iso_utc(approved_at),
        "effective_from": _iso_utc(effective_from),
        "approved_effective_until": _iso_utc(approved_effective_until),
        "risk_level": risk_level,
        "sensitivity": sensitivity,
        "status": status,
        "store_id": store_id,
    }
    if include_execution_mode:
        obj["execution_mode"] = execution_mode
    if data_scope is not None:
        # Only scoped grants carry this key, so older signatures stay valid.
        obj["data_scope"] = data_scope
    if step_conditions is not None:
        # Only grants with step conditions carry this key, preserving backward compatibility.
        obj["step_conditions"] = step_conditions
    if param_constraints is not None:
        # Only grants with parameter constraints carry this key, preserving backward compatibility.
        obj["param_constraints"] = param_constraints
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _DOMAIN_PREFIX + encoded


def canonical_revocation_list_payload(
    *,
    sequence: int,
    updated_at: datetime,
    revoked_grants: Mapping[str, str],
    store_id: str | None = None,
) -> bytes:
    """Build the canonical, domain-separated byte payload for a SignedRevocationList."""
    obj = {
        "sequence": int(sequence),
        "updated_at": _iso_utc(updated_at),
        "revoked_grants": {k: revoked_grants[k] for k in sorted(revoked_grants)},
        "store_id": store_id,
    }
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _REVOCATION_DOMAIN_PREFIX + encoded


class SignedRevocationList(BaseModel):
    """Monotonic Ed25519-signed map of revoked/superseded ``{grant_id: iso_revoked_at}``."""

    sequence: int = Field(ge=1)
    updated_at: datetime
    revoked_grants: dict[str, str] = Field(default_factory=dict)
    store_id: str | None = None
    key_id: str
    signature: str

    def verify(
        self,
        trusted_keys: Mapping[str, Ed25519PublicKey],
        *,
        expected_store_id: str | None = None,
    ) -> bool:
        if expected_store_id is not None and self.store_id != expected_store_id:
            return False
        payload = canonical_revocation_list_payload(
            sequence=self.sequence,
            updated_at=self.updated_at,
            revoked_grants=self.revoked_grants,
            store_id=self.store_id,
        )
        return verify_approval_signature(
            payload,
            self.signature,
            trusted_keys=trusted_keys,
            key_id=self.key_id,
        )


@runtime_checkable
class ApprovalSigner(Protocol):
    """Protocol for asymmetric human approval signers (PEM, OS keychain, hardware key, KMS)."""

    @property
    def key_id(self) -> str: ...

    def sign(self, payload: bytes) -> str:
        """Return a base64url-encoded signature over *payload*."""
        ...


class Ed25519Signer:
    """Local Ed25519 signer backed by a private key PEM or file (optionally encrypted)."""

    def __init__(
        self,
        private_key: str | bytes | Path | Ed25519PrivateKey,
        *,
        passphrase: str | bytes | None = None,
    ) -> None:
        self._private_key = load_private_key(private_key, passphrase=passphrase)
        self._public_key = self._private_key.public_key()
        self._key_id = public_key_id(self._public_key)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def sign(self, payload: bytes) -> str:
        sig = self._private_key.sign(payload)
        return _b64u_encode(sig)


class CallbackApprovalSigner:
    """Adapter turning any external signing callback (OS keychain, hardware key, KMS) into an ``ApprovalSigner``."""

    def __init__(
        self,
        *,
        key_id: str,
        sign_fn: Callable[[bytes], bytes | str],
    ) -> None:
        self._key_id = key_id.strip()
        if not self._key_id:
            msg = "key_id must not be empty"
            raise ValueError(msg)
        self._sign_fn = sign_fn

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign(self, payload: bytes) -> str:
        raw = self._sign_fn(payload)
        if isinstance(raw, bytes):
            return _b64u_encode(raw)
        return raw.strip()


def sign_revocation_list(
    signer: ApprovalSigner,
    *,
    sequence: int,
    revoked_grants: Mapping[str, str],
    updated_at: datetime | None = None,
    store_id: str | None = None,
) -> SignedRevocationList:
    """Create and sign a new ``SignedRevocationList`` with *signer*."""
    ts = updated_at or datetime.now(UTC)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    ordered = {k: revoked_grants[k] for k in sorted(revoked_grants)}
    payload = canonical_revocation_list_payload(
        sequence=sequence,
        updated_at=ts,
        revoked_grants=ordered,
        store_id=store_id,
    )
    sig = signer.sign(payload)
    return SignedRevocationList(
        sequence=sequence,
        updated_at=ts,
        revoked_grants=ordered,
        store_id=store_id,
        key_id=signer.key_id,
        signature=sig,
    )


def verify_approval_signature(
    payload: bytes,
    signature_b64: str | None,
    *,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    key_id: str | None = None,
) -> bool:
    """Verify an Ed25519 signature against *trusted_keys*.

    Returns ``True`` iff *signature_b64* is a valid Ed25519 signature over *payload*
    produced by a key present in *trusted_keys*.
    """
    if not signature_b64 or not trusted_keys:
        return False
    try:
        sig_bytes = _b64u_decode(signature_b64.strip())
    except Exception:  # noqa: BLE001
        return False

    candidates: list[Ed25519PublicKey]
    if key_id and key_id in trusted_keys:
        candidates = [trusted_keys[key_id]]
    elif key_id:
        return False
    else:
        candidates = list(trusted_keys.values())

    for pub in candidates:
        try:
            pub.verify(sig_bytes, payload)
            return True
        except InvalidSignature:
            continue
    return False


__all__ = [
    "ENV_MAX_APPROVAL_TTL",
    "ENV_REQUIRE_SIGNED",
    "ENV_TRUSTED_PUBKEYS",
    "ApprovalSigner",
    "CallbackApprovalSigner",
    "Ed25519Signer",
    "SignedRevocationList",
    "canonical_approval_payload",
    "canonical_revocation_list_payload",
    "generate_approver_keypair",
    "is_encrypted_pem",
    "load_private_key",
    "load_public_key",
    "load_trusted_public_keys_from_env",
    "parse_trusted_public_keys",
    "public_key_id",
    "sign_revocation_list",
    "verify_approval_signature",
]
