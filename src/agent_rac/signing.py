"""Ed25519 asymmetric approval signing and enforcement-time verification.

Enables cryptographic separation between the **human approval authority** (which
holds the Ed25519 private signing key — e.g. in an OS keychain, hardware key, or
separate approver service) and the **enforcement runtime** (`can_act`, `@rac.guard`,
`rac mcp-proxy`, `rac check`), which only holds the corresponding **public key(s)**.

When trusted approver public keys are configured, any grant written directly into
the Oxigraph store without a valid Ed25519 signature is ignored by enforcement.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_DOMAIN_PREFIX = b"agent-rac:approval:v1\n"
ENV_TRUSTED_PUBKEYS = "AGENT_RAC_TRUSTED_APPROVER_PUBKEYS"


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


def generate_approver_keypair() -> tuple[str, str, str]:
    """Generate a new Ed25519 approver keypair ``(private_pem, public_pem, key_id)``."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem, public_key_id(pub)


def load_private_key(source: str | bytes | Path | Ed25519PrivateKey) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM string/bytes, file path, or key object."""
    if isinstance(source, Ed25519PrivateKey):
        return source
    if isinstance(source, Path):
        raw = source.read_bytes()
    elif isinstance(source, bytes):
        raw = source
    else:
        s = source.strip()
        if "BEGIN" in s:
            raw = s.encode("utf-8")
        else:
            raw = Path(s).read_bytes()
    key = serialization.load_pem_private_key(raw, password=None)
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
        if "BEGIN" in s:
            raw = s.encode("utf-8")
        else:
            raw = Path(s).read_bytes()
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
            # Support concatenated PEM blocks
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
) -> bytes:
    """Build the canonical, domain-separated byte payload signed for a grant approval."""
    obj = {
        "grant_id": grant_id,
        "subject": subject,
        "action": action,
        "resource": resource,
        "approved_by": approved_by,
        "approved_at": _iso_utc(approved_at),
        "effective_from": _iso_utc(effective_from),
        "approved_effective_until": _iso_utc(approved_effective_until),
    }
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _DOMAIN_PREFIX + encoded


@runtime_checkable
class ApprovalSigner(Protocol):
    """Protocol for asymmetric human approval signers (PEM, OS keychain, hardware key, KMS)."""

    @property
    def key_id(self) -> str: ...

    def sign(self, payload: bytes) -> str:
        """Return a base64url-encoded signature over *payload*."""
        ...


class Ed25519Signer:
    """Local Ed25519 signer backed by a private key PEM or file."""

    def __init__(self, private_key: str | bytes | Path | Ed25519PrivateKey) -> None:
        self._private_key = load_private_key(private_key)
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


def verify_approval_signature(
    payload: bytes,
    signature_b64: str | None,
    *,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    key_id: str | None = None,
) -> bool:
    """Verify an Ed25519 approval signature against *trusted_keys*.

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
        # Key ID was specified but is NOT in trusted_keys -> reject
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
    "ENV_TRUSTED_PUBKEYS",
    "ApprovalSigner",
    "Ed25519Signer",
    "canonical_approval_payload",
    "generate_approver_keypair",
    "load_private_key",
    "load_public_key",
    "load_trusted_public_keys_from_env",
    "parse_trusted_public_keys",
    "public_key_id",
    "verify_approval_signature",
]
