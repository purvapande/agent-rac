"""Asymmetric approval signing (FIPS 204 ML-DSA & Ed25519), signed revocation lists, and snapshots.

Enables cryptographic separation between the **human approval authority** (which
holds the private signing key — e.g. Cloud KMS, passphrase-encrypted PEM, OS
keychain, hardware key, or separate approver service) and the **enforcement
runtime** (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`,
`RemotePermissionClient`), which only holds the corresponding **public key(s)**.

Supported algorithms:
- **FIPS 204 Post-Quantum ML-DSA:** ``ml-dsa-65`` (default), ``ml-dsa-44``, ``ml-dsa-87``
- **Legacy Ed25519:** ``ed25519`` (retained for backwards compatibility with existing stores)

When trusted approver public keys are configured:
- Any unsigned grant, grant signed by an untrusted key, or grant tampered with
  directly in Oxigraph is ignored (`DENY`) by enforcement.
- Revocations and supersedes update a **Signed Monotonic Revocation List**
  (`SignedRevocationList`) with a strictly increasing sequence number. Deleting
  revocation triples or rolling back the revocation list fails closed (`DENY`).
- Short-TTL ``SignedPolicySnapshot`` bundles allow cloud-connected agents to
  verify cached standing grants offline/locally and fail closed on expiry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, Field

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA44PrivateKey,
        MLDSA44PublicKey,
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
        MLDSA87PrivateKey,
        MLDSA87PublicKey,
    )

    HAS_MLDSA = True
except ImportError:  # pragma: no cover - older cryptography without FIPS 204
    MLDSA44PrivateKey = None  # type: ignore[assignment,misc]
    MLDSA44PublicKey = None  # type: ignore[assignment,misc]
    MLDSA65PrivateKey = None  # type: ignore[assignment,misc]
    MLDSA65PublicKey = None  # type: ignore[assignment,misc]
    MLDSA87PrivateKey = None  # type: ignore[assignment,misc]
    MLDSA87PublicKey = None  # type: ignore[assignment,misc]
    HAS_MLDSA = False

DEFAULT_SIGNING_ALGORITHM = "ml-dsa-65" if HAS_MLDSA else "ed25519"
SUPPORTED_ALGORITHMS = (
    ("ml-dsa-65", "ml-dsa-44", "ml-dsa-87", "ed25519") if HAS_MLDSA else ("ed25519",)
)

ApproverPrivateKey = Any
ApproverPublicKey = Any

_PRIVATE_KEY_TYPES: tuple[type[Any], ...] = (
    (Ed25519PrivateKey, MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey)
    if HAS_MLDSA
    else (Ed25519PrivateKey,)
)
_PUBLIC_KEY_TYPES: tuple[type[Any], ...] = (
    (Ed25519PublicKey, MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey)
    if HAS_MLDSA
    else (Ed25519PublicKey,)
)

_DOMAIN_PREFIX = b"agent-rac:approval:v1\n"
_RUNTIME_DOMAIN_PREFIX = b"agent-rac:runtime-approval:v1\n"
_REVOCATION_DOMAIN_PREFIX = b"agent-rac:revocation-list:v1\n"
_SNAPSHOT_DOMAIN_PREFIX = b"agent-rac:policy-snapshot:v1\n"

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


def key_algorithm(key: ApproverPrivateKey | ApproverPublicKey) -> str:
    """Return canonical algorithm identifier for a supported key object."""
    if isinstance(key, (Ed25519PrivateKey, Ed25519PublicKey)):
        return "ed25519"
    if HAS_MLDSA:
        if isinstance(key, (MLDSA44PrivateKey, MLDSA44PublicKey)):
            return "ml-dsa-44"
        if isinstance(key, (MLDSA65PrivateKey, MLDSA65PublicKey)):
            return "ml-dsa-65"
        if isinstance(key, (MLDSA87PrivateKey, MLDSA87PublicKey)):
            return "ml-dsa-87"
    msg = f"Unsupported approver key type: {type(key).__name__}"
    raise TypeError(msg)


def public_key_id(pub: ApproverPublicKey) -> str:
    """Return a stable algorithm-tagged fingerprint ID ``<alg>:<16-hex>`` for *pub*."""
    alg = key_algorithm(pub)
    if alg == "ed25519":
        raw = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    else:
        raw = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    return f"{alg}:{hashlib.sha256(raw).hexdigest()[:16]}"


def generate_approver_keypair(
    *,
    algorithm: str = DEFAULT_SIGNING_ALGORITHM,
    passphrase: str | bytes | None = None,
) -> tuple[str, str, str]:
    """Generate a new approver keypair ``(private_pem, public_pem, key_id)``.

    Defaults to post-quantum **FIPS 204 ML-DSA-65** (``ml-dsa-65``) when
    supported by the installed ``cryptography`` library. Also supports
    ``ml-dsa-44``, ``ml-dsa-87``, and legacy ``ed25519``.

    Pass *passphrase* to encrypt the private key PEM with BestAvailableEncryption
    so an agent running as the same OS user cannot use the key file without the
    human's passphrase.
    """
    alg = algorithm.strip().lower()
    if alg == "ed25519":
        priv: ApproverPrivateKey = Ed25519PrivateKey.generate()
    elif alg in {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}:
        if not HAS_MLDSA:
            msg = (
                f"Algorithm {alg!r} (FIPS 204 ML-DSA) requires cryptography with "
                "OpenSSL 3.5+ ML-DSA support."
            )
            raise RuntimeError(msg)
        cls_map = {
            "ml-dsa-44": MLDSA44PrivateKey,
            "ml-dsa-65": MLDSA65PrivateKey,
            "ml-dsa-87": MLDSA87PrivateKey,
        }
        priv = cls_map[alg].generate()
    else:
        msg = (
            f"Unsupported signing algorithm {algorithm!r}. "
            f"Supported: {', '.join(SUPPORTED_ALGORITHMS)}"
        )
        raise ValueError(msg)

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
    source: str | bytes | Path | ApproverPrivateKey,
    *,
    passphrase: str | bytes | None = None,
) -> ApproverPrivateKey:
    """Load an ML-DSA or Ed25519 private key from a PEM string/bytes, file path, or key object."""
    if isinstance(source, _PRIVATE_KEY_TYPES):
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
    if not isinstance(key, _PRIVATE_KEY_TYPES):
        msg = f"Expected an ML-DSA or Ed25519 private key, got {type(key).__name__}"
        raise TypeError(msg)
    return key


def load_public_key(source: str | bytes | Path | ApproverPublicKey) -> ApproverPublicKey:
    """Load an ML-DSA or Ed25519 public key from a PEM string/bytes, file path, or key object."""
    if isinstance(source, _PUBLIC_KEY_TYPES):
        return source
    if isinstance(source, Path):
        raw = source.read_bytes()
    elif isinstance(source, bytes):
        raw = source
    else:
        s = source.strip()
        raw = s.encode("utf-8") if "BEGIN" in s else Path(s).read_bytes()
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, _PUBLIC_KEY_TYPES):
        msg = f"Expected an ML-DSA or Ed25519 public key, got {type(key).__name__}"
        raise TypeError(msg)
    return key


def parse_trusted_public_keys(
    sources: (
        str
        | bytes
        | Path
        | ApproverPublicKey
        | Sequence[str | bytes | Path | ApproverPublicKey]
        | Mapping[str, str | bytes | Path | ApproverPublicKey]
        | None
    ),
) -> dict[str, ApproverPublicKey]:
    """Normalize one or more ML-DSA / Ed25519 public key sources into ``{key_id: PublicKey}``."""
    if sources is None:
        return {}

    result: dict[str, ApproverPublicKey] = {}
    if isinstance(sources, Mapping):
        for explicit_id, val in sources.items():
            pub = load_public_key(val)
            result[explicit_id] = pub
            result.setdefault(public_key_id(pub), pub)
        return result

    items: list[str | bytes | Path | ApproverPublicKey]
    if isinstance(sources, (Path, bytes) + _PUBLIC_KEY_TYPES):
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
) -> dict[str, ApproverPublicKey]:
    """Load trusted ML-DSA / Ed25519 public keys from ``AGENT_RAC_TRUSTED_APPROVER_PUBKEYS``."""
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


def canonical_runtime_approval_payload(
    *,
    store_id: str,
    run_id: str,
    step_id: str,
    agent_id: str,
    action: str,
    resource: str,
    arguments_json: str,
    approved_by: str,
    approved_at: datetime,
) -> bytes:
    """Bytes signed for one approval of one call, including its exact arguments."""
    obj = {
        "store_id": store_id,
        "run_id": run_id,
        "step_id": step_id,
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "arguments": arguments_json,
        "approved_by": approved_by,
        "approved_at": _iso_utc(approved_at),
    }
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _RUNTIME_DOMAIN_PREFIX + encoded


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


def canonical_policy_snapshot_payload(
    *,
    tenant_id: str,
    agent_id: str,
    store_id: str,
    issued_at: datetime,
    expires_at: datetime,
    grants: Sequence[Mapping[str, Any]],
    revocation_sequence: int = 0,
) -> bytes:
    """Build the canonical, domain-separated byte payload for a SignedPolicySnapshot."""
    sorted_grants = sorted(grants, key=lambda g: str(g.get("grant_id", "")))
    obj = {
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "store_id": store_id,
        "issued_at": _iso_utc(issued_at),
        "expires_at": _iso_utc(expires_at),
        "grants": sorted_grants,
        "revocation_sequence": int(revocation_sequence),
    }
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _SNAPSHOT_DOMAIN_PREFIX + encoded


class SignedRevocationList(BaseModel):
    """Monotonic signed map of revoked/superseded ``{grant_id: iso_revoked_at}``."""

    sequence: int = Field(ge=1)
    updated_at: datetime
    revoked_grants: dict[str, str] = Field(default_factory=dict)
    store_id: str | None = None
    key_id: str
    signature: str

    def verify(
        self,
        trusted_keys: Mapping[str, ApproverPublicKey],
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


class SignedPolicySnapshot(BaseModel):
    """Short-TTL signed policy bundle for local fail-closed agent caching."""

    tenant_id: str
    agent_id: str
    store_id: str
    issued_at: datetime
    expires_at: datetime
    grants: list[dict[str, Any]] = Field(default_factory=list)
    revocation_list: SignedRevocationList | None = None
    key_id: str
    signature: str

    def is_expired(self, *, now: datetime | None = None) -> bool:
        ts = now or datetime.now(UTC)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        return ts >= exp

    def verify(
        self,
        trusted_keys: Mapping[str, ApproverPublicKey],
        *,
        expected_tenant_id: str | None = None,
        expected_agent_id: str | None = None,
        expected_store_id: str | None = None,
        min_revocation_sequence: int = 0,
        now: datetime | None = None,
    ) -> bool:
        if expected_tenant_id is not None and self.tenant_id != expected_tenant_id:
            return False
        if expected_agent_id is not None and self.agent_id != expected_agent_id:
            return False
        if expected_store_id is not None and self.store_id != expected_store_id:
            return False
        if self.is_expired(now=now):
            return False
        rev_seq = 0
        if self.revocation_list is not None:
            if not self.revocation_list.verify(trusted_keys, expected_store_id=self.store_id):
                return False
            rev_seq = self.revocation_list.sequence
        if rev_seq < min_revocation_sequence:
            return False
        payload = canonical_policy_snapshot_payload(
            tenant_id=self.tenant_id,
            agent_id=self.agent_id,
            store_id=self.store_id,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            grants=self.grants,
            revocation_sequence=rev_seq,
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


class LocalKeySigner:
    """Algorithm-agile local signer supporting FIPS 204 ML-DSA (44/65/87) and Ed25519."""

    def __init__(
        self,
        private_key: str | bytes | Path | ApproverPrivateKey,
        *,
        passphrase: str | bytes | None = None,
    ) -> None:
        self._private_key = load_private_key(private_key, passphrase=passphrase)
        self._public_key = self._private_key.public_key()
        self._algorithm = key_algorithm(self._public_key)
        self._key_id = public_key_id(self._public_key)

    @property
    def algorithm(self) -> str:
        return self._algorithm

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_key(self) -> ApproverPublicKey:
        return self._public_key

    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def sign(self, payload: bytes) -> str:
        sig = self._private_key.sign(payload)
        return _b64u_encode(sig)


class PassphraseError(PermissionError):
    """The passphrase is missing or wrong, so nothing was signed."""


class LockedKey:
    """A passphrase-protected key that stays locked. ``rac ui`` unlocks it for one request."""

    def __init__(self, path: str | Path) -> None:
        self._pem = Path(path).read_bytes()
        self._lock = threading.Lock()

    def unlock(self, passphrase: str) -> LocalKeySigner:
        if not passphrase:
            msg = "Enter your approval key passphrase."
            raise PassphraseError(msg)
        with self._lock:  # one guess at a time, each wrong one costs a second
            try:
                return LocalKeySigner(self._pem, passphrase=passphrase)
            except ValueError:
                time.sleep(1)
                msg = "Wrong passphrase. Nothing was approved."
                raise PassphraseError(msg) from None


class MLDSASigner(LocalKeySigner):
    """FIPS 204 Post-Quantum ML-DSA signer (ML-DSA-44 / ML-DSA-65 / ML-DSA-87)."""

    def __init__(
        self,
        private_key: str | bytes | Path | ApproverPrivateKey,
        *,
        passphrase: str | bytes | None = None,
    ) -> None:
        super().__init__(private_key, passphrase=passphrase)
        if not self._algorithm.startswith("ml-dsa-"):
            msg = f"MLDSASigner requires an ML-DSA private key, got {self._algorithm!r}"
            raise TypeError(msg)


class Ed25519Signer(LocalKeySigner):
    """Backwards-compatible local signer (accepts Ed25519 and ML-DSA private keys)."""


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


def sign_policy_snapshot(
    signer: ApprovalSigner,
    *,
    tenant_id: str,
    agent_id: str,
    store_id: str,
    grants: Sequence[Mapping[str, Any]],
    expires_at: datetime,
    issued_at: datetime | None = None,
    revocation_list: SignedRevocationList | None = None,
) -> SignedPolicySnapshot:
    """Create and sign a short-TTL ``SignedPolicySnapshot`` with *signer*."""
    ts = issued_at or datetime.now(UTC)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    exp = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=UTC)
    rev_seq = revocation_list.sequence if revocation_list is not None else 0
    grant_dicts = [dict(g) for g in grants]
    payload = canonical_policy_snapshot_payload(
        tenant_id=tenant_id,
        agent_id=agent_id,
        store_id=store_id,
        issued_at=ts,
        expires_at=exp,
        grants=grant_dicts,
        revocation_sequence=rev_seq,
    )
    sig = signer.sign(payload)
    return SignedPolicySnapshot(
        tenant_id=tenant_id,
        agent_id=agent_id,
        store_id=store_id,
        issued_at=ts,
        expires_at=exp,
        grants=grant_dicts,
        revocation_list=revocation_list,
        key_id=signer.key_id,
        signature=sig,
    )


def verify_approval_signature(
    payload: bytes,
    signature_b64: str | None,
    *,
    trusted_keys: Mapping[str, ApproverPublicKey],
    key_id: str | None = None,
) -> bool:
    """Verify an ML-DSA or Ed25519 signature against *trusted_keys*.

    Returns ``True`` iff *signature_b64* is a valid signature over *payload*
    produced by a key present in *trusted_keys*.
    """
    if not signature_b64 or not trusted_keys:
        return False
    try:
        sig_bytes = _b64u_decode(signature_b64.strip())
    except Exception:  # noqa: BLE001
        return False

    candidates: list[ApproverPublicKey]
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
    "DEFAULT_SIGNING_ALGORITHM",
    "ENV_MAX_APPROVAL_TTL",
    "ENV_REQUIRE_SIGNED",
    "ENV_REVOCATION_WATERMARK",
    "ENV_TRUSTED_PUBKEYS",
    "HAS_MLDSA",
    "SUPPORTED_ALGORITHMS",
    "ApprovalSigner",
    "ApproverPrivateKey",
    "ApproverPublicKey",
    "CallbackApprovalSigner",
    "Ed25519Signer",
    "LocalKeySigner",
    "LockedKey",
    "MLDSASigner",
    "PassphraseError",
    "SignedPolicySnapshot",
    "SignedRevocationList",
    "canonical_approval_payload",
    "canonical_policy_snapshot_payload",
    "canonical_revocation_list_payload",
    "generate_approver_keypair",
    "is_encrypted_pem",
    "key_algorithm",
    "load_private_key",
    "load_public_key",
    "load_trusted_public_keys_from_env",
    "parse_trusted_public_keys",
    "public_key_id",
    "sign_policy_snapshot",
    "sign_revocation_list",
    "verify_approval_signature",
]
