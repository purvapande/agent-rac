"""Oxigraph-backed permission graph."""

from __future__ import annotations

import logging
import os
import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

import pyoxigraph

from .audit import AuditEventType, write_audit_event
from .invariants import (
    _BASE,
    GRAPH_IRI,
    run_all_invariants,
    sparql_ask_bool,
)
from .models import PermissionTriple
from .sparql_store import HttpSparqlStore, SparqlStore

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

# ── Validation regexes ─────────────────────────────────────────────────────

_ID_RE = re.compile(r"^[a-zA-Z0-9_/@.-]+$")
_ACTION_RE = re.compile(r"^[a-zA-Z0-9_-]+$")

_MANAGED_BY_IRI = f"{_BASE}/permission/managedBy"

# ── IRI builders ───────────────────────────────────────────────────────────


def _agent_iri(agent_id: str) -> str:
    if not _ID_RE.match(agent_id):
        msg = f"Invalid agent_id: {agent_id!r}"
        raise ValueError(msg)
    return f"{_BASE}/agent/{agent_id}"


def _user_iri(user_id: str) -> str:
    if not _ID_RE.match(user_id):
        msg = f"Invalid user_id: {user_id!r}"
        raise ValueError(msg)
    return f"{_BASE}/user/{user_id}"


def _role_iri(role_name: str) -> str:
    if not _ID_RE.match(role_name):
        msg = f"Invalid role_name: {role_name!r}"
        raise ValueError(msg)
    return f"{_BASE}/role/{role_name}"


def _group_iri(group_name: str) -> str:
    """Resource group IRI.  group_name may contain hyphens."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", group_name):
        msg = f"Invalid group_name: {group_name!r}"
        raise ValueError(msg)
    return f"{_BASE}/resource/group/{group_name}"


def _subject_iri(subject: str) -> str:
    """Dispatch on prefix: user:, role:, else treat as agent id."""
    if subject.startswith("user:"):
        return _user_iri(subject.removeprefix("user:"))
    if subject.startswith("role:"):
        return _role_iri(subject.removeprefix("role:"))
    return _agent_iri(subject)


def _action_iri(action: str) -> str:
    if not _ACTION_RE.match(action):
        msg = f"Invalid action: {action!r}"
        raise ValueError(msg)
    return f"{_BASE}/permission/{action}"


_DISALLOWED_IRI_CHARS = frozenset('<>"{}|^`\\')
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cs", "Cf", "Co", "Cn", "Zl", "Zp"})


def _validate_resource_key(resource: str) -> str:
    cleaned = (resource or "").strip()
    if not cleaned:
        msg = "Invalid resource: must not be empty"
        raise ValueError(msg)
    if any(ch.isspace() or ord(ch) < 32 or ch in _DISALLOWED_IRI_CHARS for ch in cleaned):
        msg = f"Invalid resource (disallowed IRI characters): {resource!r}"
        raise ValueError(msg)
    # E4: DEL, C1 controls, lone surrogates, format (zero-width/bidi), private-use and
    # unassigned code points are never valid in a resource key.
    if any(unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES for ch in cleaned):
        msg = f"Invalid resource (disallowed control/format characters): {resource!r}"
        raise ValueError(msg)
    return cleaned


def _resource_iri(resource: str) -> str:
    """Map a short resource key to its full IRI.

    Supported prefixes / shortcuts:
      db.*             → dbwildcard
      http.*           → httpwildcard
      <category>/<id>  → resource/<category>/<id> (all 10 canonical categories + aliases + custom)
      res:feature/<id> → resource/feature/<id>
      <path with />    → resource/<path>/
      <bare name>      → resource/module/<name>
    """
    from .vocabulary import VOCABULARY

    resource = _validate_resource_key(resource)
    if resource == "db.*":
        return f"{_BASE}/resource/dbwildcard"
    if resource == "http.*":
        return f"{_BASE}/resource/httpwildcard"
    if resource.startswith("res:feature/"):
        tail = resource.removeprefix("res:feature/")
        return f"{_BASE}/resource/feature/{tail}"
    if "/" in resource:
        prefix, tail = resource.split("/", 1)
        low_prefix = prefix.lower()
        # Preserve legacy path shapes for directory-like src/ prefixes (trailing slash)
        if low_prefix == "src":
            norm = resource.rstrip("/")
            return f"{_BASE}/resource/{norm}/"
        if VOCABULARY.is_known_prefix(low_prefix):
            return f"{_BASE}/resource/{low_prefix}/{tail}"
        norm = resource.rstrip("/")
        return f"{_BASE}/resource/{norm}/"
    return f"{_BASE}/resource/module/{resource}"


def _resource_type(key: str) -> str:
    """Infer the ResourceMemberType name from a resource key string.

    Returns one of: "table", "database", "code_path", "script", "tool",
    "feature", "group", or canonical category / "module" (fallback).
    """
    if key.startswith("table/"):
        return "table"
    if key.startswith("db/"):
        return "database"
    if key.startswith("script/"):
        return "script"
    if key.startswith(("tool/", "mcp/")):
        return "tool"
    if key.startswith(("feature/", "res:feature/")):
        return "feature"
    if key.startswith("group/"):
        return "group"
    if key.startswith("src/") or (key.endswith("/") and "/" in key):
        return "code_path"
    if "/" in key:
        return "code_path"
    return "module"


def _strip_base(iri: str) -> str:
    """Return the path portion after the configured IRI base."""
    return iri.removeprefix(f"{_BASE}/")


# ── Store helper ───────────────────────────────────────────────────────────

def _named_graph_triple_count(store: pyoxigraph.Store) -> int:
    q = f"""
    SELECT (COUNT(*) AS ?c) WHERE {{
      GRAPH <{GRAPH_IRI}> {{ ?s ?p ?o }}
    }}
    """
    for row in store.query(q):
        term = row["c"]
        return int(term.value) if hasattr(term, "value") else int(str(term))
    return 0


def _term_value(term: Any) -> str:
    """Extract the string value from a pyoxigraph term (IRI or Literal)."""
    if hasattr(term, "value"):
        return str(term.value)
    return str(term)


def _optional_term(row: Any, key: str) -> str | None:
    """Return the string value of an OPTIONAL SPARQL binding, or None if unbound.

    pyoxigraph raises KeyError for unbound OPTIONAL variables; this normalises
    that to a ``None`` return value.
    """
    try:
        term = row[key]
        if term is None:
            return None
        return _term_value(term)
    except (KeyError, AttributeError):
        return None


# ── PermissionGraph ────────────────────────────────────────────────────────


class PermissionGraph:
    """RDF permission store backed by Oxigraph with SPARQL checks."""

    _store: ClassVar[SparqlStore | None] = None
    _stores_by_key: ClassVar[dict[str, SparqlStore]] = {}

    def __init__(
        self,
        *,
        store_path: str | Path | None = None,
        store_url: str | None = None,
        audit_model: type[Any] | None = None,
        trusted_approver_keys: Any = None,
        require_signed_approvals: bool | None = None,
        approval_signer: Any = None,
        max_approval_ttl_seconds: int | None = None,
        revocation_watermark_path: str | Path | None = None,
        store_id: str | None = None,
        decision_log_path: str | Path | None = None,
        decision_spool_path: str | Path | None = None,
        decision_log: Any = None,
        store: SparqlStore | None = None,
        tenant_id: str | None = None,
        tenant_namespace: Any = None,
    ) -> None:
        from .tenancy import TenantNamespace

        if (
            tenant_namespace is not None
            and tenant_id is not None
            and tenant_namespace.tenant_id != tenant_id
        ):
            msg = (
                f"Conflicting tenant_id={tenant_id!r} and "
                f"tenant_namespace.tenant_id={tenant_namespace.tenant_id!r}"
            )
            raise ValueError(msg)
        if tenant_namespace is not None:
            self._tenant_namespace: TenantNamespace | None = tenant_namespace
        elif tenant_id is not None:
            self._tenant_namespace = TenantNamespace(tenant_id=tenant_id, base_iri=_BASE)
        else:
            self._tenant_namespace = None
        self._explicit_store = store
        self._decision_log_path_arg = decision_log_path
        self._decision_spool_path_arg = decision_spool_path
        self._decision_log = decision_log
        self._store_path = store_path
        self._store_url = store_url
        self._audit_model = audit_model
        self._trusted_approver_keys_arg = trusted_approver_keys
        self._require_signed_approvals_arg = require_signed_approvals
        self._approval_signer = approval_signer
        self._max_approval_ttl_seconds_arg = max_approval_ttl_seconds
        self._store_id_arg = store_id.strip() if isinstance(store_id, str) and store_id.strip() else None
        self._cached_store_id: str | None = None
        wm_path = revocation_watermark_path
        if wm_path is None:
            from .signing import ENV_REVOCATION_WATERMARK

            env_wm = (os.getenv(ENV_REVOCATION_WATERMARK) or "").strip()
            if env_wm:
                wm_path = env_wm
        self._revocation_watermark_path_arg = Path(wm_path) if wm_path is not None else None
        self._revocation_watermark_corrupt: bool = False
        self._revocation_watermark_error: str | None = None
        self._revocation_high_water_mark: int = 0
        self._revocation_watermark_loaded_for: Path | None = None
        if self._revocation_watermark_path_arg is not None:
            self._revocation_high_water_mark = self._load_revocation_watermark()
        self._activity_store: Any = None
        self._error_log: Any = None
        self._enabled_runtime_invariants: set[str] = set()

    @property
    def error_log(self) -> Any:
        """Append-only graph validation & permission error log."""
        if self._error_log is None:
            from .shapes import GraphErrorLog

            _, store_url, resolved = self._store_cache_key()
            log_root = resolved if (store_url is None and resolved is not None) else None
            self._error_log = GraphErrorLog(log_root)
        return self._error_log

    def audit_shapes(self, *, record_to_log: bool = False) -> list[Any]:
        """Run SHACL-aligned structural and referential checks over the live store."""
        from .shapes import audit_store

        violations = audit_store(self.store)
        if record_to_log:
            for v in violations:
                self.error_log.record(v)
        return violations

    # Highest signed revocation list sequence seen by *any* PermissionGraph in this
    # process, per store (B12 cold start: a rolled-back list is refused even when a new
    # PermissionGraph instance is created without a watermark file).
    _process_revocation_seq: ClassVar[dict[str, int]] = {}

    @property
    def _revocation_watermark_path(self) -> Path | None:
        """External watermark file: the explicit path, else ``<store_path>.revocation-watermark``.

        HTTP (``store_url``) stores have no default location; with signing required and
        no explicit path, signed decisions fail closed.
        """
        if self._revocation_watermark_path_arg is not None:
            return self._revocation_watermark_path_arg
        _, store_url, resolved = self._store_cache_key()
        if store_url is not None or resolved is None:
            return None
        return resolved.parent / f"{resolved.name}.revocation-watermark"

    def _watermark_fail(self, reason: str) -> int:
        self._revocation_watermark_corrupt = True
        self._revocation_watermark_error = reason
        logger.error("Revocation watermark failure (failing closed): %s", reason)
        return 0

    def _load_revocation_watermark(self) -> int:
        """Read the external watermark file; any anomaly fails closed (B12).

        - path is a directory / unreadable / empty / non-integer / negative: corrupt;
        - missing file: 0 (cross-checked against the stored revocation list at
          evaluation time: a missing or zero watermark while the store holds a signed
          list with ``sequence > 0`` denies all signed decisions).
        """
        path = self._revocation_watermark_path
        self._revocation_watermark_loaded_for = path
        if path is None:
            return 0
        try:
            if path.is_dir():
                return self._watermark_fail(f"watermark path is a directory: {path}")
            if not path.exists():
                return 0
            raw = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            return self._watermark_fail(f"cannot read watermark file {path}: {exc}")
        if not raw:
            return self._watermark_fail(f"watermark file is empty: {path}")
        if not raw.isascii() or not raw.isdigit():
            return self._watermark_fail(f"watermark file is not a non-negative integer: {path}")
        return int(raw)

    def _current_watermark_state(self) -> tuple[bool, int, bool]:
        """Re-read the watermark file: ``(ok, value, file_present)``.

        Re-reading on every signed decision catches a watermark that was deleted,
        truncated or zeroed while this process was running.
        """
        path = self._revocation_watermark_path
        if path is None:
            return True, 0, False
        if self._revocation_watermark_corrupt:
            return False, 0, False
        present = path.exists() or path.is_symlink()
        val = self._load_revocation_watermark()
        if self._revocation_watermark_corrupt:
            return False, 0, present
        if self._revocation_high_water_mark > 0 and (not present or val < self._revocation_high_water_mark):
            # The file was deleted, zeroed or rolled back after we wrote/read a higher value.
            self._watermark_fail(
                f"watermark file {path} went backwards ({val} < {self._revocation_high_water_mark})"
                if present
                else f"watermark file {path} disappeared after sequence "
                f"{self._revocation_high_water_mark} was recorded"
            )
            return False, 0, present
        self._revocation_high_water_mark = max(self._revocation_high_water_mark, val)
        return True, val, present

    def _process_seq_key(self) -> str:
        t_part = f"|tenant:{self._tenant_namespace.tenant_id}" if self._tenant_namespace else ""
        try:
            return f"{self._store_cache_key()[0]}{t_part}|{self.store_id}"
        except Exception:  # noqa: BLE001
            return f"{self._store_cache_key()[0]}{t_part}"

    def _update_revocation_watermark(self, seq: int) -> None:
        key = self._process_seq_key()
        if seq > PermissionGraph._process_revocation_seq.get(key, 0):
            PermissionGraph._process_revocation_seq[key] = seq
        if seq > self._revocation_high_water_mark:
            self._revocation_high_water_mark = seq
            path = self._revocation_watermark_path
            if path is not None:
                try:
                    if path.is_dir():
                        self._watermark_fail(f"watermark path is a directory: {path}")
                        return
                    import tempfile

                    path.parent.mkdir(parents=True, exist_ok=True)
                    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8") as fh:
                            fh.write(str(seq))
                            fh.flush()
                            os.fsync(fh.fileno())
                        os.replace(tmp_name, path)
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
                except OSError as exc:
                    self._watermark_fail(f"cannot write watermark file {path}: {exc}")

    def init_revocation_watermark(self, sequence: int) -> None:
        """Operator action: record *sequence* as the trusted revocation watermark.

        Needed once when a watermark path is configured for a store that already holds
        a signed revocation list (``sequence > 0``); until then signed decisions deny.
        """
        if sequence < 0:
            msg = "sequence must be non-negative"
            raise ValueError(msg)
        self._revocation_watermark_corrupt = False
        self._revocation_watermark_error = None
        self._revocation_high_water_mark = 0
        self._update_revocation_watermark(sequence)
        if self._revocation_watermark_corrupt:
            msg = self._revocation_watermark_error or "cannot write revocation watermark"
            raise RuntimeError(msg)

    def _resolve_signature_policy(self) -> tuple[bool, dict[str, Any], int | None]:
        """Return ``(require_signed, trusted_keys_map, max_approval_ttl_seconds)``."""
        from .signing import (
            ENV_MAX_APPROVAL_TTL,
            ENV_REQUIRE_SIGNED,
            load_trusted_public_keys_from_env,
            parse_trusted_public_keys,
        )

        if self._trusted_approver_keys_arg is not None:
            keys = parse_trusted_public_keys(self._trusted_approver_keys_arg)
        else:
            keys = load_trusted_public_keys_from_env()

        env_require = (os.getenv(ENV_REQUIRE_SIGNED) or "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if self._require_signed_approvals_arg is not None:
            require = bool(self._require_signed_approvals_arg)
        else:
            require = bool(keys) or env_require

        max_ttl = self._max_approval_ttl_seconds_arg
        if max_ttl is None:
            raw_ttl = (os.getenv(ENV_MAX_APPROVAL_TTL) or "").strip()
            if raw_ttl:
                max_ttl = int(raw_ttl)
        return require, keys, max_ttl

    def assert_signing_configured(self) -> None:
        """Fail fast if signed approvals are required but cannot be enforced safely.

        Raises ``RuntimeError`` when no trusted public keys are configured, when no
        revocation watermark location exists (HTTP store without an explicit
        ``--revocation-watermark``), or when the watermark file is unusable (directory,
        empty, non-integer, negative).
        """
        require, keys, _ = self._resolve_signature_policy()
        if require and not keys:
            msg = (
                "Signed approvals are required (--require-signed / "
                "AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true), but no trusted Ed25519 public keys "
                "are configured. Set AGENT_RAC_TRUSTED_APPROVER_PUBKEYS or pass --trusted-pubkeys."
            )
            raise RuntimeError(msg)
        if require:
            if self._revocation_watermark_path is None:
                msg = (
                    "Signed approvals are required but no revocation watermark path is "
                    "configured (set --revocation-watermark or "
                    "AGENT_RAC_REVOCATION_WATERMARK_PATH); refusing to start because a "
                    "rolled-back revocation list could not be detected."
                )
                raise RuntimeError(msg)
            ok, _, _ = self._current_watermark_state()
            if not ok:
                msg = (
                    "Revocation watermark is unusable; refusing to start: "
                    f"{self._revocation_watermark_error}"
                )
                raise RuntimeError(msg)

    def _store_cache_key(self) -> tuple[str, str | None, Path | None]:
        store_url = self._store_url or os.getenv("PERMISSION_STORE_URL")
        if self._store_path is None and store_url:
            clean_url = store_url.rstrip("/")
            return f"url:{clean_url}", clean_url, None
        path_str = self._store_path or os.getenv("OXIGRAPH_STORE_PATH") or "/data/oxigraph"
        resolved = Path(path_str).resolve()
        return f"path:{resolved}", None, resolved

    @property
    def tenant_id(self) -> str | None:
        return self._tenant_namespace.tenant_id if self._tenant_namespace is not None else None

    @property
    def tenant_namespace(self) -> Any:
        return self._tenant_namespace

    def _wrap_tenant_store(self, raw_store: SparqlStore) -> SparqlStore:
        if self._tenant_namespace is None:
            return raw_store
        from .tenancy import TenantScopedSparqlStore

        if (
            isinstance(raw_store, TenantScopedSparqlStore)
            and raw_store.namespace == self._tenant_namespace
        ):
            return raw_store
        return TenantScopedSparqlStore(raw_store, self._tenant_namespace)

    def _ensure_store(self) -> SparqlStore:
        if self._explicit_store is not None:
            return self._wrap_tenant_store(self._explicit_store)
        # Backward compatibility: if a test fixture reset PermissionGraph._store = None, clear the cache
        if PermissionGraph._store is None and PermissionGraph._stores_by_key:
            PermissionGraph._stores_by_key.clear()
        key, store_url, resolved_path = self._store_cache_key()
        cached = PermissionGraph._stores_by_key.get(key)
        if cached is not None:
            PermissionGraph._store = cached
            return self._wrap_tenant_store(cached)
        # Keep open store cache bounded so RocksDB does not exhaust open file descriptors
        while len(PermissionGraph._stores_by_key) >= 8:
            oldest_key = next(iter(PermissionGraph._stores_by_key))
            del PermissionGraph._stores_by_key[oldest_key]
        if store_url is not None:
            logger.info(
                "Permission graph served over SPARQL HTTP at %s",
                store_url,
            )
            http_store = HttpSparqlStore(store_url)
            PermissionGraph._stores_by_key[key] = http_store
            PermissionGraph._store = http_store
            return self._wrap_tenant_store(http_store)
        assert resolved_path is not None
        resolved_path.mkdir(parents=True, exist_ok=True)
        store = pyoxigraph.Store(path=str(resolved_path))
        if self._tenant_namespace is None:
            graph = pyoxigraph.NamedNode(GRAPH_IRI)
            has_data = _named_graph_triple_count(store) > 0
            ttl_path = Path(__file__).resolve().parent / "initial_graph.ttl"
            if not has_data and ttl_path.is_file():
                data = ttl_path.read_text(encoding="utf-8")
                if _BASE != "urn:agent-rac":
                    data = data.replace("urn:agent-rac", _BASE)
                for triple in pyoxigraph.parse(data, format=pyoxigraph.RdfFormat.TURTLE):
                    store.add(
                        pyoxigraph.Quad(
                            triple.subject,
                            triple.predicate,
                            triple.object,
                            graph,
                        ),
                    )
                logger.info("Loaded initial permission graph from %s", ttl_path)
        PermissionGraph._stores_by_key[key] = store
        PermissionGraph._store = store
        return self._wrap_tenant_store(store)

    @classmethod
    def reset_store_for_tests(cls) -> None:
        """Clear cached stores (tests only)."""
        cls._store = None
        cls._stores_by_key.clear()

    @property
    def store(self) -> SparqlStore:
        return self._ensure_store()

    @property
    def store_id(self) -> str:
        """Return a stable UUID identifying this permission store (for B13 cross-store signature binding)."""
        if self._store_id_arg is not None:
            return self._store_id_arg
        if self._cached_store_id is not None:
            return self._cached_store_id

        import uuid

        meta_iri = f"{_BASE}/store-meta"
        pred_iri = f"{_BASE}/grant/prop/storeId"
        q = f"""
        SELECT ?sid WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{meta_iri}> <{pred_iri}> ?sid .
          }}
        }}
        """
        values = [_term_value(row["sid"]) for row in self.store.query(q)]
        if values:
            self._cached_store_id = values[0]
            return self._cached_store_id

        new_sid = str(uuid.uuid4())
        self.store.add(
            pyoxigraph.Quad(
                pyoxigraph.NamedNode(meta_iri),
                pyoxigraph.NamedNode(pred_iri),
                pyoxigraph.Literal(new_sid),
                pyoxigraph.NamedNode(GRAPH_IRI),
            )
        )
        self._cached_store_id = new_sid
        return new_sid

    # ── Permission checks ──────────────────────────────────────────────────

    def can(self, subject: str, action: str, resource: str) -> bool:
        """Check if *subject* can perform *action* on *resource*.

        Supports two-hop role inheritance:
            user:{id}  --has_role-->  role:{name}  --{action}-->  resource
        """
        try:
            s = _subject_iri(subject)
            p = _action_iri(action)
            o = _resource_iri(resource)
        except (ValueError, TypeError, UnicodeError):
            # E4: malformed subject/action/resource (controls, surrogates, IRI-unsafe
            # characters) is a deny, never an exception.
            return False
        has_role_iri = _action_iri("has_role")
        q = f"""
        ASK WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            {{ <{s}> <{p}> <{o}> . }}
            UNION
            {{ <{s}> <{has_role_iri}> ?role .
               ?role <{p}> <{o}> . }}
          }}
        }}
        """
        try:
            return sparql_ask_bool(self.store, q)
        except (ValueError, UnicodeError):
            return False

    # ── Read helpers ───────────────────────────────────────────────────────

    def get_permissions(self, subject: str) -> list[PermissionTriple]:
        """Return direct permission triples for *subject* (no role inheritance)."""
        s = _subject_iri(subject)
        q = f"""
        SELECT ?p ?o WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{s}> ?p ?o .
            FILTER NOT EXISTS {{ <{s}> ?p ?o . FILTER(isLiteral(?o)) }}
          }}
        }}
        """
        out: list[PermissionTriple] = []
        for row in self.store.query(q):
            pred_iri = _term_value(row["p"])
            obj_iri = _term_value(row["o"])
            # Skip label triples and has_member triples (metadata, not permissions)
            if "rdf-schema" in pred_iri or "has_member" in pred_iri:
                continue
            pred = pred_iri.rsplit("/", maxsplit=1)[-1]
            obj = _strip_base(obj_iri).removeprefix("resource/")
            out.append(PermissionTriple(subject=subject, predicate=pred, object=obj))
        return out

    def get_user_features(self, subject: str, action: str | None = None) -> list[dict[str, str]]:
        """Return features accessible to *subject* (direct + via role).

        Returns a list of dicts: {feature, label, action}.
        If *action* is given only that action is returned; otherwise all actions.
        """
        s = _subject_iri(subject)
        has_role_iri = _action_iri("has_role")
        label_iri = "http://www.w3.org/2000/01/rdf-schema#label"
        feature_prefix = f"{_BASE}/resource/feature/"
        action_filter = f'FILTER(STR(?p) = "{_action_iri(action)}")' if action else ""
        q = f"""
        SELECT DISTINCT ?p ?feat ?lbl WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            {{
              <{s}> ?p ?feat .
            }}
            UNION
            {{
              <{s}> <{has_role_iri}> ?role .
              ?role ?p ?feat .
            }}
            FILTER(STRSTARTS(STR(?feat), "{feature_prefix}"))
            {action_filter}
            OPTIONAL {{ ?feat <{label_iri}> ?lbl }}
          }}
        }}
        """
        out: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for row in self.store.query(q):
            p_val = _term_value(row["p"])
            feat_val = _term_value(row["feat"])
            lbl_val = _optional_term(row, "lbl") or ""
            act = p_val.rsplit("/", maxsplit=1)[-1]
            feat_name = feat_val.removeprefix(feature_prefix)
            key = (act, feat_name)
            if key not in seen:
                seen.add(key)
                out.append({"feature": feat_name, "label": lbl_val, "action": act})
        return out

    def list_all_subjects(self) -> list[dict[str, str]]:
        """Return every distinct subject in the graph with its type."""
        q = f"""
        SELECT DISTINCT ?s WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?s ?p ?o .
            FILTER(isIRI(?s))
          }}
        }}
        """
        agent_base = f"{_BASE}/agent/"
        user_base = f"{_BASE}/user/"
        role_base = f"{_BASE}/role/"
        out: list[dict[str, str]] = []
        for row in self.store.query(q):
            iri = _term_value(row["s"])
            if iri.startswith(agent_base):
                subject_type = "agent"
                name = iri.removeprefix(agent_base)
            elif iri.startswith(user_base):
                subject_type = "user"
                name = iri.removeprefix(user_base)
            elif iri.startswith(role_base):
                subject_type = "role"
                name = iri.removeprefix(role_base)
            else:
                continue
            out.append({"iri": iri, "type": subject_type, "name": name})
        return out

    def list_user_types(self) -> list[dict[str, Any]]:
        """Return all role nodes with their feature-action assignments.

        Roles with no feature-action triples (e.g. role:user baseline) are
        included via their rdfs:label triple so the admin always sees them.
        """
        role_base = f"{_BASE}/role/"
        feature_prefix = f"{_BASE}/resource/feature/"
        label_iri = "http://www.w3.org/2000/01/rdf-schema#label"
        q = f"""
        SELECT DISTINCT ?role ?lbl ?act ?feat ?flbl WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?role <{label_iri}> ?lbl .
            FILTER(STRSTARTS(STR(?role), "{role_base}"))
            OPTIONAL {{
              ?role ?act ?feat .
              FILTER(STRSTARTS(STR(?feat), "{feature_prefix}"))
              OPTIONAL {{ ?feat <{label_iri}> ?flbl }}
            }}
          }}
        }}
        ORDER BY ?role ?feat
        """
        roles: dict[str, dict[str, Any]] = {}
        for row in self.store.query(q):
            role_iri = _term_value(row["role"])
            role_name = role_iri.removeprefix(role_base)
            label = _optional_term(row, "lbl") or role_name
            if role_name not in roles:
                roles[role_name] = {
                    "name": role_name,
                    "label": label,
                    "features": {},
                    "managed_by": self.managed_by(role_name),
                }
            feat_raw = _optional_term(row, "feat")
            act_raw = _optional_term(row, "act")
            if feat_raw and act_raw:
                feat_name = feat_raw.removeprefix(feature_prefix)
                feat_label = _optional_term(row, "flbl") or feat_name
                act = act_raw.rsplit("/", maxsplit=1)[-1]
                feats = roles[role_name]["features"]
                if feat_name not in feats:
                    feats[feat_name] = {"name": feat_name, "label": feat_label, "actions": []}
                if act not in feats[feat_name]["actions"]:
                    feats[feat_name]["actions"].append(act)
        return list(roles.values())

    def list_resource_groups(self) -> list[dict[str, Any]]:
        """Return all resource group nodes with their members and agent permissions."""
        group_prefix = f"{_BASE}/resource/group/"
        label_iri = "http://www.w3.org/2000/01/rdf-schema#label"
        has_member_iri = _action_iri("has_member")
        agent_base = f"{_BASE}/agent/"
        q_groups = f"""
        SELECT DISTINCT ?grp ?lbl WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?grp ?p ?o .
            FILTER(STRSTARTS(STR(?grp), "{group_prefix}"))
            OPTIONAL {{ ?grp <{label_iri}> ?lbl }}
          }}
        }}
        """
        groups: dict[str, dict[str, Any]] = {}
        for row in self.store.query(q_groups):
            grp_iri = _term_value(row["grp"])
            grp_name = grp_iri.removeprefix(group_prefix)
            label = _optional_term(row, "lbl") or grp_name
            groups[grp_name] = {"name": grp_name, "label": label, "members": [], "agents": []}

        for grp_name, grp in groups.items():
            grp_iri = f"{group_prefix}{grp_name}"
            # Members
            q_m = f"""
            SELECT ?member WHERE {{
              GRAPH <{GRAPH_IRI}> {{
                <{grp_iri}> <{has_member_iri}> ?member .
              }}
            }}
            """
            for row in self.store.query(q_m):
                member_iri = _term_value(row["member"])
                key = _strip_base(member_iri).removeprefix("resource/")
                # Strip trailing slash for keys that have one (code_path IRIs)
                name = key.rstrip("/")
                # Extract just the name portion after the prefix separator
                if "/" in name:
                    name = name.split("/", 1)[1]
                grp["members"].append(
                    {"type": _resource_type(key), "name": name, "key": key.rstrip("/")}
                )
            # Agent permissions
            q_a = f"""
            SELECT DISTINCT ?agent ?act WHERE {{
              GRAPH <{GRAPH_IRI}> {{
                ?agent ?act <{grp_iri}> .
                FILTER(STRSTARTS(STR(?agent), "{agent_base}"))
              }}
            }}
            """
            agent_perms: dict[str, list[str]] = {}
            for row in self.store.query(q_a):
                agent_name = _term_value(row["agent"]).removeprefix(agent_base)
                act = _term_value(row["act"]).rsplit("/", maxsplit=1)[-1]
                if agent_name not in agent_perms:
                    agent_perms[agent_name] = []
                agent_perms[agent_name].append(act)
            grp["agents"] = [{"agent": a, "actions": acts} for a, acts in agent_perms.items()]
        return list(groups.values())

    def list_agents(self) -> list[str]:
        """Return slugs for all agent subjects present in the graph."""
        agent_base = f"{_BASE}/agent/"
        q = f"""
        SELECT DISTINCT ?agent WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?agent ?p ?o .
            FILTER(STRSTARTS(STR(?agent), "{agent_base}"))
          }}
        }}
        """
        out: list[str] = []
        for row in self.store.query(q):
            slug = _term_value(row["agent"]).removeprefix(agent_base)
            if slug and slug not in out:
                out.append(slug)
        return sorted(out)

    # ── Agent profiles (onboarding metadata; never used in access decisions) ──

    AGENT_PROFILE_FIELDS: ClassVar[tuple[str, ...]] = (
        "display_name",
        "purpose",
        "owner",
        "runtime",
        "workspace_root",
        "data_leak_protection",
        "status",
        "deactivated_at",
        "deactivated_by",
        "deactivated_reason",
        "updated_by",
        "updated_at",
    )

    @staticmethod
    def _profile_pred(field: str) -> str:
        return f"{_BASE}/profile/{field}"

    def set_agent_profile(self, agent_id: str, *, updated_by: str, **fields: str | None) -> dict[str, str]:
        """Store descriptive metadata for an agent (name, purpose, owner, runtime, ...).

        Profiles are descriptive only: no access decision reads them. Unknown fields are
        refused; values are single-line text up to 500 characters. ``None`` or empty
        clears a field.
        """
        from datetime import UTC, datetime

        slug = agent_id.removeprefix("agent:")
        s_iri = _agent_iri(slug)
        unknown = set(fields) - set(self.AGENT_PROFILE_FIELDS)
        if unknown:
            msg = f"Unknown profile field(s): {sorted(unknown)}"
            raise ValueError(msg)
        values = dict(fields)
        values["updated_by"] = updated_by
        values["updated_at"] = datetime.now(UTC).isoformat()
        add: list[pyoxigraph.Quad] = []
        remove: list[pyoxigraph.Quad] = []
        graph = pyoxigraph.NamedNode(GRAPH_IRI)
        subj = pyoxigraph.NamedNode(s_iri)
        for field, raw in values.items():
            pred = pyoxigraph.NamedNode(self._profile_pred(field))
            remove.extend(self.store.quads_for_pattern(subj, pred, None, graph))
            text = (raw or "").strip()
            if not text:
                continue
            if len(text) > 500 or any(
                ord(ch) < 32 or unicodedata.category(ch) in ("Cf", "Cs", "Co") for ch in text
            ):
                msg = f"Invalid value for {field}: single-line text up to 500 characters"
                raise ValueError(msg)
            add.append(pyoxigraph.Quad(subj, pred, pyoxigraph.Literal(text), graph))
        self._apply_mutation_atomic(add_quads=add, remove_quads=remove, check_invariants=False)
        return self.get_agent_profile(slug)

    def get_agent_profile(self, agent_id: str) -> dict[str, str]:
        """Return the stored profile fields for *agent_id* (empty dict if none)."""
        slug = agent_id.removeprefix("agent:")
        subj = pyoxigraph.NamedNode(_agent_iri(slug))
        graph = pyoxigraph.NamedNode(GRAPH_IRI)
        out: dict[str, str] = {}
        for field in self.AGENT_PROFILE_FIELDS:
            pred = pyoxigraph.NamedNode(self._profile_pred(field))
            for q in self.store.quads_for_pattern(subj, pred, None, graph):
                out[field] = _term_value(q.object)
        return out

    def can_delete_agent(self, agent_id: str) -> tuple[bool, str]:
        """Return ``(True, '')`` only if the agent has zero grants and zero audit logs ever."""
        from .decision_log import search_records

        slug = agent_id.removeprefix("agent:")
        full_id = f"agent:{slug}"
        grants = self.list_grants(subject=full_id)
        if grants:
            return (
                False,
                f"Agent has {len(grants)} recorded grant(s); deactivate it instead to preserve audit history.",
            )
        logs = search_records(self.decision_log, agent_id=full_id)
        if logs:
            return (
                False,
                "Agent has recorded decision/audit logs; deactivate it instead to preserve audit history.",
            )
        return True, ""

    def delete_agent(self, agent_id: str, *, actor_id: str) -> bool:
        """Permanently delete an agent profile ONLY if it has never had grants or logs."""
        slug = agent_id.removeprefix("agent:")
        ok, reason = self.can_delete_agent(slug)
        if not ok:
            raise ValueError(reason)
        subj = pyoxigraph.NamedNode(_agent_iri(slug))
        graph = pyoxigraph.NamedNode(GRAPH_IRI)
        remove: list[pyoxigraph.Quad] = []
        for field in self.AGENT_PROFILE_FIELDS:
            pred = pyoxigraph.NamedNode(self._profile_pred(field))
            remove.extend(self.store.quads_for_pattern(subj, pred, None, graph))
        if remove:
            self._apply_mutation_atomic(add_quads=[], remove_quads=remove, check_invariants=False)
        return bool(remove)

    def deactivate_agent(
        self,
        agent_id: str,
        *,
        actor_id: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Mark an agent inactive and revoke all active grants while preserving audit logs."""
        from datetime import UTC, datetime

        slug = agent_id.removeprefix("agent:")
        full_id = f"agent:{slug}"
        rev_reason = (reason or "").strip() or "Agent deactivated"
        revoked = 0
        for g in self.list_grants(subject=full_id, status="approved"):
            self.revoke_grant(g.grant_id, actor_id=actor_id, reason=rev_reason)
            revoked += 1
        profile = self.set_agent_profile(
            slug,
            updated_by=actor_id,
            status="inactive",
            deactivated_at=datetime.now(UTC).isoformat(),
            deactivated_by=actor_id,
            deactivated_reason=rev_reason[:500],
        )
        return {
            "agent_id": full_id,
            "status": "inactive",
            "revoked_count": revoked,
            "profile": profile,
        }

    def reactivate_agent(self, agent_id: str, *, actor_id: str) -> dict[str, Any]:
        """Mark an inactive agent active again (previously revoked grants remain revoked)."""
        slug = agent_id.removeprefix("agent:")
        full_id = f"agent:{slug}"
        profile = self.set_agent_profile(
            slug,
            updated_by=actor_id,
            status="active",
            deactivated_at=None,
            deactivated_by=None,
            deactivated_reason=None,
        )
        return {
            "agent_id": full_id,
            "status": "active",
            "profile": profile,
        }

    def list_agent_group_permissions(self, agent_id: str) -> list[dict[str, Any]]:
        """Return all resource groups the agent has permissions on.

        Returns a list of dicts: [{group, label, actions}].
        """
        agent_iri = _agent_iri(agent_id)
        group_prefix = f"{_BASE}/resource/group/"
        label_iri = "http://www.w3.org/2000/01/rdf-schema#label"
        q = f"""
        SELECT ?grp ?act ?lbl WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{agent_iri}> ?act ?grp .
            FILTER(STRSTARTS(STR(?grp), "{group_prefix}"))
            OPTIONAL {{ ?grp <{label_iri}> ?lbl }}
          }}
        }}
        """
        groups: dict[str, dict[str, Any]] = {}
        for row in self.store.query(q):
            grp_iri = _term_value(row["grp"])
            grp_name = grp_iri.removeprefix(group_prefix)
            act = _term_value(row["act"]).rsplit("/", maxsplit=1)[-1]
            label = _optional_term(row, "lbl") or grp_name
            if grp_name not in groups:
                groups[grp_name] = {"group": grp_name, "label": label, "actions": []}
            if act not in groups[grp_name]["actions"]:
                groups[grp_name]["actions"].append(act)
        return list(groups.values())

    def list_group_members(self, group_name: str) -> list[str]:
        """Return the resource key strings that are members of *group_name*."""
        grp_iri = _group_iri(group_name)
        has_member_iri = _action_iri("has_member")
        q = f"""
        SELECT ?member WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{grp_iri}> <{has_member_iri}> ?member .
          }}
        }}
        """
        out: list[str] = []
        for row in self.store.query(q):
            member_iri = _term_value(row["member"])
            key = _strip_base(member_iri).removeprefix("resource/")
            out.append(key.rstrip("/"))
        return out

    def get_user_type_assignments(self, user_id: str) -> list[str]:
        """Return role names assigned to *user_id*."""
        s = _user_iri(user_id)
        has_role_iri = _action_iri("has_role")
        role_base = f"{_BASE}/role/"
        q = f"""
        SELECT ?role WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{s}> <{has_role_iri}> ?role .
          }}
        }}
        """
        return [
            _term_value(row["role"]).removeprefix(role_base)
            for row in self.store.query(q)
        ]

    def count_users_for_role(self, role_name: str) -> int:
        """Count distinct users that have *role_name* assigned."""
        role_iri = _role_iri(role_name)
        has_role_iri = _action_iri("has_role")
        user_base = f"{_BASE}/user/"
        q = f"""
        SELECT (COUNT(DISTINCT ?user) AS ?c) WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?user <{has_role_iri}> <{role_iri}> .
            FILTER(STRSTARTS(STR(?user), "{user_base}"))
          }}
        }}
        """
        for row in self.store.query(q):
            return int(_term_value(row["c"]))
        return 0

    def managed_by(self, role_name: str) -> str | None:
        """Return the perm:managedBy marker for a role ('seed'|'admin'|None)."""
        role_iri = _role_iri(role_name)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        for quad in self.store.quads_for_pattern(
            pyoxigraph.NamedNode(role_iri),
            pyoxigraph.NamedNode(_MANAGED_BY_IRI),
            None,
            graph_node,
        ):
            return _term_value(quad.object)
        return None

    def set_managed_by(self, role_name: str, value: str) -> None:
        """Set/replace the single perm:managedBy marker triple for a role."""
        if value not in ("seed", "admin"):
            raise ValueError(f"invalid managed_by value: {value!r}")
        role_iri = _role_iri(role_name)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        for quad in list(
            self.store.quads_for_pattern(
                pyoxigraph.NamedNode(role_iri),
                pyoxigraph.NamedNode(_MANAGED_BY_IRI),
                None,
                graph_node,
            )
        ):
            self.store.remove(quad)
        self.store.add(
            pyoxigraph.Quad(
                pyoxigraph.NamedNode(role_iri),
                pyoxigraph.NamedNode(_MANAGED_BY_IRI),
                pyoxigraph.Literal(value),
                graph_node,
            )
        )

    # ── Write helpers ──────────────────────────────────────────────────────

    def _make_quad(self, s_iri: str, p_iri: str, o_iri: str) -> pyoxigraph.Quad:
        return pyoxigraph.Quad(
            pyoxigraph.NamedNode(s_iri),
            pyoxigraph.NamedNode(p_iri),
            pyoxigraph.NamedNode(o_iri),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )

    def _make_label_quad(self, s_iri: str, label: str) -> pyoxigraph.Quad:
        return pyoxigraph.Quad(
            pyoxigraph.NamedNode(s_iri),
            pyoxigraph.NamedNode("http://www.w3.org/2000/01/rdf-schema#label"),
            pyoxigraph.Literal(label),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )

    def _apply_mutation_atomic(
        self,
        *,
        add_quads: list[pyoxigraph.Quad] | None = None,
        remove_quads: list[pyoxigraph.Quad] | None = None,
        check_invariants: bool = True,
    ) -> None:
        """Apply quad removals/additions and roll back atomically if any invariant fails (A4)."""
        to_remove = list(remove_quads or [])
        to_add = list(add_quads or [])
        # Track only quads not already present so rollback doesn't delete pre-existing triples
        actually_added: list[pyoxigraph.Quad] = []
        removed_set = set(to_remove)
        for q in to_remove:
            self.store.remove(q)
        for q in to_add:
            if q in removed_set or q not in self.store:
                actually_added.append(q)
            self.store.add(q)
        if check_invariants:
            try:
                run_all_invariants(self.store)  # type: ignore[arg-type]
            except Exception:
                for q in actually_added:
                    self.store.remove(q)
                for q in to_remove:
                    self.store.add(q)
                raise

    def _add_quad(self, s_iri: str, p_iri: str, o_iri: str) -> None:
        """Add a triple to the named graph (IRI objects only)."""
        self.store.add(self._make_quad(s_iri, p_iri, o_iri))

    def _add_label(self, s_iri: str, label: str) -> None:
        """Add an rdfs:label literal triple to the named graph."""
        self.store.add(self._make_label_quad(s_iri, label))

    async def write_triple(
        self,
        triple: PermissionTriple,
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Write a permission triple to the graph with atomic invariant rollback and emit an audit event.

        The *subject* field supports ``user:``, ``role:``, and bare agent IDs.
        """
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        s_iri = _subject_iri(triple.subject)
        p_iri = _action_iri(triple.predicate)
        o_iri = _resource_iri(triple.object)
        self._apply_mutation_atomic(
            add_quads=[self._make_quad(s_iri, p_iri, o_iri)],
            check_invariants=True,
        )
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={"triple": triple.model_dump(), "approver_id": approver_id},
                audit_model=self._audit_model,
            )

    async def revoke_triple(
        self,
        triple: PermissionTriple,
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Remove a permission triple from the graph and emit an audit event."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        s_iri = _subject_iri(triple.subject)
        p_iri = _action_iri(triple.predicate)
        o_iri = _resource_iri(triple.object)
        self.store.remove(self._make_quad(s_iri, p_iri, o_iri))
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "revoked",
                    "triple": triple.model_dump(),
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def assign_role(
        self,
        user_id: str,
        role_name: str,
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Assign *role_name* to *user_id* via a has_role triple."""
        # Write directly using IRI builders, bypassing _resource_iri (role IRI != resource IRI)
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        s_iri = _user_iri(user_id)
        p_iri = _action_iri("has_role")
        o_iri = _role_iri(role_name)
        self._apply_mutation_atomic(
            add_quads=[self._make_quad(s_iri, p_iri, o_iri)],
            check_invariants=True,
        )
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "assign_role",
                    "user_id": user_id,
                    "role": role_name,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def revoke_role(
        self,
        user_id: str,
        role_name: str,
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Remove a has_role assignment from the graph."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        s_iri = _user_iri(user_id)
        p_iri = _action_iri("has_role")
        o_iri = _role_iri(role_name)
        self.store.remove(self._make_quad(s_iri, p_iri, o_iri))
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "revoke_role",
                    "user_id": user_id,
                    "role": role_name,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def create_user_type(
        self,
        role_name: str,
        label: str,
        feature_actions: dict[str, list[str]],
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Create a new user type with the given feature-action assignments."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        role_iri = _role_iri(role_name)
        add_quads: list[pyoxigraph.Quad] = [self._make_label_quad(role_iri, label)]
        for feature_name, actions in feature_actions.items():
            feat_iri = _resource_iri(f"feature/{feature_name}")
            for action in actions:
                p_iri = _action_iri(action)
                add_quads.append(self._make_quad(role_iri, p_iri, feat_iri))
        self._apply_mutation_atomic(add_quads=add_quads, check_invariants=True)
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "create_user_type",
                    "role": role_name,
                    "label": label,
                    "feature_actions": feature_actions,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def update_user_type_features(
        self,
        role_name: str,
        feature_actions: dict[str, list[str]],
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Replace all feature-action triples for *role_name* with the new set."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        role_iri = _role_iri(role_name)
        feature_prefix = f"{_BASE}/resource/feature/"
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        existing = list(
            self.store.quads_for_pattern(
                pyoxigraph.NamedNode(role_iri),
                None,
                None,
                graph_node,
            )
        )
        remove_quads: list[pyoxigraph.Quad] = []
        for quad in existing:
            obj_val = _term_value(quad.object)
            pred_val = _term_value(quad.predicate)
            if obj_val.startswith(feature_prefix) and "label" not in pred_val:
                remove_quads.append(quad)
        add_quads: list[pyoxigraph.Quad] = []
        for feature_name, actions in feature_actions.items():
            feat_iri = _resource_iri(f"feature/{feature_name}")
            for action in actions:
                p_iri = _action_iri(action)
                add_quads.append(self._make_quad(role_iri, p_iri, feat_iri))
        self._apply_mutation_atomic(
            add_quads=add_quads,
            remove_quads=remove_quads,
            check_invariants=True,
        )
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "update_user_type",
                    "role": role_name,
                    "feature_actions": feature_actions,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def update_user_type(
        self,
        role_name: str,
        *,
        new_name: str | None,
        new_label: str | None,
        feature_actions: dict[str, list[str]],
        session: AsyncSession,
        approver_id: str,
    ) -> str:
        """Update role label/features and optionally rename role slug.

        Returns the final role name after update.
        """
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)

        final_name = (new_name or role_name).strip()
        old_role_iri = _role_iri(role_name)
        new_role_iri = _role_iri(final_name)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        feature_prefix = f"{_BASE}/resource/feature/"
        label_iri_str = "http://www.w3.org/2000/01/rdf-schema#label"

        remove_quads: list[pyoxigraph.Quad] = []
        add_quads: list[pyoxigraph.Quad] = []

        if final_name != role_name:
            old_subject_quads = list(
                self.store.quads_for_pattern(
                    pyoxigraph.NamedNode(old_role_iri),
                    None,
                    None,
                    graph_node,
                )
            )
            for quad in old_subject_quads:
                remove_quads.append(quad)
                obj_val = _term_value(quad.object)
                pred_val = _term_value(quad.predicate)
                if obj_val.startswith(feature_prefix) and "label" not in pred_val:
                    continue
                if new_label and new_label.strip() and pred_val == label_iri_str:
                    continue
                add_quads.append(
                    pyoxigraph.Quad(
                        pyoxigraph.NamedNode(new_role_iri),
                        quad.predicate,
                        quad.object,
                        graph_node,
                    )
                )

            has_role_node = pyoxigraph.NamedNode(_action_iri("has_role"))
            old_object_quads = list(
                self.store.quads_for_pattern(
                    None,
                    has_role_node,
                    pyoxigraph.NamedNode(old_role_iri),
                    graph_node,
                )
            )
            for quad in old_object_quads:
                remove_quads.append(quad)
                add_quads.append(
                    pyoxigraph.Quad(
                        quad.subject,
                        has_role_node,
                        pyoxigraph.NamedNode(new_role_iri),
                        graph_node,
                    )
                )
        else:
            existing_role_quads = list(
                self.store.quads_for_pattern(
                    pyoxigraph.NamedNode(old_role_iri),
                    None,
                    None,
                    graph_node,
                )
            )
            for quad in existing_role_quads:
                obj_val = _term_value(quad.object)
                pred_val = _term_value(quad.predicate)
                if (obj_val.startswith(feature_prefix) and "label" not in pred_val) or (
                    new_label and new_label.strip() and pred_val == label_iri_str
                ):
                    remove_quads.append(quad)

        if new_label and new_label.strip():
            add_quads.append(self._make_label_quad(new_role_iri, new_label.strip()))

        for feature_name, actions in feature_actions.items():
            feat_iri = _resource_iri(f"feature/{feature_name}")
            for action in actions:
                p_iri = _action_iri(action)
                add_quads.append(self._make_quad(new_role_iri, p_iri, feat_iri))

        self._apply_mutation_atomic(
            add_quads=add_quads,
            remove_quads=remove_quads,
            check_invariants=True,
        )
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "update_user_type",
                    "role": final_name,
                    "feature_actions": feature_actions,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )
        return final_name

    async def delete_user_type(
        self,
        role_name: str,
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Remove all triples where subject is *role_name*."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        role_iri = _role_iri(role_name)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        quads = list(
            self.store.quads_for_pattern(
                pyoxigraph.NamedNode(role_iri),
                None,
                None,
                graph_node,
            )
        )
        for quad in quads:
            self.store.remove(quad)
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "delete_user_type",
                    "role": role_name,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def create_resource_group(
        self,
        group_name: str,
        label: str,
        member_resources: list[str],
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Create a new resource group with member triples."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        grp_iri = _group_iri(group_name)
        has_member_iri = _action_iri("has_member")
        add_quads: list[pyoxigraph.Quad] = [self._make_label_quad(grp_iri, label)]
        for res_path in member_resources:
            member_iri = _resource_iri(res_path)
            add_quads.append(self._make_quad(grp_iri, has_member_iri, member_iri))
        self._apply_mutation_atomic(add_quads=add_quads, check_invariants=True)
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "create_resource_group",
                    "group": group_name,
                    "label": label,
                    "members": member_resources,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def update_group_members(
        self,
        group_name: str,
        member_resources: list[str],
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Replace the member set of *group_name*."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        grp_iri = _group_iri(group_name)
        has_member_iri = _action_iri("has_member")
        has_member_node = pyoxigraph.NamedNode(has_member_iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        remove_quads = list(
            self.store.quads_for_pattern(
                pyoxigraph.NamedNode(grp_iri),
                has_member_node,
                None,
                graph_node,
            )
        )
        add_quads = [
            self._make_quad(grp_iri, has_member_iri, _resource_iri(res_path))
            for res_path in member_resources
        ]
        self._apply_mutation_atomic(
            add_quads=add_quads,
            remove_quads=remove_quads,
            check_invariants=True,
        )
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "update_group_members",
                    "group": group_name,
                    "members": member_resources,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def set_agent_group_permissions(
        self,
        group_name: str,
        agent_permissions: list[dict[str, Any]],
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Set agent permissions on *group_name*.

        *agent_permissions* is a list of {agent: str, actions: list[str]}.
        Replaces existing agent-to-group triples for all mentioned agents.
        """
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        grp_iri = _group_iri(group_name)
        grp_node = pyoxigraph.NamedNode(grp_iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        remove_quads: list[pyoxigraph.Quad] = []
        add_quads: list[pyoxigraph.Quad] = []
        for entry in agent_permissions:
            agent_iri = _agent_iri(entry["agent"])
            remove_quads.extend(
                self.store.quads_for_pattern(
                    pyoxigraph.NamedNode(agent_iri),
                    None,
                    grp_node,
                    graph_node,
                )
            )
            for action in entry.get("actions", []):
                p_iri = _action_iri(action)
                add_quads.append(self._make_quad(agent_iri, p_iri, grp_iri))
        self._apply_mutation_atomic(
            add_quads=add_quads,
            remove_quads=remove_quads,
            check_invariants=True,
        )
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "set_agent_group_permissions",
                    "group": group_name,
                    "agent_permissions": agent_permissions,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    async def delete_resource_group(
        self,
        group_name: str,
        session: AsyncSession,
        *,
        approver_id: str,
    ) -> None:
        """Remove all triples where subject or object is *group_name*."""
        if not approver_id:
            msg = "approver_id is required"
            raise ValueError(msg)
        grp_iri = _group_iri(group_name)
        grp_node = pyoxigraph.NamedNode(grp_iri)
        graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
        for quad in list(self.store.quads_for_pattern(grp_node, None, None, graph_node)):
            self.store.remove(quad)
        for quad in list(self.store.quads_for_pattern(None, None, grp_node, graph_node)):
            self.store.remove(quad)
        if self._audit_model is not None:
            await write_audit_event(
                session,
                AuditEventType.PERMISSION_TRIPLE_WRITTEN,
                agent_id=None,
                payload={
                    "action": "delete_resource_group",
                    "group": group_name,
                    "approver_id": approver_id,
                },
                audit_model=self._audit_model,
            )

    # ── Reified Temporal Grants (v0.2) ─────────────────────────────────────

    @property
    def grant_store(self) -> Any:
        from .grants import GrantStore

        return GrantStore(self)

    def propose_grant(self, *args: Any, **kwargs: Any) -> Any:
        return self.grant_store.propose_grant(*args, **kwargs)

    def approve_grant(self, *args: Any, **kwargs: Any) -> Any:
        return self.grant_store.approve_grant(*args, **kwargs)

    def onboarding_runs_required(self) -> bool:
        """True once startup switched on "only an open onboarding run may propose"."""
        return bool(self.grant_store.onboarding_runs_required())

    def require_onboarding_runs(self) -> None:
        """Startup: only open onboarding runs may file proposals from now on."""
        self.grant_store.require_onboarding_runs()

    def start_onboarding_session(self, *args: Any, **kwargs: Any) -> Any:
        """New onboarding agent for one onboarding run, limited to the agent being onboarded."""
        return self.grant_store.start_onboarding_session(*args, **kwargs)

    def close_onboarding_session(self, agent_id: str) -> None:
        self.grant_store.close_onboarding_session(agent_id)

    def get_onboarding_session(self, agent_id: str) -> Any:
        return self.grant_store.get_onboarding_session(agent_id)


    def reject_grant(self, *args: Any, **kwargs: Any) -> Any:
        return self.grant_store.reject_grant(*args, **kwargs)

    def revoke_grant(self, *args: Any, **kwargs: Any) -> Any:
        return self.grant_store.revoke_grant(*args, **kwargs)

    def edit_and_supersede_grant(self, *args: Any, **kwargs: Any) -> Any:
        return self.grant_store.edit_and_supersede_grant(*args, **kwargs)

    def evaluate_access(self, *args: Any, **kwargs: Any) -> str:
        return self.grant_store.evaluate_access(*args, **kwargs)

    @property
    def is_shared_store(self) -> bool:
        """True for a SPARQL server; an embedded store is locked by the process using it."""
        return self._store_cache_key()[1] is not None

    def explain_access(self, *args: Any, **kwargs: Any) -> Any:
        """Evaluate access and return the full ``DecisionRecord`` (also written to the log)."""
        return self.grant_store.explain_access(*args, **kwargs)

    def can_act(self, *args: Any, **kwargs: Any) -> bool:
        return self.grant_store.can_act(*args, **kwargs)

    @property
    def decision_log(self) -> Any:
        """The always-on decision log (``decision_log.DecisionLog``) for this graph."""
        log = self._decision_log
        if log is None:
            from .decision_log import shared_decision_log

            log = shared_decision_log(
                self._decision_log_path_arg, spool_path=self._decision_spool_path_arg
            )
            self._decision_log = log
        return log

    @decision_log.setter
    def decision_log(self, log: Any) -> None:
        if log is None:
            msg = "The decision log is always on and cannot be set to None"
            raise ValueError(msg)
        self._decision_log = log

    def get_grant(self, grant_id: str) -> Any:
        return self.grant_store.get_grant(grant_id)

    def set_tool_parameters(
        self, tool: str, parameters: Mapping[str, str], *, approver_id: str
    ) -> None:
        """Declare what each argument of ``mcp/<server>/<tool>`` names.

        ``{"dataset": "read table", "note": "ignore"}`` makes every call also need ``read``
        on ``table/<dataset>``. A call with an argument that is not listed is refused.
        """
        from .tool_contracts import write_tool_parameters

        write_tool_parameters(self, tool, parameters, approver_id=approver_id)

    def list_grants(self, *args: Any, **kwargs: Any) -> list[Any]:
        return self.grant_store.list_grants(*args, **kwargs)

    def get_supersedes_chain(self, grant_id: str) -> list[Any]:
        return self.grant_store.get_supersedes_chain(grant_id)

    # ── Ephemeral Run Activity Graphs & Runtime Invariants ─────────────────

    @property
    def activity(self) -> Any:
        """The ``RunActivityStore`` managing ephemeral per-run named graphs."""
        if self._activity_store is None:
            from .activity import RunActivityStore

            self._activity_store = RunActivityStore(self.store, graph=self)
        return self._activity_store

    def start_run(self, agent_id: str, **kwargs: Any) -> Any:
        """Start a new ephemeral activity run in ``GRAPH <urn:agent-rac/run/{run_id}>``."""
        return self.activity.start_run(agent_id, **kwargs)

    def end_run(self, run_id: str, **kwargs: Any) -> Any:
        """Archive the run to JSONL (if configured) and ``DROP GRAPH`` it from Oxigraph."""
        return self.activity.end_run(run_id, **kwargs)

    def list_active_runs(self, *, agent_id: str | None = None) -> list[Any]:
        """List currently active (un-dropped) runs."""
        return self.activity.list_active_runs(agent_id=agent_id)

    def sweep_expired_runs(self, **kwargs: Any) -> list[Any]:
        """Explicitly archive and drop expired active runs (never drops ``awaiting_approval``)."""
        return self.activity.sweep_expired_runs(**kwargs)

    def run(
        self,
        agent_id: str,
        *,
        run_id: str | None = None,
        trace_id: str | None = None,
        ttl_seconds: int | None = None,
        max_steps: int | None = None,
        archive_path: str | Path | None = None,
        keep_open_on_approval: bool = True,
    ) -> Any:
        """Context manager that starts an ephemeral run, binds ``current_run_id()``, and ends it on exit."""
        from contextlib import contextmanager

        from .activity import bind_run_context

        @contextmanager
        def _ctx() -> Any:
            meta = self.start_run(
                agent_id,
                run_id=run_id,
                trace_id=trace_id,
                ttl_seconds=ttl_seconds,
                max_steps=max_steps,
            )
            try:
                with bind_run_context(meta.run_id):
                    yield meta
            finally:
                cur = self.activity.get_run(meta.run_id)
                if cur is not None and not (
                    keep_open_on_approval and cur.status == "awaiting_approval"
                ):
                    self.end_run(meta.run_id, archive_path=archive_path)

        return _ctx()

    def enable_runtime_invariant(self, name: str) -> None:
        """Enable an org-wide runtime invariant (e.g. ``'dynamic-no-lethal-trifecta'``) on this graph."""
        from .invariants import RUNTIME_INVARIANTS

        if RUNTIME_INVARIANTS.get(name) is None:
            msg = f"Unknown runtime invariant: {name!r}"
            raise KeyError(msg)
        self._enabled_runtime_invariants.add(name)

    def disable_runtime_invariant(self, name: str) -> None:
        """Disable a graph-level runtime invariant override."""
        self._enabled_runtime_invariants.discard(name)

    def approve_runtime_request(
        self,
        run_id: str,
        step_id: str,
        *,
        approver_id: str,
        switch_to_auto: bool = False,
        signer: Any = None,
        request_digest: str | None = None,
    ) -> dict[str, Any]:
        """Approve a paused runtime ``approval_required`` step in *run_id*.

        - Records human approval (``approved_by`` + timestamp) directly in the run's
          activity graph and writes a chained record to the decision log.
        - By default approves **only this single instance** (non-replayable).
        - When ``switch_to_auto=True``, also updates the matching active ``Review``
          permission to ``Auto`` (``standing``) via immutable ``edit_and_supersede_grant``.
        """
        from datetime import UTC, datetime

        from .decision_log import DecisionRecord, new_decision_id

        now = datetime.now(UTC)
        res_step = self.activity.resolve_step_approval(
            run_id,
            step_id,
            decision="approved",
            approver_id=approver_id,
            at=now,
            signer=signer,
            request_digest=request_digest,
        )
        superseded_grant: Any = None
        if switch_to_auto:
            active_grants = self.list_grants(subject=res_step.agent_id, status="approved")
            match = next(
                (
                    g
                    for g in active_grants
                    if g.resource == res_step.resource
                    and g.execution_mode.value == "require_human_approval"
                ),
                None,
            )
            if match is not None:
                superseded_grant = self.edit_and_supersede_grant(
                    match.grant_id,
                    approver_id,
                    execution_mode="standing",
                    reasoning=f"Switched to Auto while approving runtime request {step_id} in run {run_id}",
                    signer=signer,
                    acknowledge_recommendation=True,
                )
        dec_rec = DecisionRecord(
            decision_id=new_decision_id(),
            timestamp=now,
            agent_id=res_step.agent_id,
            action=res_step.action,
            resource=res_step.resource,
            on_behalf_of=approver_id,
            decision="allow",
            rule="HUMAN_REVIEW_APPROVED_AND_AUTO" if switch_to_auto else "HUMAN_REVIEW_APPROVED_ONCE",
            rule_detail=(
                f"Approved by {approver_id} at {now.isoformat()} for run {run_id} step {step_id}"
                + (" (permission switched to Auto)" if superseded_grant is not None else " (this instance only)")
            ),
            decided_by="user",
        )
        self.decision_log.write(dec_rec)
        return {
            "run_id": run_id,
            "step_id": step_id,
            "resolution_step_id": res_step.step_id,
            "decision": "approved",
            "approved_by": approver_id,
            "approved_at": now.isoformat(),
            "decision_id": dec_rec.decision_id,
            "switched_to_auto": superseded_grant is not None,
            "new_grant_id": superseded_grant.grant_id if superseded_grant is not None else None,
        }

    def deny_runtime_request(
        self,
        run_id: str,
        step_id: str,
        *,
        approver_id: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Deny a paused runtime ``approval_required`` step in *run_id*."""
        from datetime import UTC, datetime

        from .decision_log import DecisionRecord, new_decision_id

        now = datetime.now(UTC)
        res_step = self.activity.resolve_step_approval(
            run_id,
            step_id,
            decision="denied",
            approver_id=approver_id,
            at=now,
        )
        dec_rec = DecisionRecord(
            decision_id=new_decision_id(),
            timestamp=now,
            agent_id=res_step.agent_id,
            action=res_step.action,
            resource=res_step.resource,
            on_behalf_of=approver_id,
            decision="deny",
            rule="HUMAN_REVIEW_DENIED",
            rule_detail=(
                f"Denied by {approver_id} at {now.isoformat()} for run {run_id} step {step_id}"
                + (f": {reason}" if reason else "")
            ),
            decided_by="user",
        )
        self.decision_log.write(dec_rec)
        return {
            "run_id": run_id,
            "step_id": step_id,
            "resolution_step_id": res_step.step_id,
            "decision": "denied",
            "denied_by": approver_id,
            "denied_at": now.isoformat(),
            "decision_id": dec_rec.decision_id,
        }


