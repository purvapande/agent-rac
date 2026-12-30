"""Resource hierarchy engine (`perm:parent`), MCP tool modes, and sensitivity-guarded inheritance.

Materializes directed child -> parent containment edges (``urn:agent-rac/permission/parent``)
across all 10 canonical resource categories so SPARQL ``perm:parent*`` queries can evaluate
hierarchical inheritance while enforcing sensitivity-guarded boundaries:

- Granting a parent (e.g. ``read code/src``) inherits to standard descendants
  (``code/src/billing/invoice.py``), but NEVER silently crosses upward into a higher
  sensitivity tier (e.g. ``code/src/.env`` or ``table/orders.customer_ssn``) or into
  protected control-plane resources (``table/audit_log``, ``permissions/*``).
  Sensitivity detection is name based and best effort: names are normalised
  (percent-decoding, NFKC, format-character removal, casefold) and tokenised before
  matching, but a sensitive item with an innocuous name will not be detected.
- ``secret/*`` resources never inherit from a root/parent by default.
- MCP server root grants respect ``perm:toolMode`` (e.g. ``read`` on ``mcp/github``
  covers ``read`` tools while denying ``write``/``delete`` tools).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import unicodedata
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

import pyoxigraph

from .invariants import _BASE, GRAPH_IRI
from .iri import parent_iri
from .vocabulary import VOCABULARY, ActionTier, SensitivityLevel, normalize_action

if TYPE_CHECKING:
    from .grants import GrantNode

logger = logging.getLogger(__name__)

P_PARENT = parent_iri()
P_RESOURCE_KIND = f"{_BASE}/permission/resourceKind"
P_TOOL_MODE = f"{_BASE}/permission/toolMode"
# E3: Trusted tool-mode declaration. Written only by trusted paths (direct administrative
# materialisation or grant approval), never by agent proposals. Only this predicate is
# consulted when deciding whether a server-level ``read`` grant covers a tool.
P_DECLARED_TOOL_MODE = f"{_BASE}/permission/declaredToolMode"
P_RESOURCE_SENSITIVITY = f"{_BASE}/permission/sensitivity"
P_RESOURCE_KEY = f"{_BASE}/permission/resourceKey"

MAX_HIERARCHY_DEPTH = 32
MAX_RESOURCE_LENGTH = 512


_SENSITIVE_LEAF_PATTERNS = (
    ".env",
    "api_key",
    "apikey",
    "secret",
    "credential",
    "password",
    "passwd",
    "private_key",
    "privatekey",
    "access_token",
    "auth_token",
    "token.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    "kubeconfig",
    "tfstate",
    "tfvars",
    "npmrc",
    "pypirc",
    "netrc",
    "pgpass",
    "htpasswd",
    "dockercfg",
    "ssn",
    "tax_id",
    "credit_card",
    "card_number",
    "cvv",
)

_SENSITIVE_DIR_SEGMENTS = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        "secrets",
        "secret",
        "env",
        "envs",
        "credentials",
        "creds",
        "private",
    }
)

_SENSITIVE_EXTENSIONS = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".kdbx",
        ".tfstate",
        ".tfvars",
        ".env",
        ".crt",
        ".cer",
        ".der",
        ".ppk",
    }
)

_SAFE_CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".scala",
        ".md",
        ".rst",
        ".txt",
        ".html",
        ".css",
        ".scss",
        ".sql",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".csv",
        ".sh",
        ".Makefile",
    }
)

_BENIGN_DOTFILES = frozenset({".gitignore", ".editorconfig", ".gitattributes"})

_DELETE_TOOL_HINTS = (
    "delete",
    "remove",
    "drop",
    "destroy",
    "purge",
    "unlink",
    "rm",
    "terminate",
    "kill",
    "wipe",
    "erase",
    "truncate",
)
_ADMIN_TOOL_HINTS = ("admin", "grant", "revoke", "manage_members", "rotate_key", "set_role", "iam")
_READ_WRITE_TOOL_HINTS = (
    "sql",
    "query_db",
    "run_query",
    "execute_query",
    "http_request",
    "git_op",
    "file_op",
    "shell",
    "exec",
    "eval",
    "run",
)
_WRITE_TOOL_HINTS = (
    "create",
    "write",
    "update",
    "edit",
    "insert",
    "post",
    "put",
    "patch",
    "send",
    "publish",
    "upload",
    "merge",
    "comment",
    "append",
    "mkdir",
    "deploy",
    "push",
    "move",
    "rename",
    "copy",
    "transfer",
    "charge",
    "pay",
    "refund",
    "modify",
    "set",
)

# E3: Strict read-only tool classification. A tool is ``read`` ONLY when its first
# token is in this exact allowlist and every later token is a plain noun (not a verb
# from ``_NON_NOUN_TOOL_TOKENS`` and not a conjunction). Anything else is not read.
_READ_TOOL_VERBS = frozenset(
    {
        "get",
        "list",
        "read",
        "fetch",
        "search",
        "query",
        "describe",
        "view",
        "show",
        "find",
        "lookup",
        "count",
        "status",
        "inspect",
        "stat",
    }
)
# Single-token read tools that take no object at all.
_READ_TOOL_EXACT_ONLY = frozenset({"ping", "health"})

_TOOL_CONJUNCTION_TOKENS = frozenset(
    {
        "and",
        "n",
        "then",
        "or",
        "plus",
        "with",
        "also",
        "after",
        "before",
        "while",
        "but",
        "nor",
        "et",
        "andthen",
        "followed",
        "via",
        "into",
    }
)

# Verbs (mutating, side-effecting, or simply not known to be read-only). Any of these
# appearing after the leading read verb disqualifies the name from ``read``.
_MUTATING_TOOL_VERBS = frozenset(
    {
        "accept", "activate", "add", "allocate", "alter", "amend", "append", "apply",
        "approve", "archive", "assign", "attach", "authorize", "ban", "block", "book",
        "bootstrap", "bump", "build", "buy", "call", "cancel", "change", "charge",
        "check", "checkout", "chmod", "chown", "claim", "clean", "cleanup", "clear",
        "clone", "close", "commit", "compile", "configure", "confirm", "connect",
        "consume", "convert", "copy", "create", "cut", "deactivate", "deallocate",
        "decline", "decrement", "decrypt", "delete", "deny", "deploy", "deprovision",
        "destroy", "detach", "disable", "disconnect", "dismiss", "dispatch", "download",
        "drain", "drop", "edit", "eject", "email", "emit", "enable", "encrypt", "enqueue",
        "enroll", "erase", "escalate", "eval", "evict", "exec", "execute", "expire",
        "export", "fail", "fix", "flush", "follow", "force", "fork", "format", "forward",
        "freeze", "generate", "give", "grant", "halt", "hide", "impersonate", "import",
        "increment", "init", "initialize", "inject", "insert", "install", "invalidate",
        "invite", "invoke", "join", "kick", "kill", "launch", "leave", "load", "lock",
        "login", "logout", "make", "manage", "mark", "merge", "migrate", "mint", "mkdir",
        "modify", "mount", "move", "mutate", "mute", "notify", "nuke", "open",
        "overwrite", "patch", "pause", "pay", "persist", "pin", "pkill", "place", "post",
        "promote", "provision", "prune", "publish", "pull", "purchase", "purge", "push",
        "put", "react", "reboot", "rebuild", "receive", "record", "redeploy", "redact",
        "refresh", "refund", "register", "reindex", "reject", "release", "reload",
        "remove", "rename", "reopen", "repair", "replace", "reply", "request", "reset",
        "resize", "resolve", "restart", "restore", "resume", "retry", "revert", "revoke",
        "rm", "rmdir", "rollback", "rotate", "run", "save", "scale", "schedule", "seed",
        "sell", "send", "set", "setup", "share", "shell", "shutdown", "sign", "signup",
        "sleep", "spawn", "star", "start", "stop", "store", "submit", "subscribe",
        "sudo", "suspend", "swap", "switch", "sync", "take", "terminate", "toggle",
        "touch", "track", "transfer", "transition", "trigger", "truncate", "unarchive",
        "unassign", "unban", "unblock", "unfollow", "uninstall", "unlink", "unlock",
        "unmount", "unmute", "unpin", "unregister", "unset", "unstar", "unsubscribe",
        "update", "upgrade", "upload", "upsert", "use", "verify", "vote", "wipe",
        "withdraw", "write",
    }
)

_TOOL_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def tokenize_name(name: str) -> list[str]:
    """Split *name* into lowercase tokens on snake_case, kebab-case, dots, and camelCase."""
    tokens: list[str] = []
    for chunk in _TOOL_TOKEN_SPLIT_RE.split(name or ""):
        if not chunk:
            continue
        tokens.extend(t.lower() for t in _CAMEL_RE.findall(chunk))
    return tokens


def is_strict_read_tool_name(tool_name: str) -> bool:
    """Return True only for ``<readverb>`` or ``<readverb>_<noun...>`` tool names (E3)."""
    raw = tool_name or ""
    if not raw or not _ASCII_TOOL_NAME_RE.match(raw):
        return False
    tokens = tokenize_name(raw)
    if not tokens:
        return False
    if len(tokens) == 1 and tokens[0] in _READ_TOOL_EXACT_ONLY:
        return True
    if tokens[0] not in _READ_TOOL_VERBS:
        return False
    for tok in tokens[1:]:
        if tok in _TOOL_CONJUNCTION_TOKENS or tok in _MUTATING_TOOL_VERBS:
            return False
        if tok in _READ_TOOL_VERBS:
            # A second verb means a compound action; never read.
            return False
    return True


_ASCII_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

# ── Input normalisation (E4/E8/E12) ────────────────────────────────────────

_MAX_DECODE_ROUNDS = 8
_REJECTED_UNICODE_CATEGORIES = frozenset({"Cc", "Cs", "Cf", "Co", "Cn", "Zl", "Zp"})
_IRI_UNSAFE_CHARS = frozenset('<>"{}|^`\\')
_URI_SCHEME_SEGMENT_RE = re.compile(r"[a-z][a-z0-9+.-]*:")


def _percent_decode_until_stable(value: str) -> str | None:
    """Repeatedly percent-decode *value* until stable. Returns None if it never stabilises."""
    cur = value
    for _ in range(_MAX_DECODE_ROUNDS):
        if "%" not in cur:
            return cur
        try:
            nxt = unquote(cur, errors="strict")
        except (UnicodeDecodeError, ValueError):
            return None
        if nxt == cur:
            return cur
        cur = nxt
    return None


def normalize_for_matching(value: str) -> str:
    """Normalise *value* for sensitive-name matching (never used to grant access).

    Repeated percent-decode, NFKC, removal of zero-width/bidi/format and control
    characters, then casefold.
    """
    raw = value if isinstance(value, str) else str(value or "")
    decoded = _percent_decode_until_stable(raw)
    cur = decoded if decoded is not None else raw
    for _ in range(3):
        nxt = unicodedata.normalize("NFKC", cur)
        nxt = "".join(ch for ch in nxt if unicodedata.category(ch) not in _REJECTED_UNICODE_CATEGORIES)
        again = _percent_decode_until_stable(nxt)
        nxt = again if again is not None else nxt
        if nxt == cur:
            break
        cur = nxt
    return cur.casefold()


def validate_request_resource(resource: object) -> str | None:
    """Strictly validate a resource key presented to an access check (E4/E12).

    Returns the (space-trimmed) key when acceptable, otherwise ``None`` meaning DENY.
    Rejects control/surrogate/format characters, IRI-unsafe characters, any key whose
    percent-decoded or NFKC form differs from the input, ``.``/``..``/dot-only or empty
    path segments, and categories that are not an exact lowercase known prefix.
    """
    if not isinstance(resource, str):
        return None
    raw = resource.strip(" ")
    if not raw or len(raw) > MAX_RESOURCE_LENGTH:
        return None
    for ch in raw:
        if (
            unicodedata.category(ch) in _REJECTED_UNICODE_CATEGORIES
            or ch.isspace()
            or ch in _IRI_UNSAFE_CHARS
        ):
            return None
    try:
        if unicodedata.normalize("NFKC", raw) != raw:
            return None
    except (TypeError, ValueError):
        return None
    if _percent_decode_until_stable(raw) != raw:
        return None
    if raw in ("*", "db.*", "http.*"):
        return raw
    if "/" not in raw:
        if not re.fullmatch(r"[A-Za-z0-9_.@:-]+", raw) or set(raw) <= {"."}:
            return None
        return raw
    prefix, rest = raw.split("/", 1)
    if prefix != prefix.lower() or not VOCABULARY.is_known_prefix(prefix):
        return None
    segs = rest.split("/")
    for idx, seg in enumerate(segs):
        if not seg:
            # Only the ``scheme://`` separator of an embedded URI (e.g. ``doc/wiki://x``)
            # may produce an empty segment; ``code//x`` and trailing slashes are rejected.
            if not (
                idx > 0
                and _URI_SCHEME_SEGMENT_RE.fullmatch(segs[idx - 1])
                and idx + 1 < len(segs)
                and segs[idx + 1]
            ):
                return None
            continue
        if set(seg) <= {"."}:
            return None
        if "*" in seg and (seg != "*" or idx != len(segs) - 1):
            return None
    if VOCABULARY.resolve_category(prefix).name == "table" and any(
        part == "" for part in rest.split(".")
    ):
        return None
    return raw


# ── Sensitive-name lists (E8/C8). Best effort, name based. ─────────────────

# Exact (normalised) file names that are always restricted.
_SENSITIVE_FILE_NAMES = frozenset(
    {
        "token",
        "tokens",
        "github_token",
        "gh_token",
        "auth.json",
        "service_account.json",
        "serviceaccount.json",
        "serviceaccountkey.json",
        "service-account.json",
        "wp-config.php",
        "database.yml",
        "database.yaml",
        "appsettings.json",
        "dump.sql",
        "shadow",
        "gshadow",
        "passwd",
        "master.key",
        "credentials",
        "credentials.json",
        "credentials.xml",
        "credentials.yml",
        "credentials.yaml",
        "credentials.csv",
        "secrets.json",
        "secrets.yml",
        "secrets.yaml",
        "secrets.toml",
        "terraform.tfvars",
        "terraform.tfstate",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".pgpass",
        ".htpasswd",
        ".git-credentials",
        ".dockercfg",
        "kubeconfig",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "keystore",
        "local.settings.json",
        "google-services.json",
        "client_secret.json",
        "client_secrets.json",
    }
)

# File name stems (text before the first dot) that are always restricted, so that
# ``secrets.prod.json``, ``credentials.bak`` and ``appsettings.Production.json`` match.
_SENSITIVE_FILE_STEMS = frozenset(
    {
        "secrets",
        "secret",
        "credentials",
        "credential",
        "creds",
        "appsettings",
        "shadow",
        "passwd",
        "htpasswd",
        "token",
        "tokens",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)

_SENSITIVE_EXTENSIONS_EXTRA = frozenset(
    {
        ".keystore",
        ".truststore",
        ".bks",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".bak",
        ".backup",
        ".dump",
        ".gpg",
        ".asc",
        ".ovpn",
        ".pub",
        ".p8",
        ".p7b",
        ".csr",
        ".age",
        ".sops",
        ".secret",
        ".secrets",
        ".token",
        ".cred",
        ".creds",
        ".mdb",
        ".kdb",
        ".old",
        ".orig",
        ".swp",
    }
)

# Directory segments (normalised) that make everything below them restricted.
_SENSITIVE_DIR_SEGMENTS_EXTRA = frozenset(
    {
        ".git",
        ".m2",
        ".gradle",
        ".gcloud",
        ".azure",
        ".terraform",
        ".vault",
        ".password-store",
        ".pki",
        ".cert",
        ".certs",
        "keys",
        "key",
        "tokens",
        "token",
        "passwords",
        "password",
        "api_key",
        "api_keys",
        "apikey",
        "apikeys",
        "api-keys",
        "private_keys",
        "private-keys",
        "ssh",
        "certs",
        "certificates",
        "keystore",
        "keystores",
        "vault",
        "backups",
        "backup",
        "dumps",
    }
)

# Single tokens that mark any resource name as restricted (all categories).
_SENSITIVE_TOKENS = frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "cred",
        "creds",
        "password",
        "passwords",
        "passwd",
        "pwd",
        "passphrase",
        "token",
        "tokens",
        "apikey",
        "apikeys",
        "privatekey",
        "privatekeys",
        "shadow",
        "ssn",
        "htpasswd",
        "netrc",
        "pgpass",
        "npmrc",
        "pypirc",
        "kubeconfig",
        "tfstate",
        "tfvars",
        "keystore",
        "dockercfg",
    }
)

# Additional single tokens that mark DATA (table/doc/queue column or field) names as restricted.
_SENSITIVE_DATA_TOKENS = frozenset(
    {
        "ssn",
        "sin",
        "nino",
        "taxid",
        "tin",
        "ein",
        "passport",
        "dob",
        "birthdate",
        "birthday",
        "cvv",
        "cvv2",
        "cvc",
        "cvc2",
        "pan",
        "iban",
        "bic",
        "swift",
        "ccnum",
        "ccn",
        "salt",
        "otp",
        "totp",
        "hotp",
        "mfa",
        "2fa",
        "pin",
        "session",
        "sessions",
        "cookie",
        "cookies",
        "bearer",
        "jwt",
        "biometric",
        "fingerprint",
    }
)

# Contiguous token phrases (all categories).
_SENSITIVE_PHRASES: tuple[tuple[str, ...], ...] = (
    ("api", "key"),
    ("api", "keys"),
    ("private", "key"),
    ("private", "keys"),
    ("secret", "key"),
    ("access", "key"),
    ("access", "token"),
    ("refresh", "token"),
    ("auth", "token"),
    ("id", "token"),
    ("bearer", "token"),
    ("client", "secret"),
    ("service", "account"),
    ("account", "key"),
    ("master", "key"),
    ("signing", "key"),
    ("signing", "keys"),
    ("encryption", "key"),
    ("ssh", "key"),
    ("id", "rsa"),
    ("id", "dsa"),
    ("id", "ecdsa"),
    ("id", "ed25519"),
    ("wp", "config"),
)

# Contiguous token phrases that mark DATA names as restricted.
_SENSITIVE_DATA_PHRASES: tuple[tuple[str, ...], ...] = (
    ("social", "security"),
    ("national", "id"),
    ("national", "insurance"),
    ("tax", "id"),
    ("tax", "number"),
    ("date", "of", "birth"),
    ("birth", "date"),
    ("card", "no"),
    ("card", "num"),
    ("card", "number"),
    ("cc", "num"),
    ("cc", "number"),
    ("cc", "no"),
    ("credit", "card"),
    ("debit", "card"),
    ("account", "number"),
    ("account", "no"),
    ("account", "num"),
    ("acct", "number"),
    ("acct", "num"),
    ("acct", "no"),
    ("routing", "number"),
    ("routing", "no"),
    ("sort", "code"),
    ("bank", "account"),
    ("driver", "license"),
    ("drivers", "license"),
    ("driving", "licence"),
    ("license", "number"),
    ("security", "code"),
    ("security", "answer"),
    ("mother", "maiden"),
    ("recovery", "code"),
    ("recovery", "codes"),
    ("backup", "code"),
    ("backup", "codes"),
    ("two", "factor"),
    ("two", "fa"),
    ("2", "fa"),
)

# Protected control-plane table/resource names (normalised compact form, i.e. with
# non-alphanumerics removed). Any token ``audit`` anywhere is also protected.
_PROTECTED_CONTROL_PLANE_NAMES = frozenset(
    {
        "auditlog",
        "auditlogs",
        "audittrail",
        "audittrails",
        "auditevents",
        "eventlog",
        "eventlogs",
        "racgrants",
        "grants",
        "grantnodes",
        "approvals",
        "revocations",
        "revocationlist",
        "signingkeys",
        "approverkeys",
        "trustedkeys",
        "permissions",
        "policies",
        "accesspolicies",
    }
)


def _has_phrase(tokens: list[str], phrases: tuple[tuple[str, ...], ...]) -> bool:
    for phrase in phrases:
        n = len(phrase)
        for i in range(len(tokens) - n + 1):
            if tuple(tokens[i : i + n]) == phrase:
                return True
    return False


def resource_key_to_node_iri(resource: str) -> str:
    """Convert a canonical resource key (e.g. ``code/src/app.py``) to its hierarchy node IRI."""
    cleaned = (resource or "").strip().strip("/")
    if not cleaned:
        msg = "resource must not be empty"
        raise ValueError(msg)
    if cleaned.startswith(f"{_BASE}/resource/"):
        return cleaned
    return f"{_BASE}/resource/{cleaned}"


def node_iri_to_resource_key(iri: str) -> str:
    prefix = f"{_BASE}/resource/"
    if iri.startswith(prefix):
        return iri.removeprefix(prefix)
    return iri


def classify_mcp_tool_mode(
    tool_name: str,
    *,
    annotations: dict[str, Any] | None = None,
) -> str:
    """Classify an MCP tool into ``read``, ``write``, ``read-write``, ``delete``, or ``admin``.

    Fails closed (C2/E3): non-ASCII/homoglyph names and unrecognized tool names default to
    ``write``. ``read`` is returned ONLY for names of the exact form ``<readverb>`` or
    ``<readverb>_<noun...>`` (snake_case, camelCase, kebab-case or dotted), where no later
    token is a verb or a conjunction (so ``fetch_and_install`` or ``status_restart`` is
    never read). Server-supplied ``readOnlyHint`` annotations never upgrade a tool to read.
    """
    ann = annotations or {}
    if ann.get("destructiveHint") is True:
        return "delete"

    raw = (tool_name or "").strip() if isinstance(tool_name, str) else ""
    # C2: Reject non-ASCII homoglyphs (e.g., Cyrillic 'е' in dеlete_repo) by failing closed to write
    if not raw or not _ASCII_TOOL_NAME_RE.match(raw):
        return "write"
    low = raw.lower()

    if any(tok in low for tok in _ADMIN_TOOL_HINTS):
        return "admin"
    if any(tok in low for tok in _DELETE_TOOL_HINTS):
        return "delete"
    if any(tok in low for tok in _READ_WRITE_TOOL_HINTS):
        return "read-write"
    if any(tok in low for tok in _WRITE_TOOL_HINTS):
        return "write"
    if is_strict_read_tool_name(raw):
        return "read"
    # Fail closed: any unknown tool name defaults to write
    return "write"


def _name_tokens(resource: str) -> list[str]:
    """Tokens of the normalised (but not casefolded) resource, so camelCase splits."""
    raw = resource if isinstance(resource, str) else str(resource or "")
    decoded = _percent_decode_until_stable(raw)
    cur = decoded if decoded is not None else raw
    cur = unicodedata.normalize("NFKC", cur)
    cur = "".join(ch for ch in cur if unicodedata.category(ch) not in _REJECTED_UNICODE_CATEGORIES)
    return tokenize_name(cur)


_SENSITIVE_COMPACT_SUBSTRINGS = (
    "apikey",
    "privatekey",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "clientsecret",
    "serviceaccount",
    "socialsecurity",
    "nationalid",
    "creditcard",
    "cardnumber",
    "accountnumber",
    "routingnumber",
    "totpseed",
    "pwdhash",
    "passwordhash",
    "password",
    "passwd",
    "secret",
    "credential",
)

_DATA_CATEGORIES = frozenset({"table", "doc", "queue"})


def resource_sensitivity(resource: str) -> SensitivityLevel:
    """Derive the sensitivity tier of a specific resource node.

    Fail-closed for sensitive/unlisted files (C8/E8). Matching is name based and best
    effort: the resource is normalised first (repeated percent-decode, NFKC, removal of
    zero-width/bidi/control characters, casefold) and matched on whole names, path
    segments, extensions and tokenised words (so ``user_pwd_hash`` and ``PwdHash`` match).
    """
    low = normalize_for_matching(resource or "").strip()
    if low == "*" or is_protected_control_plane(resource or ""):
        return SensitivityLevel.CONTROL_PLANE

    cat_spec = VOCABULARY.classify_resource(low)
    base = cat_spec.default_sensitivity

    def _restrict() -> SensitivityLevel:
        return (
            SensitivityLevel.RESTRICTED
            if SensitivityLevel.RESTRICTED.rank > base.rank
            else base
        )

    if any(pat in low for pat in _SENSITIVE_LEAF_PATTERNS):
        return _restrict()
    alnum = re.sub(r"[^a-z0-9]", "", low)
    if any(sub in alnum for sub in _SENSITIVE_COMPACT_SUBSTRINGS):
        return _restrict()

    tokens = _name_tokens(resource or "")
    if any(tok in _SENSITIVE_TOKENS for tok in tokens) or _has_phrase(tokens, _SENSITIVE_PHRASES):
        return _restrict()
    if cat_spec.name in _DATA_CATEGORIES and (
        any(tok in _SENSITIVE_DATA_TOKENS for tok in tokens)
        or _has_phrase(tokens, _SENSITIVE_DATA_PHRASES)
    ):
        return _restrict()

    path_only = low.split("::", 1)[0]
    segs = [s for s in re.split(r"[/\\]", path_only) if s]
    all_dirs = _SENSITIVE_DIR_SEGMENTS | _SENSITIVE_DIR_SEGMENTS_EXTRA
    if any(s in all_dirs for s in segs):
        return _restrict()

    if len(segs) >= 2 and cat_spec.name != "table":
        leaf = segs[-1]
        stem = leaf.split(".", 1)[0]
        ext = ("." + leaf.rsplit(".", 1)[1]) if "." in leaf.lstrip(".") else ""
        if leaf in _SENSITIVE_FILE_NAMES or stem in _SENSITIVE_FILE_STEMS:
            return _restrict()
        if ext and (ext in _SENSITIVE_EXTENSIONS or ext in _SENSITIVE_EXTENSIONS_EXTRA):
            return _restrict()
        if leaf.startswith("id_") and (not ext or ext in (".pub", ".key", ".pem")):
            return _restrict()
        if cat_spec.name == "code":
            # Any dotfile (except benign repo config) is restricted
            if leaf.startswith(".") and leaf not in _BENIGN_DOTFILES:
                return _restrict()
            # Unlisted file extensions on code/* leaves fail closed as restricted
            if "." in leaf:
                ext_any = "." + leaf.rsplit(".", 1)[1]
                if ext_any not in _SAFE_CODE_EXTENSIONS:
                    return _restrict()

    return base


def is_protected_control_plane(resource: str) -> bool:
    """Return True if *resource* is protected by hard safety invariants.

    Covers ``permissions/*``, anything whose name contains the word ``audit``
    (``audit``, ``audit_log``, ``AuditTrail``...), and control-plane tables such as
    ``event_log``, ``rac_grants``, ``approvals``, ``revocations`` and ``signing_keys``.
    Input is normalised (percent-decoding, NFKC, format-character removal, casefold).
    Exported for use by :mod:`agent_rac.invariants`.
    """
    low = normalize_for_matching(resource or "").strip()
    if not low:
        return False
    if low == "permissions" or low.startswith("permissions/"):
        return True
    alnum = re.sub(r"[^a-z0-9]", "", low)
    if "auditlog" in alnum or "audittrail" in alnum:
        return True
    tokens = _name_tokens(resource or "")
    if any(tok in ("audit", "audits", "auditing", "auditlog", "audittrail") for tok in tokens):
        return True
    if "/" in low:
        head, rest = low.split("/", 1)
    else:
        head, rest = "", low
    is_table = (head and VOCABULARY.is_known_prefix(head) and VOCABULARY.resolve_category(head).name == "table")
    if is_table or not head:
        for part in re.split(r"[/.]", rest):
            compact = re.sub(r"[^a-z0-9]", "", part)
            if compact in _PROTECTED_CONTROL_PLANE_NAMES:
                return True
            if part.startswith(("rac_", "rac-")) or compact.startswith("racgrant"):
                return True
    return False


# Names that can only mean Agent RAC's own permission system (never a business table).
_PERMISSION_SYSTEM_NAMES = frozenset(
    {
        "racgrants",
        "grantnodes",
        "revocationlist",
        "signingkeys",
        "approverkeys",
        "trustedkeys",
        "decisionlog",
        "decisionlogs",
    }
)
# Note: the dashboard is also protected by host, see register_permission_system_host().
# Directory names that hold Agent RAC's own files (default log, spool, keys).
_PERMISSION_SYSTEM_DIRS = frozenset({".agent_rac", "agent_rac"})


# Web hosts that serve Agent RAC's own dashboard. Registered automatically when the
# dashboard starts in this process; add others with AGENT_RAC_UI_HOSTS (comma separated).
_PERMISSION_SYSTEM_HOSTS: set[str] = set()
_URL_HEADS = frozenset({"api", "http", "https", "url", "web", "endpoint"})


def _canonical_host(raw: str) -> str:
    """Canonical host token: lowercase, no brackets, no ``:port``, no trailing dots.

    ``[::1]:8787`` -> ``::1``; ``host:8787`` -> ``host``; an unbracketed string with two
    or more colons is an IPv6 literal (no port).
    """
    h = (raw or "").strip().lower()
    if h.startswith("["):
        end = h.find("]")
        h = h[1:end] if end > 0 else h[1:]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.strip("[]").rstrip(".")


def _host_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse *host* as an IP (inet_aton semantics for IPv4); IPv4-mapped IPv6 maps to IPv4."""
    from .netsafety import UnsafeHostError, _looks_numeric_ipv4, parse_inet_aton

    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        if host and ":" not in host and _looks_numeric_ipv4(host):
            try:
                ip = parse_inet_aton(host)
            except UnsafeHostError:
                return None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        packed = ip.packed
        if packed[:12] == b"\x00" * 12:  # IPv4-compatible (::a.b.c.d), includes :: and ::1
            if packed[12:] in (b"\x00\x00\x00\x00", b"\x00\x00\x00\x01"):
                return ip
            return ipaddress.IPv4Address(packed[12:])
    return ip


def _is_loopback_host(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    ip = _host_ip(host)
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def register_permission_system_host(host: str) -> None:
    """Mark *host* as serving the permission system (agents may never call or browse it)."""
    h = _canonical_host(host)
    if not h:
        return
    if _is_loopback_host(h):
        _PERMISSION_SYSTEM_HOSTS.update({"localhost", "127.0.0.1", "::1"})
    _PERMISSION_SYSTEM_HOSTS.add(h)


def _permission_system_hosts() -> set[str]:
    import os

    hosts = set(_PERMISSION_SYSTEM_HOSTS)
    for raw in (os.getenv("AGENT_RAC_UI_HOSTS") or "").split(","):
        h = _canonical_host(raw)
        if h:
            hosts.add(h)
    return hosts


def _is_permission_system_host(host: str) -> bool:
    c = _canonical_host(host)
    if not c:
        return False
    registered = {r for r in (_canonical_host(x) for x in _permission_system_hosts()) if r}
    if c in registered:
        return True
    if any(_is_loopback_host(r) for r in registered) and _is_loopback_host(c):
        return True
    ip = _host_ip(c)
    return ip is not None and any(_host_ip(r) == ip for r in registered)


def is_permission_system_resource(
    resource: str, protected_paths: tuple[str, ...] | list[str] = ()
) -> bool:
    """Return True if *resource* is part of Agent RAC's own permission system.

    Agents may take no action at all on these, not even read: ``permissions/*``,
    ``rac_*`` tables, signing / approver / trusted key stores, the revocation list, the
    decision log, any file under a ``.agent_rac`` or ``agent_rac`` directory, and the
    exact store, log, spool and watermark paths passed in *protected_paths* (as
    ``code/<path>`` resource keys).

    Business tables that merely share a generic name (``audit_log``, ``approvals``)
    keep the older rule: agents may read them but never write them.
    """
    low = normalize_for_matching(resource or "").strip()
    if not low:
        return False
    if low == "permissions" or low.startswith("permissions/"):
        return True
    head, _, rest = low.partition("/")
    if head in _URL_HEADS:
        # M-7: Strip optional scheme (api/http://localhost:8787) and userinfo
        # (api/user@localhost:8787) before checking the host against protected UI hosts.
        host_candidate = rest
        if "://" in host_candidate:
            host_candidate = host_candidate.split("://", 1)[1]
        host_candidate = host_candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in host_candidate:
            host_candidate = host_candidate.rsplit("@", 1)[1]
        if _is_permission_system_host(host_candidate):
            return True
    for prefix in protected_paths:
        p = normalize_for_matching(prefix).strip().rstrip("/")
        if p and (low == p or low.startswith(p + "/")):
            return True
    parts = [x for x in re.split(r"[/\\]", rest) if x]
    if head not in _URL_HEADS and any(x in _PERMISSION_SYSTEM_DIRS for x in parts):
        return True
    for part in re.split(r"[/.\\]", rest or low):
        compact = re.sub(r"[^a-z0-9]", "", part)
        if compact in _PERMISSION_SYSTEM_NAMES:
            return True
        if head != "code" and (part.startswith(("rac_", "rac-")) or compact.startswith("racgrant")):
            return True
    return False


def derive_parent_chain(resource: str) -> list[tuple[str, str]]:
    """Return ordered ``[(resource_key, resource_kind), ...]`` from root -> leaf for *resource*."""
    raw = (resource or "").strip()
    if not raw or raw == "*" or len(raw) > MAX_RESOURCE_LENGTH:
        return []
    # C9: Reject path traversal segments
    if ".." in raw.split("/"):
        return []
    raw = raw.removesuffix("/*")
    if "/" not in raw:
        return [(raw, "resource")]

    prefix, ident = raw.split("/", 1)
    ident = ident.strip("/")
    if not ident:
        return [(prefix.lower(), "category")]

    cat = VOCABULARY.classify_resource(raw).name
    head = prefix.strip().lower()
    chain: list[tuple[str, str]] = []

    if cat == "code":
        # code/src/billing/invoice.py[::symbol]
        symbol: str | None = None
        path_part = ident
        if "::" in ident:
            path_part, symbol = ident.split("::", 1)
        segs = [s for s in path_part.split("/") if s]
        for idx in range(len(segs)):
            sub = "/".join(segs[: idx + 1])
            is_last = idx == len(segs) - 1
            kind = "file" if (is_last and ("." in segs[idx] or symbol)) else "directory"
            chain.append((f"{head}/{sub}", kind))
        if symbol:
            chain.append((f"{head}/{path_part}::{symbol}", "symbol"))
        return chain

    if cat == "table":
        # table/db.schema.table.column OR table/schema.table OR table/table
        parts = [p for p in ident.split(".") if p]
        if len(parts) == 1:
            chain.append((f"{head}/{parts[0]}", "table"))
        elif len(parts) == 2:
            chain.append((f"{head}/{parts[0]}", "schema"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}", "table"))
        elif len(parts) == 3:
            chain.append((f"{head}/{parts[0]}", "database"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}", "schema"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}.{parts[2]}", "table"))
        else:
            chain.append((f"{head}/{parts[0]}", "database"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}", "schema"))
            chain.append((f"{head}/{parts[0]}.{parts[1]}.{parts[2]}", "table"))
            chain.append((f"{head}/{'.'.join(parts)}", "column"))
        return chain

    if cat == "mcp":
        # mcp/server/tool -> [(mcp/server, mcp_server), (mcp/server/tool, mcp_tool)]
        segs = [s for s in ident.split("/") if s]
        if len(segs) == 1:
            chain.append((f"{head}/{segs[0]}", "mcp_server"))
        else:
            chain.append((f"{head}/{segs[0]}", "mcp_server"))
            chain.append((f"{head}/{'/'.join(segs)}", "mcp_tool"))
        return chain

    if cat == "api":
        # api/host/v1/charges -> host -> service/version -> endpoint
        segs = [s for s in ident.split("/") if s]
        for idx in range(len(segs)):
            sub = "/".join(segs[: idx + 1])
            kind = "host" if idx == 0 else ("service" if idx < len(segs) - 1 else "endpoint")
            chain.append((f"{head}/{sub}", kind))
        return chain

    if cat in ("doc", "queue", "secret", "infra", "agent", "user"):
        kind_map = {
            "doc": ("corpus", "collection", "document"),
            "queue": ("broker", "namespace", "topic"),
            "secret": ("vault", "namespace", "secret_key"),
            "infra": ("environment", "host", "command"),
            "agent": ("org", "agent", "sub_agent"),
            "user": ("org", "team", "user"),
        }
        root_k, mid_k, leaf_k = kind_map[cat]
        segs = [s for s in ident.split("/") if s]
        for idx in range(len(segs)):
            sub = "/".join(segs[: idx + 1])
            if len(segs) == 1:
                kind = leaf_k
            elif idx == 0:
                kind = root_k
            elif idx == len(segs) - 1:
                kind = leaf_k
            else:
                kind = mid_k
            chain.append((f"{head}/{sub}", kind))
        return chain

    return [(raw, "resource")]


def materialize_resource_hierarchy(
    store: Any,
    resource: str,
    *,
    tool_mode: str | None = None,
    sensitivity: SensitivityLevel | str | None = None,
    declare_tool_mode: bool = True,
) -> list[tuple[str, str]]:
    """Persist ``perm:parent``, ``perm:resourceKind``, ``perm:toolMode``, and ``perm:sensitivity`` quads.

    ``declare_tool_mode=False`` (used for unapproved proposals) writes no tool mode at
    all, so an agent proposal can never make an MCP tool look like a declared read tool.
    """
    chain = derive_parent_chain(resource)[:MAX_HIERARCHY_DEPTH]
    if not chain:
        return []

    graph_node = pyoxigraph.NamedNode(GRAPH_IRI)
    p_parent = pyoxigraph.NamedNode(P_PARENT)
    p_kind = pyoxigraph.NamedNode(P_RESOURCE_KIND)
    p_sens = pyoxigraph.NamedNode(P_RESOURCE_SENSITIVITY)
    p_key = pyoxigraph.NamedNode(P_RESOURCE_KEY)
    p_mode = pyoxigraph.NamedNode(P_TOOL_MODE)
    p_declared = pyoxigraph.NamedNode(P_DECLARED_TOOL_MODE)

    quads: list[pyoxigraph.Quad] = []
    for idx, (res_key, kind) in enumerate(chain):
        node = pyoxigraph.NamedNode(resource_key_to_node_iri(res_key))
        quads.append(pyoxigraph.Quad(node, p_kind, pyoxigraph.Literal(kind), graph_node))
        quads.append(pyoxigraph.Quad(node, p_key, pyoxigraph.Literal(res_key), graph_node))

        eff_sens = (
            (
                sensitivity.value
                if isinstance(sensitivity, SensitivityLevel)
                else SensitivityLevel(sensitivity.strip().lower()).value
            )
            if (idx == len(chain) - 1 and sensitivity is not None)
            else resource_sensitivity(res_key).value
        )
        quads.append(pyoxigraph.Quad(node, p_sens, pyoxigraph.Literal(eff_sens), graph_node))

        if idx > 0:
            parent_key = chain[idx - 1][0]
            parent_node = pyoxigraph.NamedNode(resource_key_to_node_iri(parent_key))
            quads.append(pyoxigraph.Quad(node, p_parent, parent_node, graph_node))

        if declare_tool_mode and idx == len(chain) - 1 and kind == "mcp_tool":
            resolved_mode = (tool_mode or classify_mcp_tool_mode(res_key.rsplit("/", 1)[-1])).strip().lower()
            if resolved_mode not in _TOOL_MODE_RANKS:
                resolved_mode = "admin"
            quads.append(pyoxigraph.Quad(node, p_mode, pyoxigraph.Literal(resolved_mode), graph_node))
            quads.append(
                pyoxigraph.Quad(node, p_declared, pyoxigraph.Literal(resolved_mode), graph_node)
            )

    store.extend(quads)
    return chain


def ancestors_for_resource(store: Any, resource: str) -> list[str]:
    """Query Oxigraph via SPARQL ``perm:parent*`` for *resource* and all its materialized ancestors."""
    try:
        target_iri = resource_key_to_node_iri(resource)
    except ValueError:
        return []
    if any(ch.isspace() or ch in '<>"{}|^`\\' for ch in target_iri):
        return []

    q = f"""
    SELECT DISTINCT ?anc WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        <{target_iri}> <{P_PARENT}>* ?anc .
      }}
    }}
    """
    found: list[str] = []
    seen: set[str] = set()
    for row in store.query(q):
        term = row["anc"]
        if term is None:
            continue
        iri = str(term.value) if hasattr(term, "value") else str(term)
        key = node_iri_to_resource_key(iri)
        if key not in seen:
            seen.add(key)
            found.append(key)

    # Also include deterministic syntactic parents from derive_parent_chain
    # so inheritance works consistently even before explicit materialization
    for key, _ in reversed(derive_parent_chain(resource)):
        if key not in seen:
            seen.add(key)
            found.append(key)
    return found


_TOOL_MODE_RANKS = {"read": 1, "write": 2, "read-write": 3, "delete": 4, "admin": 5}


def get_declared_tool_mode(store: Any, resource: str) -> str | None:
    """Look up the trusted declared tool mode for an MCP tool (None if undeclared, C2/E3).

    Only ``perm:declaredToolMode`` quads count; these are never written by agent
    proposals. If several modes were declared, the most dangerous one wins, and an
    unrecognised mode is treated as ``admin`` (fail closed).
    """
    if validate_request_resource(resource) is None:
        return None
    cat = VOCABULARY.classify_resource(resource).name
    if cat != "mcp":
        return None
    parts = [p for p in resource.strip("/").split("/") if p]
    if len(parts) < 3:
        return None
    best: str | None = None
    try:
        node_iri = resource_key_to_node_iri(resource)
        q = f"""
        SELECT ?mode WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            <{node_iri}> <{P_DECLARED_TOOL_MODE}> ?mode .
          }}
        }}
        """
        for row in store.query(q):
            term = row["mode"]
            if term is None:
                continue
            mode = (str(term.value) if hasattr(term, "value") else str(term)).strip().lower()
            if mode not in _TOOL_MODE_RANKS:
                mode = "admin"
            if best is None or _TOOL_MODE_RANKS[mode] > _TOOL_MODE_RANKS[best]:
                best = mode
    except Exception:
        logger.debug("Declared tool mode lookup failed for %r", resource, exc_info=True)
        return None
    return best


def get_tool_mode(store: Any, resource: str) -> str | None:
    """Look up materialized ``perm:toolMode`` for an MCP tool, falling back to fail-closed classification."""
    declared = get_declared_tool_mode(store, resource)
    if declared is not None:
        return declared
    cat = VOCABULARY.classify_resource(resource).name
    if cat != "mcp":
        return None
    parts = [p for p in resource.strip("/").split("/") if p]
    if len(parts) < 3:
        return None
    return classify_mcp_tool_mode(parts[-1])


def can_inherit_from_parent(
    parent_resource: str,
    child_resource: str,
    *,
    granted_action: str | ActionTier,
    child_tool_mode: str | None = None,
    tool_mode_declared: bool = True,
) -> tuple[bool, str | None]:
    """Check whether a grant on *parent_resource* may inherit down to *child_resource*.

    Implements **sensitivity-guarded inheritance** and fail-closed MCP tool-mode scoping (C2/C8/C9):
    1. Path traversal segments (``..``) are always denied.
    2. ``secret/*`` resources never inherit from a parent by default.
    3. Higher-sensitivity children (e.g. ``code/src/.env``, ``code/src/.ssh/id_rsa``,
       ``table/orders.customer_ssn``) are excluded from lower-sensitivity parent grants.
    4. Protected control-plane resources (``table/audit_log``, ``permissions/*``)
       never inherit write/delete/admin from a parent.
    5. For MCP server -> tool inheritance, ``propose`` never covers ``execute``; ``read``
       only covers tools explicitly declared with ``perm:toolMode = "read"`` in the graph.
    """
    p_clean = parent_resource.strip().removesuffix("/*")
    c_clean = child_resource.strip()
    if ".." in c_clean.split("/") or ".." in p_clean.split("/"):
        return False, "Path traversal segments ('..') are not allowed."
    if p_clean == c_clean:
        return True, None

    child_cat = VOCABULARY.classify_resource(c_clean).name
    if child_cat == "secret":
        return (
            False,
            "Secrets never inherit automatically. Approve individual secret keys explicitly.",
        )

    parent_sens = resource_sensitivity(p_clean)
    child_sens = resource_sensitivity(c_clean)
    if child_sens.rank > parent_sens.rank:
        return (
            False,
            (
                f"Not covered by parent grant on {p_clean}. This item was detected as "
                f"{child_sens.value} by name (best-effort detection), so it is excluded from "
                "parent grants. Approve this item explicitly if needed."
            ),
        )

    tier = normalize_action(granted_action)
    if is_protected_control_plane(c_clean) and tier.rank >= ActionTier.WRITE.rank:
        return (
            False,
            (
                "Protected by safety invariants. Agents can never write or delete this resource, "
                "even when access is granted on the parent."
            ),
        )

    if child_cat == "mcp":
        if tier == ActionTier.PROPOSE:
            return (
                False,
                f"Server-level 'propose' grant on {p_clean} does not grant MCP tool execution.",
            )
        if tier == ActionTier.READ:
            if not tool_mode_declared or child_tool_mode != "read":
                return (
                    False,
                    (
                        f"Server-level 'read' grant on {p_clean} only covers MCP tools explicitly "
                        "declared with perm:toolMode='read' in the graph."
                    ),
                )
            return True, None

        if child_tool_mode is not None:
            mode = child_tool_mode.strip().lower()
            # M-7: Keep MCP tool-mode inheritance monotonic with the action lattice
            # (EXECUTE < WRITE < DELETE < ADMIN).
            if tier in (ActionTier.EXECUTE, ActionTier.WRITE):
                allowed_modes = {"read", "write", "read-write"}
            elif tier == ActionTier.DELETE:
                allowed_modes = {"read", "write", "read-write", "delete"}
            else:
                allowed_modes = {"read", "write", "read-write", "delete", "admin"}

            # The operation is an argument the agent chose: ``delete_repo`` called with
            # ``mode: read`` is still ``delete_repo``.
            child_parts = [p for p in c_clean.split("/") if p]
            if (
                not tool_mode_declared
                and len(child_parts) > 3
                and len([p for p in p_clean.split("/") if p]) < 3
                and mode in allowed_modes
            ):
                mode = (classify_mcp_tool_mode(child_parts[2]) or mode).strip().lower()

            if mode not in allowed_modes:
                return (
                    False,
                    f"MCP tool mode is '{mode}', which exceeds server-level '{tier.value}' grant on {p_clean}.",
                )

    return True, None


def build_resource_tree(
    graph: Any,
    *,
    subject: str | None = None,
) -> list[dict[str, Any]]:
    """Build a hierarchical resource tree with inheritance & exclusion metadata for `rac ui`."""
    store = graph.store
    q = f"""
    SELECT ?res ?parent ?kind ?sens ?key ?mode WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?res <{P_RESOURCE_KEY}> ?key .
        OPTIONAL {{ ?res <{P_PARENT}> ?parent }}
        OPTIONAL {{ ?res <{P_RESOURCE_KIND}> ?kind }}
        OPTIONAL {{ ?res <{P_RESOURCE_SENSITIVITY}> ?sens }}
        OPTIONAL {{ ?res <{P_DECLARED_TOOL_MODE}> ?mode }}
      }}
    }}
    """
    nodes_by_key: dict[str, dict[str, Any]] = {}
    parent_of: dict[str, str] = {}

    def _s(row: Any, col: str) -> str:
        try:
            t = row[col]
            if t is None:
                return ""
            return str(t.value) if hasattr(t, "value") else str(t)
        except (KeyError, AttributeError):
            return ""

    for row in store.query(q):
        key = _s(row, "key")
        if not key:
            continue
        parent_iri_str = _s(row, "parent")
        if parent_iri_str:
            parent_of[key] = node_iri_to_resource_key(parent_iri_str)
        nodes_by_key.setdefault(
            key,
            {
                "resource": key,
                "label": key.rsplit("/", 1)[-1],
                "category": VOCABULARY.classify_resource(key).name,
                "kind": _s(row, "kind") or "resource",
                "sensitivity": _s(row, "sens") or resource_sensitivity(key).value,
                "tool_mode": _s(row, "mode") or None,
                "tool_mode_declared": bool(_s(row, "mode")),
                "protected": is_protected_control_plane(key),
                "direct_grants": [],
                "inherited_from": None,
                "inherited_action": None,
                "inherited_until": None,
                "excluded_from_parent": False,
                "exclusion_reason": None,
                "excluded_descendants": [],
                "children": [],
            },
        )

    # Also ensure every grant's resource chain is represented in the tree
    all_grants = graph.list_grants(subject=subject) if subject else graph.list_grants()
    active_by_res: dict[str, list[GrantNode]] = {}
    for g in all_grants:
        chain = derive_parent_chain(g.resource)
        for idx, (rk, kind) in enumerate(chain):
            if rk not in nodes_by_key:
                nodes_by_key[rk] = {
                    "resource": rk,
                    "label": rk.rsplit("/", 1)[-1],
                    "category": VOCABULARY.classify_resource(rk).name,
                    "kind": kind,
                    "sensitivity": resource_sensitivity(rk).value,
                    "tool_mode": (
                        classify_mcp_tool_mode(rk.rsplit("/", 1)[-1]) if kind == "mcp_tool" else None
                    ),
                    "tool_mode_declared": False,
                    "protected": is_protected_control_plane(rk),
                    "direct_grants": [],
                    "inherited_from": None,
                    "inherited_action": None,
                    "inherited_until": None,
                    "excluded_from_parent": False,
                    "exclusion_reason": None,
                    "excluded_descendants": [],
                    "children": [],
                }
            if idx > 0 and rk not in parent_of:
                parent_of[rk] = chain[idx - 1][0]
        target_key = g.resource.strip().rstrip("/*") if g.resource.endswith("/*") else g.resource.strip()
        if target_key in nodes_by_key:
            nodes_by_key[target_key]["direct_grants"].append(
                {
                    "grant_id": g.grant_id,
                    "subject": g.subject,
                    "action": g.action,
                    "status": g.status.value,
                    "execution_mode": g.execution_mode.value,
                    "effective_until": g.effective_until.isoformat() if g.effective_until else None,
                }
            )
            if g.status.value == "approved":
                active_by_res.setdefault(target_key, []).append(g)

    # Wire parent -> children links
    roots: list[dict[str, Any]] = []
    for key in sorted(nodes_by_key):
        node = nodes_by_key[key]
        pkey = parent_of.get(key)
        if pkey and pkey in nodes_by_key and pkey != key:
            nodes_by_key[pkey]["children"].append(node)
        else:
            roots.append(node)

    # Propagate inheritance & sensitivity-guarded exclusion metadata downward (C10: depth-capped)
    def _propagate(
        node: dict[str, Any],
        inherited_grant: tuple[str, str, str | None] | None,
        depth: int = 0,
    ) -> list[str]:
        if depth >= MAX_HIERARCHY_DEPTH:
            return []
        res = node["resource"]
        own_active = active_by_res.get(res, [])
        next_inherited = inherited_grant

        if own_active:
            best = max(own_active, key=lambda g: normalize_action(g.action).rank)
            until_str = best.effective_until.isoformat() if best.effective_until else "Indefinite"
            next_inherited = (res, best.action, until_str)
        elif inherited_grant is not None:
            parent_res, parent_act, parent_until = inherited_grant
            ok, reason = can_inherit_from_parent(
                parent_res,
                res,
                granted_action=parent_act,
                child_tool_mode=node.get("tool_mode"),
                tool_mode_declared=bool(node.get("tool_mode_declared")),
            )
            if ok:
                node["inherited_from"] = parent_res
                node["inherited_action"] = parent_act
                node["inherited_until"] = parent_until
            else:
                node["excluded_from_parent"] = True
                node["exclusion_reason"] = reason

        # Compute sensitive/protected descendants for root-grant preview callout (§5b)
        node_sens = SensitivityLevel(node["sensitivity"])
        excluded_desc: list[str] = []
        for child in node["children"]:
            child_sens = SensitivityLevel(child["sensitivity"])
            if (
                child["protected"]
                or child_sens.rank > node_sens.rank
                or child["category"] == "secret"
            ):
                excluded_desc.append(child["label"])
            excluded_desc.extend(_propagate(child, next_inherited, depth + 1))

        node["excluded_descendants"] = sorted(set(excluded_desc))
        return node["excluded_descendants"]

    for root in roots:
        _propagate(root, None, 0)

    return roots


__all__ = [
    "MAX_HIERARCHY_DEPTH",
    "MAX_RESOURCE_LENGTH",
    "P_DECLARED_TOOL_MODE",
    "P_PARENT",
    "P_RESOURCE_KEY",
    "P_RESOURCE_KIND",
    "P_RESOURCE_SENSITIVITY",
    "P_TOOL_MODE",
    "ancestors_for_resource",
    "build_resource_tree",
    "can_inherit_from_parent",
    "classify_mcp_tool_mode",
    "derive_parent_chain",
    "get_declared_tool_mode",
    "get_tool_mode",
    "is_protected_control_plane",
    "is_strict_read_tool_name",
    "materialize_resource_hierarchy",
    "node_iri_to_resource_key",
    "normalize_for_matching",
    "resource_key_to_node_iri",
    "resource_sensitivity",
    "tokenize_name",
    "validate_request_resource",
]
