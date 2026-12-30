"""Zero-dependency local web UI server (`rac ui`) for Agent RAC (Open Source).

Serves a single-developer embedded local dashboard (Approval Queue, Active Grants,
History & Time-Travel Simulator, and the 4-Step Guided Onboarding Wizard) using
only the Python standard library ``http.server`` — no Node.js or FastAPI required.

Security model:
- Generates a 256-bit CSPRNG per-session bootstrap token printed only to the
  human operator's terminal (never embedded in unauthenticated ``GET /`` HTML).
- Exchanges the token via ``GET /?token=...`` or ``POST /api/auth/unlock`` for
  an ``HttpOnly; SameSite=Strict`` session cookie plus a session-bound CSRF
  token required in ``X-RAC-CSRF`` on every browser ``POST`` mutation.
- Enforces strict loopback ``Host`` and same-origin ``Origin`` checks to block
  DNS rebinding and cross-site request forgery.
- Never accepts ``approver_id`` from request bodies: all mutations are strictly
  attributed to the server-side human ``approver_id`` configured at startup.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
import webbrowser
from datetime import UTC, datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .data_scope import DATA_SCOPE_INVALID, DataScope, coerce_data_scope, describe_permission
from .exceptions import GraphShapeViolationError, PermissionInvariantViolation
from .grants import DataScopeError, GrantNode, ProposalRefusedError, proposer_for
from .graph import PermissionGraph
from .onboarding import (
    TOOL_CATALOG,
    browse_workspace,
    detect_toxic_combos,
    generate_integration_snippets,
    get_scan_root,
    load_sample_billing_agent,
    scan_mapped_directories,
)
from .signing import LockedKey, PassphraseError

logger = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).resolve().parent / "ui_static"
_INDEX_HTML = _STATIC_DIR / "index.html"

_DECISION_RE = re.compile(r"^/api/decisions/(dec_[A-Za-z0-9]{1,64})$")
_GRANT_ACTION_RE = re.compile(r"^/api/grants/([^/]+)/(approve|reject|revoke|supersede|lineage)$")
_RUN_ACTION_RE = re.compile(r"^/api/runs/([^/]+)/(steps|check|end)$")
_RUNTIME_APPROVAL_RE = re.compile(r"^/api/approvals/([^/]+)/([^/]+)/(approve|deny)$")
_RUNTIME_INV_RE = re.compile(r"^/api/runtime-invariants/([^/]+)$")
_SESSION_COOKIE = "rac_session"
_MAX_JSON_BODY_BYTES = 4 * 1024 * 1024
_TELEMETRY_SCAN_PATH = "/api/telemetry/scan"
_AGENT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_PROFILE_INPUT_FIELDS = ("display_name", "purpose", "owner", "runtime", "data_leak_protection")
_RUNTIMES = ("mcp", "python", "both")
_DEFAULT_SESSION_TTL_SECONDS = 8 * 3600
_DEFAULT_MAX_SESSIONS = 64


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    return datetime.fromisoformat(raw.strip())


def _is_single_table(resource: str) -> bool:
    return resource.startswith("table/") and "*" not in resource


def _describe_step_conditions(conds: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for c in conds:
        kind = c.get("kind")
        who = c.get("source_agent")
        who_prefix = f"{who} " if who and who != "self" else ("this agent " if who == "self" else "")
        if kind == "requires_step":
            parts.append(
                f"requires {who_prefix}{c.get('action') or '*'} {c.get('resource') or '*'} ({c.get('outcome') or 'success'})"
            )
        elif kind == "forbids_prior_step":
            target = c.get("resource") or (
                f"sensitivity>={c.get('min_sensitivity')}" if c.get("min_sensitivity") else "*"
            )
            parts.append(f"forbids prior {who_prefix}{c.get('action') or '*'} {target}")
        elif kind == "result_binding":
            parts.append(
                f"{c.get('bind_param')} {c.get('op')} prior({who_prefix}{c.get('action') or '*'} {c.get('resource') or '*'}).{c.get('result_field')}"
            )
        elif kind == "agent_status":
            parts.append(
                f"requires {c.get('source_agent') or '?'} status = {c.get('expected_status') or 'active'}"
            )
    return " AND ".join(parts)


def _serialize_grant(g: GrantNode) -> dict[str, Any]:
    out = g.model_dump(mode="json")
    requested = g.requested_data_scope
    final = g.data_scope
    out["requested_data_scope"] = requested.model_dump(mode="json") if requested else None
    out["data_scope"] = final.model_dump(mode="json") if final else None
    approved = getattr(g.status, "value", g.status) == "approved"
    effective = final if approved else requested
    if _is_single_table(g.resource):
        out["scope_summary"] = describe_permission(g.subject, g.action, g.resource, effective)
    else:
        out["scope_summary"] = f"{g.subject} may {g.action} {g.resource}"
    if g.param_constraints:
        from .param_constraints import coerce_param_constraints, describe_param_constraints

        out["param_constraints_summary"] = describe_param_constraints(
            coerce_param_constraints(g.param_constraints)
        )
    if g.step_conditions:
        out["step_conditions_summary"] = _describe_step_conditions(g.step_conditions)
    return out


def _scope_from_body(body: dict[str, Any]) -> DataScope | None:
    """Read the optional ``data_scope`` object; any problem becomes DATA_SCOPE_INVALID."""
    raw = body.get("data_scope")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise DataScopeError(DATA_SCOPE_INVALID, "data_scope must be an object")
    try:
        return coerce_data_scope(raw)
    except ValueError as exc:
        errors = getattr(exc, "errors", None)
        msg = str(exc)
        if callable(errors):
            try:
                first = errors()[0]
                where = ".".join(str(x) for x in first.get("loc", ()))
                msg = f"{where}: {first.get('msg', msg)}".strip(": ")
            except (IndexError, TypeError, KeyError):
                msg = str(exc)
        raise DataScopeError(DATA_SCOPE_INVALID, msg) from exc


def _agent_slug(raw: str) -> str:
    """Validate an agent ID from the wizard: lowercase letters, digits, '.', '_', '-'."""
    slug = raw.strip().removeprefix("agent:")
    if not _AGENT_SLUG_RE.match(slug):
        msg = (
            "Agent ID must be 1-63 characters: lowercase letters, digits, '.', '_' or '-', "
            "starting with a letter or digit (for example billing-bot)."
        )
        raise ValueError(msg)
    return slug


def _status_counts(grants: list[GrantNode]) -> dict[str, int]:
    out: dict[str, int] = {}
    for g in grants:
        key = getattr(g.status, "value", str(g.status))
        out[key] = out.get(key, 0) + 1
    return out


def _project_dirs(scan_root: Path | None) -> list[Path]:
    """The scan root and its direct subfolders: where project MCP config files live."""
    if scan_root is None:
        return []
    dirs = [scan_root]
    try:
        for child in sorted(scan_root.iterdir()):
            if child.is_dir() and not child.name.startswith(".") and not child.is_symlink():
                dirs.append(child)
    except OSError:
        pass
    return dirs[:200]


def _list_agents(graph: PermissionGraph) -> list[str]:
    """Every agent the dashboard knows of: grant subjects and agents in the decision log."""
    from .decision_log import search_records

    seen: set[str] = set()
    for g in graph.list_grants():
        if isinstance(g.subject, str) and g.subject.startswith("agent:"):
            seen.add(g.subject)
    for slug in graph.list_agents():
        if _AGENT_SLUG_RE.match(slug):
            seen.add(f"agent:{slug}")
    for r in search_records(graph.decision_log, record_type="decision"):
        aid = r.get("agent_id")
        if isinstance(aid, str) and aid.startswith("agent:"):
            seen.add(aid)
    return sorted(seen)


def _validate_server_approver(approver_id: str) -> str:
    """Validate the immutable server-side approver (strict ``human:<name>``, not a bot)."""
    from .grants import _validate_human_approver

    cleaned = (approver_id or "").strip()
    if not cleaned:
        msg = "approver_id must not be empty"
        raise ValueError(msg)
    try:
        return _validate_human_approver(cleaned)
    except ValueError:
        msg = f"UI approver_id must be a human identity ('human:<name>'), not an agent: {cleaned!r}"
        raise ValueError(msg) from None


# Proposals created through the local UI are attributed to the UI itself; the
# authenticated human is recorded only when they approve (no self-approval of a
# proposal recorded under their own identity, and no human provenance on proposals).
_UI_PROPOSER_ID = "rac-ui"

_STORE_UNAVAILABLE_DETAIL = (
    "Permission store unavailable (it may be locked by another rac process such as "
    "`rac mcp-proxy`, or an I/O error occurred). Retry once the other process exits."
)


def _require_execution_mode(body: dict[str, Any]) -> str:
    raw = body.get("execution_mode")
    if raw is None or not str(raw).strip():
        msg = (
            "execution_mode is required ('standing' or 'require_human_approval'); the "
            "proposer's requested mode is never inherited"
        )
        raise ValueError(msg)
    return str(raw)


class _LocalUiState:
    def __init__(
        self,
        graph: PermissionGraph,
        *,
        approver_id: str = "human:local-admin",
        scan_root: Path | None = None,
        disable_scan_root: bool = False,
        auth_token: str | None = None,
        bind_host: str = "127.0.0.1",
        approval_signer: Any = None,
        session_ttl_seconds: float = _DEFAULT_SESSION_TTL_SECONDS,
        max_sessions: int = _DEFAULT_MAX_SESSIONS,
    ) -> None:
        self.graph = graph
        self.approver_id = _validate_server_approver(approver_id)
        self.scan_root = None if disable_scan_root else scan_root
        self.disable_scan_root = disable_scan_root
        self.auth_token = auth_token or secrets.token_urlsafe(32)
        self.bind_host = bind_host
        self.approval_signer = approval_signer
        self.session_ttl_seconds = max(1.0, float(session_ttl_seconds))
        self.max_sessions = max(1, int(max_sessions))
        self._sessions: dict[str, tuple[str, float]] = {}  # session_id -> (csrf_token, expires_at)
        self._lock = threading.Lock()
        # MCP servers found on this machine, by id. Tool listing only ever starts a
        # server from this map: the browser sends an id, never a command.
        self.mcp_servers: dict[str, Any] = {}

    def _evict_locked(self, now: float) -> None:
        expired = [sid for sid, (_csrf, exp) in self._sessions.items() if exp <= now]
        for sid in expired:
            del self._sessions[sid]
        while len(self._sessions) >= self.max_sessions:
            oldest_sid = next(iter(self._sessions))
            del self._sessions[oldest_sid]

    def create_session(self) -> tuple[str, str]:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._evict_locked(now)
            self._sessions[sid] = (csrf, now + self.session_ttl_seconds)
        return sid, csrf

    def get_csrf(self, session_id: str | None) -> str | None:
        if not session_id:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return None
            csrf, exp = entry
            if exp <= now:
                del self._sessions[session_id]
                return None
            return csrf

    def revoke_session(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)


def create_ui_handler(state: _LocalUiState) -> type[BaseHTTPRequestHandler]:
    """Create a request handler class bound to *state*."""

    class LocalUiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            if os.getenv("AGENT_RAC_UI_VERBOSE"):
                super().log_message(format, *args)

        def _allowed_hosts(self) -> set[str]:
            port = self.server.server_address[1]
            hosts = {
                f"127.0.0.1:{port}",
                f"localhost:{port}",
                f"[::1]:{port}",
                "127.0.0.1",
                "localhost",
                "[::1]",
            }
            if state.bind_host and state.bind_host not in ("0.0.0.0", "::"):
                hosts.add(f"{state.bind_host}:{port}")
                hosts.add(state.bind_host)
            return hosts

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if not host:
                return False
            return host in self._allowed_hosts()

        def _check_origin(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower()
            if not origin:
                return True
            parsed = urlparse(origin)
            if parsed.scheme not in ("http", "https"):
                return False
            return parsed.netloc in self._allowed_hosts()

        def _session_cookie_id(self) -> str | None:
            raw_cookie = self.headers.get("Cookie")
            if not raw_cookie:
                return None
            jar = SimpleCookie()
            jar.load(raw_cookie)
            morsel = jar.get(_SESSION_COOKIE)
            return morsel.value if morsel is not None else None

        def _authenticate(self, *, require_csrf: bool) -> tuple[bool, int, str]:
            """Authenticate via ``X-RAC-Token`` header or ``rac_session`` cookie (+ CSRF on POST)."""
            header_token = (self.headers.get("X-RAC-Token") or "").strip()
            if header_token:
                if hmac.compare_digest(header_token, state.auth_token):
                    return True, HTTPStatus.OK, ""
                return False, HTTPStatus.UNAUTHORIZED, "Invalid X-RAC-Token"

            sid = self._session_cookie_id()
            expected_csrf = state.get_csrf(sid)
            if expected_csrf is None:
                return False, HTTPStatus.UNAUTHORIZED, "Authentication required"

            if require_csrf:
                provided_csrf = (self.headers.get("X-RAC-CSRF") or "").strip()
                if not provided_csrf or not hmac.compare_digest(provided_csrf, expected_csrf):
                    return False, HTTPStatus.FORBIDDEN, "Missing or invalid X-RAC-CSRF token"

            return True, HTTPStatus.OK, ""

        def _signer(self, body: dict[str, Any]) -> Any:
            """The approval key. A protected key is unlocked for this one request only."""
            key = state.approval_signer
            return key.unlock(str(body.get("passphrase") or "")) if isinstance(key, LockedKey) else key

        def _refuse_flagged(self, pending: Any, acknowledged: bool) -> bool:
            """Send 409 for a proposal screening blocked, or flagged and not acknowledged."""
            if pending is None or pending.status.value != "proposed":
                return False
            if pending.recommendation == "blocked":
                self._send_json(
                    {
                        "detail": "A permanent rule refuses this grant for an agent.",
                        "code": "blocked_by_rule",
                        "reasons": pending.recommendation_reasons,
                    },
                    HTTPStatus.CONFLICT,
                )
                return True
            if pending.recommendation == "reject" and not acknowledged:
                # The human decides, but must confirm they saw why it was flagged.
                self._send_json(
                    {
                        "detail": "Flagged as not recommended. Confirm to approve.",
                        "code": "acknowledge_required",
                        "reasons": pending.recommendation_reasons,
                    },
                    HTTPStatus.CONFLICT,
                )
                return True
            return False

        def _send_json(
            self,
            payload: Any,
            status: int = HTTPStatus.OK,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html_bytes: bytes, status: int = HTTPStatus.OK) -> None:
            nonce = secrets.token_urlsafe(18)
            rendered = html_bytes.replace(b"<script>", f'<script nonce="{nonce}">'.encode("ascii"), 1)
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(rendered)))
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(rendered)

        def _content_length(self) -> int:
            try:
                return max(0, int(self.headers.get("Content-Length", "0")))
            except ValueError:
                return 0

        def _read_json_body(self) -> dict[str, Any]:
            length = self._content_length()
            if length <= 0:
                return {}
            if length > _MAX_JSON_BODY_BYTES:
                msg = f"Request body is larger than {_MAX_JSON_BODY_BYTES // (1024 * 1024)} MiB"
                raise ValueError(msg)
            raw = self.rfile.read(length)
            if not raw:
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                msg = "Request body must be a JSON object"
                raise TypeError(msg)
            return parsed

        def _propose_from_form(self, body: dict[str, Any], proposer: str) -> GrantNode:
            """File one request from the dashboard's Propose Grant form."""
            return state.graph.propose_grant(
                str(body["subject"]),
                str(body["action"]),
                str(body["resource"]),
                proposed_by=proposer,
                risk_level=str(body.get("risk_level") or "medium"),
                sensitivity=body.get("sensitivity"),
                evidence=body.get("evidence"),
                reasoning=body.get("reasoning"),
                execution_mode=str(body.get("execution_mode") or "standing"),
                effective_from=_parse_iso_dt(body.get("effective_from")),
                effective_until=_parse_iso_dt(body.get("effective_until")),
                data_scope=_scope_from_body(body),
                param_constraints=body.get("param_constraints"),
                step_conditions=body.get("step_conditions"),
            )

        def _telemetry_scan(self, qs: dict[str, list[str]]) -> None:
            """Match an uploaded OTLP JSON trace file against one agent's decisions.

            The trace file is read in memory and dropped; it is never stored.
            """
            from .decision_log import search_records
            from .grants import _normalize_subject
            from .trace_coverage import MAX_TRACE_BYTES, TraceParseError, scan_traces

            raw_agent = (qs.get("agent") or [""])[0]
            if not raw_agent.strip():
                msg = "agent is required"
                raise ValueError(msg)
            agent_id = _normalize_subject(raw_agent)
            try:
                skew = float((qs.get("skew") or ["2"])[0])
            except ValueError:
                skew = 2.0
            skew = min(max(skew, 0.0), 10.0)

            length = self._content_length()
            if length <= 0:
                self._send_json({"detail": "Upload a trace file"}, HTTPStatus.BAD_REQUEST)
                return
            if length > MAX_TRACE_BYTES:
                self._send_json(
                    {"detail": f"Trace file is larger than {MAX_TRACE_BYTES // (1024 * 1024)} MiB"},
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                )
                return
            raw = self.rfile.read(length)

            log = state.graph.decision_log
            ok_chain, _, chain_err = log.verify()
            decisions = search_records(log, agent_id=agent_id, record_type="decision")
            grants = state.graph.list_grants(status="approved", subject=agent_id)
            try:
                report = scan_traces(
                    raw, decisions, agent_id=agent_id, approved_grants=grants, skew_seconds=skew
                )
            except (TraceParseError, UnicodeDecodeError) as exc:
                self._send_json(
                    {"detail": f"Could not read the trace file: {exc}", "code": "bad_trace_file"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            out = report.model_dump(mode="json")
            out["log_verified"] = ok_chain
            out["log_error"] = chain_err
            out["snippets"] = (
                generate_integration_snippets(agent_id.split(":", 1)[-1])
                if report.unguarded
                else None
            )
            self._send_json(out)

        def _effective_scan_root(self) -> Path | None:
            if state.disable_scan_root:
                return None
            return state.scan_root or get_scan_root()

        def _assert_within_scan_root(self, raw_path: str | Path) -> Path:
            """H-11: Enforce --scan-root containment for caller-supplied local paths."""
            sr = self._effective_scan_root()
            if sr is None:
                msg = "Workspace access is disabled (--no-scan-root)."
                raise ValueError(msg)
            sr_resolved = Path(sr).expanduser().resolve()
            target = Path(raw_path).expanduser().resolve()
            if not target.is_relative_to(sr_resolved):
                msg = f"Path {str(raw_path)!r} is outside configured --scan-root ({sr_resolved})."
                raise ValueError(msg)
            return target

        def do_GET(self) -> None:
            if not self._check_host():
                self._send_json({"detail": "Forbidden Host header"}, HTTPStatus.FORBIDDEN)
                return

            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                if path in ("/", "/index.html"):
                    if "token" in qs:
                        self._send_json(
                            {
                                "detail": (
                                    "Query-string token unlock (?token=...) is disabled to "
                                    "prevent browser history and log leakage. Use POST /api/auth/unlock."
                                )
                            },
                            HTTPStatus.BAD_REQUEST,
                        )
                        return

                    if not _INDEX_HTML.is_file():
                        self._send_json(
                            {"detail": "UI assets missing from installation"},
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                        )
                        return
                    self._send_html(_INDEX_HTML.read_bytes())
                    return

                if path == "/api/health":
                    self._send_json({"status": "ok", "mode": "oss-local-ui"})
                    return

                if path == "/api/session":
                    ok, status, detail = self._authenticate(require_csrf=False)
                    if not ok:
                        self._send_json({"authenticated": False, "detail": detail}, status)
                        return
                    sid = self._session_cookie_id()
                    csrf = state.get_csrf(sid)
                    sr = self._effective_scan_root()
                    self._send_json(
                        {
                            "authenticated": True,
                            "approver_id": state.approver_id,
                            "csrf_token": csrf,
                            "scan_root_configured": sr is not None,
                        }
                    )
                    return

                # All other /api/* GET endpoints require authentication
                ok, status, detail = self._authenticate(require_csrf=False)
                if not ok:
                    self._send_json({"detail": detail}, status)
                    return

                if path == "/api/resources/tree":
                    from .hierarchy import build_resource_tree

                    subject = (qs.get("subject") or [None])[0]
                    tree = build_resource_tree(state.graph, subject=subject or None)
                    self._send_json({"tree": tree, "roots": tree})
                    return

                if path == "/api/decisions" or _DECISION_RE.match(path):
                    from .decision_log import (
                        CODE_DESCRIPTIONS,
                        explain_text,
                        search_records,
                    )

                    log = state.graph.decision_log
                    ok_chain, _, chain_err = log.verify()
                    dm = _DECISION_RE.match(path)
                    if dm:
                        recs = search_records(log, decision_id=dm.group(1))
                        if not any(r.get("record_type") == "decision" for r in recs):
                            self._send_json({"detail": "Decision not found"}, HTTPStatus.NOT_FOUND)
                            return
                        self._send_json(
                            {
                                "records": recs,
                                "text": explain_text(recs),
                                "descriptions": CODE_DESCRIPTIONS,
                                "log_verified": ok_chain,
                                "log_error": chain_err,
                            }
                        )
                        return
                    try:
                        limit = max(1, min(int((qs.get("limit") or ["200"])[0]), 2000))
                    except ValueError:
                        limit = 200
                    decision_filter = (qs.get("decision") or [None])[0] or None
                    agent_filter = (qs.get("agent") or [None])[0] or None
                    recs = search_records(
                        log, agent_id=agent_filter, decision=decision_filter, record_type="decision"
                    )[-limit:]
                    recs.reverse()
                    self._send_json(
                        {
                            "decisions": recs,
                            "descriptions": CODE_DESCRIPTIONS,
                            "log_verified": ok_chain,
                            "log_error": chain_err,
                            "spool_pending": log.spool_pending(),
                            "halted": log.halted,
                        }
                    )
                    return

                if path == "/api/agents":
                    self._send_json({"agents": _list_agents(state.graph)})
                    return

                if path == "/api/agents/summary":
                    risk_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
                    all_g = state.graph.list_grants()
                    by_agent: dict[str, list[Any]] = {}
                    for g in all_g:
                        if isinstance(g.subject, str) and g.subject.startswith("agent:"):
                            by_agent.setdefault(g.subject, []).append(g)

                    agent_ids = _list_agents(state.graph)
                    summaries = []
                    for aid in agent_ids:
                        slug = aid.split(":", 1)[-1]
                        profile = state.graph.get_agent_profile(slug)
                        grants = by_agent.get(aid, [])
                        active = [g for g in grants if g.status == "approved"]
                        pending = [g for g in grants if g.status == "proposed"]
                        surfaces = {"mcp": 0, "files": 0, "code": 0, "tables": 0, "other": 0}
                        highest = "low"
                        for g in active:
                            res = g.resource or ""
                            if res.startswith("mcp/"):
                                surfaces["mcp"] += 1
                            elif res.startswith("code/github/"):
                                surfaces["code"] += 1
                            elif res.startswith("code/"):
                                surfaces["files"] += 1
                            elif res.startswith("table/"):
                                surfaces["tables"] += 1
                            else:
                                surfaces["other"] += 1
                            rl = (g.risk_level or "low").lower()
                            if risk_order.get(rl, 0) > risk_order.get(highest, 0):
                                highest = rl
                        can_del, del_reason = state.graph.can_delete_agent(slug)
                        status_val = "inactive" if profile.get("status") == "inactive" else "active"
                        summaries.append(
                            {
                                "agent_id": aid,
                                "slug": slug,
                                "status": status_val,
                                "can_delete": can_del,
                                "cannot_delete_reason": del_reason,
                                "profile": profile,
                                "counts": _status_counts(grants),
                                "surfaces": surfaces,
                                "highest_risk": highest if active else None,
                                "active_grants": [_serialize_grant(g) for g in active],
                                "pending_grants": [_serialize_grant(g) for g in pending],
                            }
                        )
                    summaries.sort(
                        key=lambda a: (
                            0 if a["status"] == "active" else 1,
                            0 if a["counts"].get("approved", 0) > 0 else 1,
                            -a["counts"].get("approved", 0),
                            -a["counts"].get("proposed", 0),
                            a["agent_id"],
                        )
                    )
                    self._send_json({"agents": summaries})
                    return

                if path == "/api/onboarding/agent":
                    raw = (qs.get("agent") or [""])[0]
                    slug = _agent_slug(raw)
                    agent_id = f"agent:{slug}"
                    grants = state.graph.list_grants(subject=agent_id)
                    profile = state.graph.get_agent_profile(slug)
                    self._send_json(
                        {
                            "agent_id": agent_id,
                            "exists": bool(grants or profile),
                            "profile": profile,
                            "grant_counts": _status_counts(grants),
                        }
                    )
                    return

                if path == "/api/onboarding/mcp/servers":
                    from .mcp_discovery import detect_agent_platforms, discover_mcp_servers

                    sr = self._effective_scan_root()
                    proj_dirs = _project_dirs(sr)
                    servers = discover_mcp_servers(home=Path.home(), project_dirs=proj_dirs)
                    platforms = detect_agent_platforms(
                        home=Path.home(), project_dirs=proj_dirs, servers=servers
                    )
                    state.mcp_servers = {srv.id: srv for srv in servers}
                    # Raw argv and URLs may carry secrets; the page gets the redacted forms.
                    self._send_json(
                        {
                            "servers": [
                                srv.model_dump(exclude={"command", "url"}) for srv in servers
                            ],
                            "platforms": [p.model_dump() for p in platforms],
                        }
                    )
                    return

                if path == "/api/onboarding/fs-dirs":
                    from .file_access import list_local_directories

                    if state.disable_scan_root:
                        msg = "Workspace access is disabled (--no-scan-root)."
                        raise ValueError(msg)
                    dir_param = (qs.get("path") or [""])[0].strip()
                    sr = self._effective_scan_root()
                    if dir_param:
                        dir_param = str(self._assert_within_scan_root(dir_param))
                    self._send_json(list_local_directories(dir_param, default_dir=sr))
                    return

                if path == "/api/onboarding/files":
                    from .file_access import browse_files

                    rel_path = (qs.get("path") or [""])[0]
                    ws_param = (qs.get("workspace") or [""])[0].strip()
                    if ws_param:
                        if state.disable_scan_root:
                            msg = "Workspace access is disabled (--no-scan-root)."
                            raise ValueError(msg)
                        ws_root = self._assert_within_scan_root(ws_param)
                        if not ws_root.is_dir():
                            raise FileNotFoundError(f"Workspace directory not found: {ws_param}")
                        self._send_json(browse_files(rel_path, root=ws_root))
                    else:
                        self._send_json(browse_files(rel_path, root=self._effective_scan_root()))
                    return

                if path == "/api/grants":
                    status_filter = (qs.get("status") or [None])[0]
                    subject_filter = (qs.get("subject") or [None])[0]
                    risk_filter = (qs.get("risk_level") or [None])[0]
                    as_of_raw = (qs.get("as_of") or [None])[0]
                    grants = state.graph.list_grants(
                        status=status_filter,
                        subject=subject_filter,
                        risk_level=risk_filter,
                        as_of=_parse_iso_dt(as_of_raw),
                    )
                    self._send_json({"grants": [_serialize_grant(g) for g in grants]})
                    return

                if path == "/api/approvals/pending":
                    self._send_json({"requests": state.graph.activity.list_pending_approvals()})
                    return

                if path == "/api/errors":
                    limit = int((qs.get("limit") or ["200"])[0])
                    sev = (qs.get("severity") or [None])[0]
                    cat = (qs.get("category") or [None])[0]
                    errors = state.graph.error_log.read(limit=limit, severity=sev, category=cat)
                    summary = state.graph.error_log.summary()
                    self._send_json({"errors": errors, **summary})
                    return

                if path == "/api/runs":
                    from .invariants import RUNTIME_INVARIANTS

                    agent_filter = (qs.get("agent") or [None])[0]
                    runs_out = []
                    for meta in state.graph.list_active_runs(agent_id=agent_filter):
                        d = meta.model_dump(mode="json")
                        d["steps"] = [
                            s.model_dump(mode="json")
                            for s in state.graph.activity.get_run_steps(meta.run_id)
                        ]
                        runs_out.append(d)
                    enabled_ov = getattr(state.graph, "_enabled_runtime_invariants", set())
                    invs_out = [
                        {
                            "name": sp.name,
                            "description": sp.description,
                            "severity": sp.severity,
                            "enabled": bool(sp.enabled or sp.name in enabled_ov),
                        }
                        for sp in RUNTIME_INVARIANTS.list()
                    ]
                    self._send_json({"runs": runs_out, "runtime_invariants": invs_out})
                    return

                if path == "/api/onboarding/catalog":
                    sr = self._effective_scan_root()
                    self._send_json(
                        {
                            "tools": [t.model_dump(mode="json") for t in TOOL_CATALOG],
                            "scan_root_configured": sr is not None,
                            "scan_root": str(sr) if sr is not None else None,
                        }
                    )
                    return

                if path == "/api/onboarding/browse":
                    rel_path = (qs.get("path") or [""])[0]
                    result = browse_workspace(rel_path, root=self._effective_scan_root())
                    self._send_json(result)
                    return

                m = _GRANT_ACTION_RE.match(path)
                if m and m.group(2) == "lineage":
                    grant_id = m.group(1)
                    chain = state.graph.get_supersedes_chain(grant_id)
                    if not chain:
                        self._send_json(
                            {"detail": f"Grant not found: {grant_id}"}, HTTPStatus.NOT_FOUND
                        )
                        return
                    self._send_json({"lineage": [_serialize_grant(g) for g in chain]})
                    return

                self._send_json({"detail": f"Not found: {path}"}, HTTPStatus.NOT_FOUND)
            except LookupError as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
            except PermissionError as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.FORBIDDEN)
            except (ValueError, TypeError, FileNotFoundError) as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
            except (OSError, RuntimeError):
                # B17: locked / unavailable store -> clean 503, never a stack trace
                self._send_json(
                    {"detail": _STORE_UNAVAILABLE_DETAIL, "code": "store_unavailable"},
                    HTTPStatus.SERVICE_UNAVAILABLE,
                )
            except Exception:  # pragma: no cover - defensive fallback
                logger.exception("Unhandled error in GET %s", path)
                self._send_json(
                    {"detail": "Internal server error", "code": "internal_error"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )

        def do_POST(self) -> None:
            if not self._check_host():
                self._send_json({"detail": "Forbidden Host header"}, HTTPStatus.FORBIDDEN)
                return
            if not self._check_origin():
                self._send_json({"detail": "Cross-origin POST blocked"}, HTTPStatus.FORBIDDEN)
                return

            parsed = urlparse(self.path)
            path = parsed.path
            body: dict[str, Any] = {}

            try:
                # The telemetry scan takes the raw trace file as its body; read it later,
                # after authentication, with its own size limit.
                body = {} if path == _TELEMETRY_SCAN_PATH else self._read_json_body()

                if path == "/api/auth/unlock":
                    provided = str(body.get("token") or "").strip()
                    if not provided or not hmac.compare_digest(provided, state.auth_token):
                        self._send_json({"detail": "Invalid session token"}, HTTPStatus.UNAUTHORIZED)
                        return
                    sid, csrf = state.create_session()
                    self._send_json(
                        {
                            "authenticated": True,
                            "approver_id": state.approver_id,
                            "csrf_token": csrf,
                        },
                        HTTPStatus.OK,
                        extra_headers={
                            "Set-Cookie": f"{_SESSION_COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/"
                        },
                    )
                    return

                # All other POST endpoints require session + CSRF (or X-RAC-Token)
                ok, status, detail = self._authenticate(require_csrf=True)
                if not ok:
                    self._send_json({"detail": detail}, status)
                    return

                if path == "/api/auth/logout":
                    state.revoke_session(self._session_cookie_id())
                    self._send_json(
                        {"authenticated": False},
                        HTTPStatus.OK,
                        extra_headers={
                            "Set-Cookie": f"{_SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                        },
                    )
                    return

                if path == "/api/grants/propose":
                    # Same flow as the Onboard button: a one-request onboarding run.
                    with proposer_for(
                        state.graph,
                        str(body["subject"]).strip(),
                        _UI_PROPOSER_ID,
                        created_by=state.approver_id,
                    ) as proposer:
                        node = self._propose_from_form(body, proposer)
                    self._send_json(_serialize_grant(node), HTTPStatus.CREATED)
                    return

                ra_match = _RUNTIME_APPROVAL_RE.match(path)
                if ra_match is not None:
                    run_id = unquote(ra_match.group(1))
                    step_id = unquote(ra_match.group(2))
                    op = ra_match.group(3)
                    if op == "approve":
                        out = state.graph.approve_runtime_request(
                            run_id,
                            step_id,
                            approver_id=state.approver_id,
                            switch_to_auto=bool(body.get("switch_to_auto")),
                            signer=self._signer(body),
                            request_digest=(
                                str(body["request_digest"]) if body.get("request_digest") else None
                            ),
                        )
                    else:
                        out = state.graph.deny_runtime_request(
                            run_id,
                            step_id,
                            approver_id=state.approver_id,
                            reason=str(body.get("reason") or ""),
                        )
                    self._send_json(out)
                    return

                if path == "/api/runs/start":
                    agent_id = str(body.get("agent_id") or "").strip()
                    if not agent_id:
                        raise ValueError("agent_id is required")
                    meta = state.graph.start_run(
                        agent_id,
                        run_id=(str(body["run_id"]).strip() if body.get("run_id") else None),
                        ttl_seconds=(int(body["ttl_seconds"]) if body.get("ttl_seconds") else None),
                        max_steps=(int(body["max_steps"]) if body.get("max_steps") else None),
                    )
                    self._send_json({"run": meta.model_dump(mode="json")}, HTTPStatus.CREATED)
                    return

                if path == "/api/runs/sweep":
                    swept = state.graph.sweep_expired_runs()
                    self._send_json(
                        {
                            "swept_count": len(swept),
                            "swept_run_ids": [r.run_id for r in swept],
                        }
                    )
                    return

                rm = _RUN_ACTION_RE.match(path)
                if rm:
                    rid, r_act = rm.group(1), rm.group(2)
                    if r_act == "steps":
                        step = state.graph.activity.record_step(
                            rid,
                            agent_id=str(body.get("agent_id") or "").strip()
                            or (
                                state.graph.activity.get_run(rid).agent_id
                                if state.graph.activity.get_run(rid)
                                else "agent:unknown"
                            ),
                            action=str(body["action"]),
                            resource=str(body["resource"]),
                            outcome=str(body.get("outcome") or "success"),  # type: ignore[arg-type]
                            sensitivity=body.get("sensitivity") or None,
                            result_fields=body.get("result_fields") or None,
                        )
                        self._send_json({"step": step.model_dump(mode="json")}, HTTPStatus.CREATED)
                        return
                    if r_act == "check":
                        meta = state.graph.activity.get_run(rid)
                        ag = str(body.get("agent_id") or "").strip() or (
                            meta.agent_id if meta else ""
                        )
                        rec = state.graph.explain_access(
                            ag,
                            str(body["action"]),
                            str(body["resource"]),
                            run_id=rid,
                            arguments=body.get("arguments") or None,
                        )
                        self._send_json(
                            {
                                "decision": rec.decision,
                                "decision_id": rec.decision_id,
                                "rule": rec.rule,
                                "rule_detail": rec.rule_detail,
                                "codes": rec.codes,
                                "matched_grants": rec.matched_grants,
                                "candidates": [c.model_dump(mode="json") for c in rec.candidates],
                            }
                        )
                        return
                    if r_act == "end":
                        archived = state.graph.end_run(rid, end_reason="manual")
                        self._send_json({"archived": archived.model_dump(mode="json")})
                        return

                im = _RUNTIME_INV_RE.match(path)
                if im:
                    inv_name = im.group(1)
                    if bool(body.get("enabled")):
                        state.graph.enable_runtime_invariant(inv_name)
                    else:
                        self._signer(body)
                        state.graph.disable_runtime_invariant(inv_name)
                    self._send_json({"name": inv_name, "enabled": bool(body.get("enabled"))})
                    return

                if path == _TELEMETRY_SCAN_PATH:
                    self._telemetry_scan(parse_qs(parsed.query))
                    return

                if path == "/api/onboarding/agent":
                    slug = _agent_slug(str(body.get("agent_id") or ""))
                    runtime = str(body.get("runtime") or "mcp")
                    if runtime not in _RUNTIMES:
                        msg = f"runtime must be one of {', '.join(_RUNTIMES)}"
                        raise ValueError(msg)
                    fields = {f: body.get(f) for f in _PROFILE_INPUT_FIELDS if f in body}
                    if "data_leak_protection" in fields:
                        v = fields["data_leak_protection"]
                        fields["data_leak_protection"] = (
                            "true"
                            if v is True or str(v or "").strip().lower() == "true"
                            else "false"
                        )
                        before = state.graph.get_agent_profile(slug).get("data_leak_protection")
                        if before == "true" and fields["data_leak_protection"] == "false":
                            self._signer(body)
                    fields["runtime"] = runtime
                    sr = self._effective_scan_root()
                    if sr is not None:
                        fields["workspace_root"] = str(sr)
                    profile = state.graph.set_agent_profile(
                        slug, updated_by=state.approver_id, **fields
                    )
                    self._send_json({"agent_id": f"agent:{slug}", "profile": profile})
                    return

                if path == "/api/onboarding/mcp/tools":
                    from .mcp_discovery import McpDiscoveryError, list_server_tools

                    server_id = str(body.get("server_id") or "")
                    srv = state.mcp_servers.get(server_id)
                    if srv is None:
                        self._send_json(
                            {"detail": "Unknown server. Refresh the server list and try again."},
                            HTTPStatus.NOT_FOUND,
                        )
                        return
                    if srv.untrusted and body.get("confirm_untrusted") is not True:
                        self._send_json(
                            {
                                "detail": "This server comes from a project config file. "
                                "Confirm that its command may run.",
                                "code": "confirm_untrusted_required",
                            },
                            HTTPStatus.CONFLICT,
                        )
                        return
                    try:
                        listing = list_server_tools(
                            srv, allow_untrusted=bool(body.get("confirm_untrusted") is True)
                        )
                    except McpDiscoveryError as exc:
                        self._send_json(
                            {"detail": str(exc), "code": "mcp_connect_failed"},
                            HTTPStatus.BAD_GATEWAY,
                        )
                        return
                    from .tool_contracts import read_tool_parameters, suggest_parameter

                    data = listing.model_dump(mode="json")
                    for tool in data["tools"]:
                        tool["links"] = read_tool_parameters(state.graph.store, tool["resource"])
                        for param in tool["parameters"]:
                            param["suggested"] = suggest_parameter(
                                tool["name"], param["name"], read_only=bool(tool["read_only_hint"])
                            )
                    self._send_json(data)
                    return

                if path == "/api/onboarding/mcp/parameters":
                    self._signer(body)
                    for item in body.get("tools") or []:
                        state.graph.set_tool_parameters(
                            str(item["tool"]), item["parameters"], approver_id=state.approver_id
                        )
                    self._send_json({"ok": True})
                    return

                if path == "/api/onboarding/pick-folder":
                    import shutil
                    import subprocess
                    import sys as _sys

                    if state.disable_scan_root:
                        msg = "Workspace access is disabled (--no-scan-root)."
                        raise ValueError(msg)
                    prompt = str(body.get("prompt") or "Choose a folder")[:120]
                    prompt_clean = re.sub(r"[\x00-\x1f\x7f]", " ", prompt).strip() or "Choose a folder"
                    chosen: str | None = None
                    if _sys.platform == "darwin":
                        # Pass prompt out-of-band via argv (never interpolated into AppleScript code).
                        script = (
                            "on run argv\n"
                            "  return POSIX path of (choose folder with prompt (item 1 of argv))\n"
                            "end run"
                        )
                        proc = subprocess.run(
                            ["osascript", "-e", script, "--", prompt_clean],
                            capture_output=True,
                            text=True,
                            timeout=120,
                            check=False,
                        )
                        if proc.returncode == 0 and proc.stdout.strip():
                            chosen = proc.stdout.strip().rstrip("/") or "/"
                        elif "User canceled" in (proc.stderr or "") or proc.returncode == 1:
                            self._send_json({"cancelled": True, "path": None})
                            return
                        else:
                            raise ValueError(
                                f"Could not open macOS folder picker: {(proc.stderr or '').strip()[:200]}"
                            )
                    elif _sys.platform.startswith("linux"):
                        if shutil.which("zenity"):
                            proc = subprocess.run(
                                ["zenity", "--file-selection", "--directory", f"--title={prompt_clean}"],
                                capture_output=True,
                                text=True,
                                timeout=120,
                                check=False,
                            )
                            if proc.returncode == 0 and proc.stdout.strip():
                                chosen = proc.stdout.strip()
                            else:
                                self._send_json({"cancelled": True, "path": None})
                                return
                        elif shutil.which("kdialog"):
                            proc = subprocess.run(
                                ["kdialog", "--getexistingdirectory", str(Path.home())],
                                capture_output=True,
                                text=True,
                                timeout=120,
                                check=False,
                            )
                            if proc.returncode == 0 and proc.stdout.strip():
                                chosen = proc.stdout.strip()
                            else:
                                self._send_json({"cancelled": True, "path": None})
                                return
                        else:
                            raise ValueError("No native folder picker (zenity/kdialog) available on this system.")
                    elif _sys.platform == "win32":
                        # Pass prompt out-of-band via environment variable (never interpolated into PowerShell code).
                        ps = (
                            "Add-Type -AssemblyName System.Windows.Forms;"
                            "$f = New-Object System.Windows.Forms.FolderBrowserDialog;"
                            "$f.Description = $env:RAC_PICKER_PROMPT;"
                            "if ($f.ShowDialog() -eq 'OK') { Write-Output $f.SelectedPath }"
                        )
                        ps_env = {**os.environ, "RAC_PICKER_PROMPT": prompt_clean}
                        proc = subprocess.run(
                            ["powershell", "-NoProfile", "-Command", ps],
                            capture_output=True,
                            text=True,
                            timeout=120,
                            check=False,
                            env=ps_env,
                        )
                        if proc.returncode == 0 and proc.stdout.strip():
                            chosen = proc.stdout.strip()
                        else:
                            self._send_json({"cancelled": True, "path": None})
                            return
                    else:
                        raise ValueError("Native folder picker is not supported on this platform.")

                    self._send_json({"cancelled": False, "path": chosen})
                    return

                if path == "/api/onboarding/github/repos":
                    import shutil
                    import subprocess

                    import httpx

                    explicit_tok = str(body.get("token") or "").strip()
                    tok = explicit_tok or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
                    auth_source = "token" if explicit_tok else ("env" if tok else "")
                    if not tok:
                        gh_bin = (
                            shutil.which("gh")
                            or next(
                                (
                                    str(p)
                                    for p in (
                                        Path.home() / "homebrew" / "bin" / "gh",
                                        Path("/opt/homebrew/bin/gh"),
                                        Path("/usr/local/bin/gh"),
                                    )
                                    if p.is_file()
                                ),
                                None,
                            )
                        )
                        if gh_bin:
                            proc = subprocess.run(
                                [gh_bin, "auth", "token"],
                                capture_output=True,
                                text=True,
                                timeout=10,
                                check=False,
                            )
                            if proc.returncode == 0 and proc.stdout.strip():
                                tok = proc.stdout.strip()
                                auth_source = "gh_cli"
                    if not tok:
                        self._send_json(
                            {
                                "connected": False,
                                "user": None,
                                "repos": [],
                                "detail": "Not signed in to GitHub. Run `gh auth login` or paste a GitHub Personal Access Token below.",
                            }
                        )
                        return

                    headers = {
                        "Authorization": f"Bearer {tok}",
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                    }
                    try:
                        with httpx.Client(timeout=15.0) as hc:
                            u_resp = hc.get("https://api.github.com/user", headers=headers)
                            if u_resp.status_code == 401:
                                self._send_json(
                                    {
                                        "connected": False,
                                        "user": None,
                                        "repos": [],
                                        "detail": "GitHub authentication failed (401). Check your token or run `gh auth login`.",
                                    }
                                )
                                return
                            u_resp.raise_for_status()
                            login = u_resp.json().get("login")
                            r_resp = hc.get(
                                "https://api.github.com/user/repos",
                                headers=headers,
                                params={"sort": "updated", "per_page": 60, "affiliation": "owner,collaborator,organization_member"},
                            )
                            r_resp.raise_for_status()
                            raw_repos = r_resp.json()
                    except httpx.HTTPError as exc:
                        raise ValueError(f"GitHub API request failed: {type(exc).__name__}") from exc

                    repos = [
                        {
                            "full_name": r.get("full_name", ""),
                            "name": r.get("name", ""),
                            "private": bool(r.get("private", False)),
                            "default_branch": r.get("default_branch") or "main",
                            "description": (r.get("description") or "")[:140],
                            "language": r.get("language") or "",
                        }
                        for r in raw_repos
                        if isinstance(r, dict) and r.get("full_name")
                    ]
                    self._send_json(
                        {
                            "connected": True,
                            "auth_source": auth_source,
                            "user": login,
                            "repos": repos,
                        }
                    )
                    return

                if path == "/api/onboarding/github/tree":
                    import re as _re
                    import shutil
                    import subprocess

                    import httpx

                    raw_repo = str(body.get("repo") or "").strip().removesuffix(".git").rstrip("/")
                    m_gh = _re.fullmatch(
                        r"(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
                        raw_repo,
                    )
                    if not m_gh:
                        raise ValueError("Invalid GitHub repository slug.")
                    repo_slug = m_gh.group(1)
                    branch = str(body.get("branch") or "main").strip()
                    if not _re.fullmatch(r"[A-Za-z0-9._/\-]{1,128}", branch):
                        raise ValueError("Invalid branch name.")

                    tok = str(body.get("token") or "").strip() or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
                    if not tok:
                        gh_bin = shutil.which("gh") or next(
                            (
                                str(p)
                                for p in (
                                    Path.home() / "homebrew" / "bin" / "gh",
                                    Path("/opt/homebrew/bin/gh"),
                                    Path("/usr/local/bin/gh"),
                                )
                                if p.is_file()
                            ),
                            None,
                        )
                        if gh_bin:
                            proc = subprocess.run(
                                [gh_bin, "auth", "token"],
                                capture_output=True,
                                text=True,
                                timeout=10,
                                check=False,
                            )
                            if proc.returncode == 0 and proc.stdout.strip():
                                tok = proc.stdout.strip()

                    headers = {
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                    }
                    if tok:
                        headers["Authorization"] = f"Bearer {tok}"

                    try:
                        with httpx.Client(timeout=15.0) as hc:
                            t_resp = hc.get(
                                f"https://api.github.com/repos/{repo_slug}/git/trees/{branch}",
                                headers=headers,
                                params={"recursive": "1"},
                            )
                            t_resp.raise_for_status()
                            tdata = t_resp.json()
                    except httpx.HTTPError as exc:
                        raise ValueError(f"Could not load repository tree for {repo_slug}@{branch}: {type(exc).__name__}") from exc

                    entries = []
                    for item in (tdata.get("tree") or [])[:1500]:
                        p = item.get("path")
                        kind = "dir" if item.get("type") == "tree" else "file"
                        if isinstance(p, str) and p:
                            entries.append({"path": p, "kind": kind})
                    self._send_json(
                        {
                            "repo": repo_slug,
                            "branch": branch,
                            "truncated": bool(tdata.get("truncated", False)),
                            "entries": entries,
                        }
                    )
                    return

                if path == "/api/onboarding/codebase/schema":
                    import base64
                    import re as _re
                    import shutil
                    import subprocess

                    import httpx

                    from .schema_discovery import (
                        discover_schema_from_files,
                        discover_schema_in_dirs,
                        is_schema_candidate_path,
                    )

                    source = str(body.get("source") or "local").strip().lower()
                    if source == "local":
                        if state.disable_scan_root:
                            raise ValueError("Workspace access is disabled (--no-scan-root).")
                        workspaces = [
                            self._assert_within_scan_root(str(w).strip())
                            for w in (body.get("workspaces") or [])
                            if str(w).strip()
                        ]
                        if not workspaces:
                            raise ValueError("Provide at least one local codebase directory.")
                        res = discover_schema_in_dirs(workspaces)
                        self._send_json(res.model_dump(mode="json"))
                        return

                    if source == "github":
                        raw_repo = str(body.get("repo") or "").strip().removesuffix(".git").rstrip("/")
                        m_gh = _re.fullmatch(
                            r"(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
                            raw_repo,
                        )
                        if not m_gh:
                            raise ValueError("Invalid GitHub repository slug.")
                        repo_slug = m_gh.group(1)
                        branch = str(body.get("branch") or "main").strip()
                        if not _re.fullmatch(r"[A-Za-z0-9._/\-]{1,128}", branch):
                            raise ValueError("Invalid branch name.")

                        tok = (
                            str(body.get("token") or "").strip()
                            or os.environ.get("GITHUB_TOKEN")
                            or os.environ.get("GH_TOKEN")
                            or ""
                        )
                        if not tok:
                            gh_bin = shutil.which("gh") or next(
                                (
                                    str(p)
                                    for p in (
                                        Path.home() / "homebrew" / "bin" / "gh",
                                        Path("/opt/homebrew/bin/gh"),
                                        Path("/usr/local/bin/gh"),
                                    )
                                    if p.is_file()
                                ),
                                None,
                            )
                            if gh_bin:
                                proc = subprocess.run(
                                    [gh_bin, "auth", "token"],
                                    capture_output=True,
                                    text=True,
                                    timeout=10,
                                    check=False,
                                )
                                if proc.returncode == 0 and proc.stdout.strip():
                                    tok = proc.stdout.strip()

                        headers = {
                            "Accept": "application/vnd.github+json",
                            "X-GitHub-Api-Version": "2022-11-28",
                        }
                        if tok:
                            headers["Authorization"] = f"Bearer {tok}"

                        fetched: list[tuple[str, str]] = []
                        warnings: list[str] = []
                        try:
                            with httpx.Client(timeout=20.0) as hc:
                                t_resp = hc.get(
                                    f"https://api.github.com/repos/{repo_slug}/git/trees/{branch}",
                                    headers=headers,
                                    params={"recursive": "1"},
                                )
                                t_resp.raise_for_status()
                                items = t_resp.json().get("tree") or []
                                candidates = [
                                    item
                                    for item in items
                                    if item.get("type") == "blob"
                                    and isinstance(item.get("path"), str)
                                    and is_schema_candidate_path(item["path"])
                                    and int(item.get("size") or 0) <= 512 * 1024
                                ]
                                if len(candidates) > 30:
                                    warnings.append(
                                        f"Found {len(candidates)} schema files; scanned the first 30."
                                    )
                                    candidates = candidates[:30]
                                for item in candidates:
                                    sha = item.get("sha")
                                    rel_p = item["path"]
                                    if not sha:
                                        continue
                                    b_resp = hc.get(
                                        f"https://api.github.com/repos/{repo_slug}/git/blobs/{sha}",
                                        headers=headers,
                                    )
                                    if b_resp.status_code != 200:
                                        continue
                                    bdata = b_resp.json()
                                    if bdata.get("encoding") == "base64" and isinstance(
                                        bdata.get("content"), str
                                    ):
                                        raw_bytes = base64.b64decode(bdata["content"])
                                        fetched.append(
                                            (rel_p, raw_bytes.decode("utf-8", errors="replace"))
                                        )
                        except httpx.HTTPError as exc:
                            raise ValueError(
                                f"GitHub schema discovery failed for {repo_slug}: {type(exc).__name__}"
                            ) from exc

                        res = discover_schema_from_files(fetched)
                        res.warnings.extend(warnings)
                        self._send_json(res.model_dump(mode="json"))
                        return

                    raise ValueError(f"Unsupported schema discovery source: {source!r}")

                if path == "/api/onboarding/files/plan":
                    from .file_access import plan_multi_workspace_grants

                    selections = body.get("selections") or []
                    if not isinstance(selections, list):
                        msg = "selections must be a list"
                        raise ValueError(msg)
                    if state.disable_scan_root:
                        msg = "Workspace access is disabled (--no-scan-root)."
                        raise ValueError(msg)
                    for sel in selections:
                        if isinstance(sel, dict) and sel.get("workspace"):
                            self._assert_within_scan_root(str(sel["workspace"]).strip())
                    plan = plan_multi_workspace_grants(
                        selections, default_root=self._effective_scan_root()
                    )
                    self._send_json(plan.model_dump(mode="json"))
                    return

                if path == "/api/onboarding/code-tree":
                    import base64
                    import re as _re
                    import subprocess
                    import tempfile

                    try:
                        from .code_tree import CodeTree, build_code_tree
                    except ImportError:
                        self._send_json(
                            {"detail": "Codebase scanning is not available in this build."},
                            HTTPStatus.NOT_IMPLEMENTED,
                        )
                        return
                    server_name = str(body.get("server_name") or "tools").strip() or "tools"
                    if not _AGENT_SLUG_RE.fullmatch(server_name):
                        msg = "Server name: lowercase letters, digits, '.', '_' or '-'."
                        raise ValueError(msg)

                    source = str(body.get("source") or "local").strip().lower()
                    if source == "github":
                        raw_repo = str(body.get("repo") or "").strip()
                        raw_repo = raw_repo.removesuffix(".git").rstrip("/")
                        m_gh = _re.fullmatch(
                            r"(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
                            raw_repo,
                        )
                        if not m_gh:
                            msg = "Enter a GitHub repo as owner/repo or https://github.com/owner/repo."
                            raise ValueError(msg)
                        repo_slug = m_gh.group(1)
                        branch = str(body.get("branch") or "").strip()
                        if branch and not _re.fullmatch(r"[A-Za-z0-9._/\-]{1,128}", branch):
                            msg = "Invalid branch or ref name."
                            raise ValueError(msg)
                        token = str(body.get("token") or "").strip()
                        clone_url = f"https://github.com/{repo_slug}.git"
                        with tempfile.TemporaryDirectory(prefix="rac-gh-") as tmpdir:
                            clone_dir = Path(tmpdir) / repo_slug.split("/")[-1]
                            cmd = ["git", "clone", "--depth", "1"]
                            if branch:
                                cmd.extend(["--branch", branch])
                            if token:
                                auth_b64 = base64.b64encode(f"x-access-token:{token}".encode()).decode()
                                cmd.extend(["-c", f"http.extraHeader=Authorization: Basic {auth_b64}"])
                            cmd.extend([clone_url, str(clone_dir)])
                            env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
                            try:
                                proc = subprocess.run(
                                    cmd,
                                    capture_output=True,
                                    text=True,
                                    timeout=60,
                                    env=env,
                                    check=False,
                                )
                            except FileNotFoundError as exc:
                                raise ValueError("git is not installed on this machine.") from exc
                            except subprocess.TimeoutExpired as exc:
                                raise ValueError("Timed out cloning GitHub repository (60s).") from exc
                            if proc.returncode != 0:
                                err_txt = (proc.stderr or proc.stdout or "git clone failed").strip()
                                if token:
                                    err_txt = err_txt.replace(token, "<redacted>")
                                raise ValueError(
                                    f"Could not clone github.com/{repo_slug}: {err_txt[:300]}"
                                )
                            tree = build_code_tree(clone_dir, [""], server_name=server_name)
                        out = tree.model_dump(mode="json")
                        out["source"] = "github"
                        out["github_repo"] = repo_slug
                        out["github_branch"] = branch or None
                        self._send_json(out)
                        return

                    # Local codebase scan: supports explicit workspaces list OR legacy scan_root + paths
                    workspaces = [str(w).strip() for w in (body.get("workspaces") or []) if str(w).strip()]
                    if workspaces:
                        if state.disable_scan_root:
                            msg = "Workspace access is disabled (--no-scan-root)."
                            raise ValueError(msg)
                        all_files = []
                        languages: dict[str, int] = {}
                        warnings: list[str] = []
                        truncated = False
                        polyglot_ok = False
                        names: list[str] = []
                        for ws_raw in workspaces:
                            ws_dir = self._assert_within_scan_root(ws_raw)
                            if not ws_dir.is_dir():
                                raise FileNotFoundError(f"Codebase directory not found: {ws_raw}")
                            names.append(ws_dir.name)
                            sub = build_code_tree(ws_dir, [""], server_name=server_name)
                            polyglot_ok = polyglot_ok or sub.polyglot_available
                            truncated = truncated or sub.truncated
                            warnings.extend(sub.warnings)
                            for lang, cnt in sub.languages.items():
                                languages[lang] = languages.get(lang, 0) + cnt
                            prefix = ws_dir.name if len(workspaces) > 1 else ""
                            for cf in sub.files:
                                if prefix:
                                    cf = cf.model_copy(update={"path": f"{prefix}/{cf.path}"})
                                all_files.append(cf)
                        merged = CodeTree(
                            root_name=", ".join(names),
                            files=all_files,
                            languages=dict(sorted(languages.items())),
                            tool_count=sum(len(f.tools) for f in all_files),
                            truncated=truncated,
                            warnings=warnings,
                            polyglot_available=polyglot_ok,
                        )
                        out = merged.model_dump(mode="json")
                        out["source"] = "local"
                        self._send_json(out)
                        return

                    sr = self._effective_scan_root()
                    if sr is None:
                        msg = "Start the UI without `--no-scan-root` (or pass `--scan-root <folder>`) to scan codebases."
                        raise ValueError(msg)
                    paths = [str(p) for p in (body.get("paths") or [])]
                    if not paths:
                        msg = "Choose at least one local codebase folder to scan."
                        raise ValueError(msg)
                    tree = build_code_tree(sr, paths, server_name=server_name)
                    self._send_json(tree.model_dump(mode="json"))
                    return

                if path == "/api/onboarding/snippets":
                    from .onboarding import generate_onboarding_snippets

                    slug = _agent_slug(str(body.get("agent_id") or ""))
                    ids = [str(i) for i in (body.get("server_ids") or [])]
                    servers = [state.mcp_servers[i] for i in ids if i in state.mcp_servers]
                    sr = self._effective_scan_root()
                    self._send_json(
                        generate_onboarding_snippets(
                            slug,
                            runtime=str(body.get("runtime") or "mcp"),
                            servers=servers,
                            workspace_root=str(sr) if sr is not None else None,
                        )
                    )
                    return

                if path.startswith("/api/agents/"):
                    parts = [p for p in path.split("/") if p]
                    if len(parts) == 4 and parts[0] == "api" and parts[1] == "agents":
                        slug = _agent_slug(parts[2])
                        act = parts[3]
                        if act == "deactivate":
                            reason = str(body.get("reason") or "").strip()
                            res = state.graph.deactivate_agent(
                                slug, actor_id=state.approver_id, reason=reason
                            )
                            self._send_json(res)
                            return
                        if act == "reactivate":
                            res = state.graph.reactivate_agent(slug, actor_id=state.approver_id)
                            self._send_json(res)
                            return
                        if act == "delete":
                            try:
                                deleted = state.graph.delete_agent(slug, actor_id=state.approver_id)
                            except ValueError as exc:
                                self._send_json(
                                    {"detail": str(exc), "code": "agent_has_history"},
                                    HTTPStatus.CONFLICT,
                                )
                                return
                            self._send_json({"agent_id": f"agent:{slug}", "deleted": deleted})
                            return

                if path == "/api/simulate":
                    agent_id = str(body["agent_id"])
                    action = str(body["action"])
                    resource = str(body["resource"])
                    on_behalf_of = body.get("on_behalf_of") or None
                    at_dt = _parse_iso_dt(body.get("at"))
                    record = state.graph.explain_access(
                        agent_id,
                        action,
                        resource,
                        on_behalf_of=on_behalf_of,
                        at=at_dt,
                    )
                    decision = record.decision
                    self._send_json(
                        {
                            "allowed": decision == "allow",
                            "decision": decision,
                            # The UI is for authenticated people, so the full reasons are shown.
                            "decision_id": record.decision_id,
                            "record": record.model_dump(mode="json"),
                            "agent_id": agent_id,
                            "action": action,
                            "resource": resource,
                            "on_behalf_of": on_behalf_of,
                            "at": at_dt.isoformat() if at_dt else None,
                        }
                    )
                    return

                if path == "/api/onboarding/scan":
                    agent_id = str(body.get("agent_id") or "").strip()
                    if not agent_id:
                        msg = "agent_id is required"
                        raise ValueError(msg)
                    paths = [str(p) for p in (body.get("paths") or [])]
                    result = scan_mapped_directories(
                        paths,
                        agent_id=agent_id,
                        root=self._effective_scan_root(),
                    )
                    self._send_json(result)
                    return

                if path == "/api/onboarding/stage":
                    agent_id = str(body.get("agent_id") or "").strip()
                    if not agent_id:
                        msg = "agent_id is required"
                        raise ValueError(msg)
                    grants_in = body.get("grants") or []
                    if not isinstance(grants_in, list) or not grants_in:
                        msg = "At least one grant selection is required"
                        raise ValueError(msg)
                    selected_tools = [str(t) for t in (body.get("selected_tools") or [])]
                    warnings = detect_toxic_combos(grants_in)
                    staged: list[GrantNode] = []
                    refused: list[dict[str, Any]] = []
                    # Each onboarding run gets its own onboarding agent, limited to this
                    # agent. It is closed as soon as the run has staged its requests.
                    session = state.graph.start_onboarding_session(
                        agent_id, created_by=state.approver_id
                    )
                    try:
                        for item in grants_in:
                            try:
                                node = state.graph.propose_grant(
                                    agent_id,
                                    str(item["action"]),
                                    str(item["resource"]),
                                    proposed_by=session.agent_id,
                                    risk_level=str(item.get("risk_level") or "medium"),
                                    sensitivity=item.get("sensitivity"),
                                    evidence=item.get("evidence") or "onboarding-wizard",
                                    reasoning=item.get("reasoning"),
                                    execution_mode=str(item.get("execution_mode") or "standing"),
                                    data_scope=_scope_from_body(item),
                                    param_constraints=item.get("param_constraints"),
                                    step_conditions=item.get("step_conditions"),
                                )
                            except ProposalRefusedError as exc:
                                refused.append(
                                    {
                                        "action": str(item.get("action")),
                                        "resource": str(item.get("resource")),
                                        "code": exc.code,
                                        "decision_id": exc.decision_id,
                                        "detail": str(exc),
                                    }
                                )
                                continue
                            staged.append(node)
                    finally:
                        state.graph.close_onboarding_session(session.agent_id)
                    snippets = generate_integration_snippets(
                        agent_id,
                        selected_tool_ids=selected_tools,
                    )
                    self._send_json(
                        {
                            "agent_id": agent_id,
                            "onboarding_agent_id": session.agent_id,
                            "staged_count": len(staged),
                            "grants": [_serialize_grant(g) for g in staged],
                            "refused": refused,
                            "warnings": [w.model_dump() for w in warnings],
                            "snippets": snippets,
                        },
                        HTTPStatus.CREATED,
                    )
                    return

                if path == "/api/onboarding/sample":
                    sample_session = state.graph.start_onboarding_session(
                        "agent:billing-bot", created_by=state.approver_id
                    )
                    try:
                        staged = load_sample_billing_agent(
                            state.graph, proposed_by=sample_session.agent_id
                        )
                    finally:
                        state.graph.close_onboarding_session(sample_session.agent_id)
                    snippets = generate_integration_snippets(
                        "billing-bot",
                        selected_tool_ids=["payments", "database"],
                    )
                    self._send_json(
                        {
                            "agent_id": "agent:billing-bot",
                            "onboarding_agent_id": sample_session.agent_id,
                            "staged_count": len(staged),
                            "grants": [_serialize_grant(g) for g in staged],
                            "snippets": snippets,
                        },
                        HTTPStatus.CREATED,
                    )
                    return

                m = _GRANT_ACTION_RE.match(path)
                if m:
                    grant_id, op = m.group(1), m.group(2)
                    # Always use the authenticated server-side human identity; never trust body!
                    approver = state.approver_id
                    if op == "approve":
                        ttl = body.get("ttl_seconds")
                        acknowledged = body.get("acknowledge_recommendation") is True
                        if self._refuse_flagged(state.graph.get_grant(grant_id), acknowledged):
                            return
                        node = state.graph.approve_grant(
                            grant_id,
                            approver,
                            execution_mode=_require_execution_mode(body),
                            risk_level=body.get("risk_level") or None,
                            ttl_seconds=int(ttl) if ttl is not None else None,
                            effective_from=_parse_iso_dt(body.get("effective_from")),
                            effective_until=_parse_iso_dt(body.get("effective_until")),
                            signer=self._signer(body),
                            acknowledge_recommendation=acknowledged,
                            data_scope=_scope_from_body(body),
                        )
                        self._send_json(_serialize_grant(node))
                        return
                    if op == "reject":
                        node = state.graph.reject_grant(
                            grant_id,
                            approver,
                            reason=str(body.get("reason") or "Rejected via local UI"),
                        )
                        self._send_json(_serialize_grant(node))
                        return
                    if op == "revoke":
                        node = state.graph.revoke_grant(
                            grant_id,
                            approver,
                            reason=str(body.get("reason") or "Revoked via local UI"),
                            signer=self._signer(body),
                        )
                        self._send_json(_serialize_grant(node))
                        return
                    if op == "supersede":
                        ttl = body.get("ttl_seconds")
                        acknowledged = body.get("acknowledge_recommendation") is True
                        if self._refuse_flagged(state.graph.get_grant(grant_id), acknowledged):
                            return
                        node = state.graph.edit_and_supersede_grant(
                            grant_id,
                            approver,
                            action=body.get("action"),
                            resource=body.get("resource"),
                            ttl_seconds=int(ttl) if ttl is not None else None,
                            effective_until=_parse_iso_dt(body.get("effective_until")),
                            risk_level=body.get("risk_level"),
                            reasoning=body.get("reasoning"),
                            execution_mode=_require_execution_mode(body),
                            signer=self._signer(body),
                            acknowledge_recommendation=acknowledged,
                            data_scope=_scope_from_body(body),
                            param_constraints=body.get("param_constraints"),
                            step_conditions=body.get("step_conditions"),
                        )
                        self._send_json(_serialize_grant(node))
                        return

                if path == "/api/errors/audit":
                    record_to_log = bool(body.get("record", True))
                    violations = state.graph.audit_shapes(record_to_log=record_to_log)
                    blocking = [v for v in violations if v.severity == "block"]
                    warnings = [v for v in violations if v.severity == "warn"]
                    self._send_json(
                        {
                            "ok": len(blocking) == 0,
                            "blocking_count": len(blocking),
                            "warning_count": len(warnings),
                            "violations": [v.model_dump() for v in violations],
                            "checked_at": datetime.now(UTC).isoformat(),
                        }
                    )
                    return

                self._send_json({"detail": f"Not found: {path}"}, HTTPStatus.NOT_FOUND)
            except KeyError as exc:
                self._send_json(
                    {"detail": f"Missing required field: {exc}"}, HTTPStatus.BAD_REQUEST
                )
            except LookupError as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
            except GraphShapeViolationError as exc:
                self._send_json(
                    {
                        "detail": str(exc),
                        "code": "shape_violation",
                        "violations": [v.model_dump() for v in exc.violations],
                    },
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                )
            except PermissionInvariantViolation as exc:
                state.graph.error_log.record_error(
                    shape_id="PolicyInvariant",
                    message=str(exc),
                    operation=path,
                    focus_node=str(body.get("agent_id") or body.get("subject") or body.get("resource") or "")
                    if isinstance(body, dict)
                    else "",
                    severity="block",
                    category="permission",
                )
                self._send_json(
                    {"detail": str(exc), "code": "invariant_violation"}, HTTPStatus.CONFLICT
                )
            except PassphraseError as exc:
                self._send_json(
                    {"detail": str(exc), "code": "passphrase_required"}, HTTPStatus.FORBIDDEN
                )
            except PermissionError as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.FORBIDDEN)
            except DataScopeError as exc:
                # "detail" is what the dashboard shows; "error" and "code" are for callers.
                self._send_json(
                    {"error": str(exc), "detail": str(exc), "code": exc.code},
                    HTTPStatus.BAD_REQUEST,
                )
            except (ValueError, TypeError, FileNotFoundError) as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
            except (OSError, RuntimeError):
                # B17: locked / unavailable store -> clean 503, never a stack trace
                self._send_json(
                    {"detail": _STORE_UNAVAILABLE_DETAIL, "code": "store_unavailable"},
                    HTTPStatus.SERVICE_UNAVAILABLE,
                )
            except Exception:  # pragma: no cover - defensive fallback
                logger.exception("Unhandled error in POST %s", path)
                self._send_json(
                    {"detail": "Internal server error", "code": "internal_error"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )

    return LocalUiHandler


class LocalUiServer(ThreadingHTTPServer):
    """``ThreadingHTTPServer`` subclass exposing the per-session ``auth_token``."""

    auth_token: str


def create_ui_server(
    graph: PermissionGraph,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    approver_id: str = "human:local-admin",
    scan_root: Path | None = None,
    disable_scan_root: bool = False,
    auth_token: str | None = None,
    approval_signer: Any = None,
    session_ttl_seconds: float = _DEFAULT_SESSION_TTL_SECONDS,
    max_sessions: int = _DEFAULT_MAX_SESSIONS,
) -> LocalUiServer:
    """Instantiate a ``LocalUiServer`` serving the Agent RAC local OSS UI."""
    state = _LocalUiState(
        graph,
        approver_id=approver_id,
        scan_root=scan_root,
        disable_scan_root=disable_scan_root,
        auth_token=auth_token,
        bind_host=host,
        approval_signer=approval_signer,
        session_ttl_seconds=session_ttl_seconds,
        max_sessions=max_sessions,
    )
    handler_cls = create_ui_handler(state)
    from .hierarchy import register_permission_system_host

    # Agents may never browse or call the dashboard (browser automation included).
    register_permission_system_host(host)
    graph.require_onboarding_runs()
    server = LocalUiServer((host, port), handler_cls)
    server.auth_token = state.auth_token
    return server


def serve_ui(
    graph: PermissionGraph,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    approver_id: str = "human:local-admin",
    scan_root: Path | None = None,
    disable_scan_root: bool = False,
    approval_signer: Any = None,
    open_browser: bool = True,
) -> None:
    """Run the local Agent RAC Open Source UI until interrupted."""
    server = create_ui_server(
        graph,
        host=host,
        port=port,
        approver_id=approver_id,
        scan_root=scan_root,
        disable_scan_root=disable_scan_root,
        approval_signer=approval_signer,
    )
    actual_port = server.server_address[1]
    base_url = f"http://{host}:{actual_port}"
    print(f"Agent RAC Local UI (Open Source) running at {base_url}")
    print(f"  Session unlock token: {server.auth_token}")
    print(f"  Approver identity: {approver_id}")
    print("  Requests: only onboarding runs (Onboard Agent button, rac onboard-agent) may file them")
    if isinstance(approval_signer, LockedKey):
        print("  Approval signing key: locked; the page asks for its passphrase on every approval")
    elif approval_signer is not None:
        print(f"  Approval signing key: {approval_signer.key_id}")
        print("  WARNING: this key has no passphrase, so whoever has the token above can approve.")
    effective_scan_root = None if disable_scan_root else (scan_root or get_scan_root())
    if effective_scan_root is not None:
        print(f"  Workspace root (file access & codebase scan): {effective_scan_root}")
    else:
        print(
            "  Workspace access: disabled (--no-scan-root); restart without --no-scan-root "
            "or pass --scan-root <dir> to enable"
        )
    print("  Press Ctrl+C to stop.")
    if open_browser:
        # Open base URL without putting the session token in browser process arguments
        webbrowser.open(base_url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Agent RAC Local UI...")
    finally:
        server.server_close()


__all__ = ["LocalUiServer", "create_ui_handler", "create_ui_server", "serve_ui"]
