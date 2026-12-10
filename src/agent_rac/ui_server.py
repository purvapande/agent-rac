"""Zero-dependency local web UI server (`rac ui`) for Agent RAC (Open Source).

Serves a single-developer embedded local dashboard (Approval Queue, Active Grants,
History & Time-Travel Simulator, and the 4-Step Guided Onboarding Wizard) using
only the Python standard library ``http.server`` — no Node.js or FastAPI required.
"""

from __future__ import annotations

import json
import os
import re
import webbrowser
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .exceptions import PermissionInvariantViolation
from .grants import GrantNode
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

_STATIC_DIR = Path(__file__).resolve().parent / "ui_static"
_INDEX_HTML = _STATIC_DIR / "index.html"

_GRANT_ACTION_RE = re.compile(r"^/api/grants/([^/]+)/(approve|reject|revoke|supersede|lineage)$")


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    return datetime.fromisoformat(raw.strip())


def _serialize_grant(g: GrantNode) -> dict[str, Any]:
    return g.model_dump(mode="json")


class _LocalUiState:
    def __init__(
        self,
        graph: PermissionGraph,
        *,
        approver_id: str = "human:local-admin",
        scan_root: Path | None = None,
    ) -> None:
        self.graph = graph
        self.approver_id = approver_id
        self.scan_root = scan_root


def create_ui_handler(state: _LocalUiState) -> type[BaseHTTPRequestHandler]:
    """Create a request handler class bound to *state*."""

    class LocalUiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            # Quiet stdlib access logs during tests / CLI usage unless verbose
            if os.getenv("AGENT_RAC_UI_VERBOSE"):
                super().log_message(format, *args)

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html_bytes: bytes, status: int = HTTPStatus.OK) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html_bytes)

        def _read_json_body(self) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError:
                length = 0
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            if not raw:
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                msg = "Request body must be a JSON object"
                raise TypeError(msg)
            return parsed

        def _effective_scan_root(self) -> Path | None:
            return state.scan_root or get_scan_root()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                if path in ("/", "/index.html"):
                    if not _INDEX_HTML.is_file():
                        self._send_json(
                            {"detail": "UI assets missing from installation"},
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                        )
                        return
                    self._send_html(_INDEX_HTML.read_bytes())
                    return

                if path == "/api/health":
                    sr = self._effective_scan_root()
                    self._send_json(
                        {
                            "status": "ok",
                            "mode": "oss-local-ui",
                            "approver_id": state.approver_id,
                            "scan_root_configured": sr is not None,
                            "scan_root": str(sr) if sr is not None else None,
                        }
                    )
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
                        self._send_json({"detail": f"Grant not found: {grant_id}"}, HTTPStatus.NOT_FOUND)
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
            except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive fallback
                self._send_json({"detail": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()

                if path == "/api/grants/propose":
                    node = state.graph.propose_grant(
                        str(body["subject"]),
                        str(body["action"]),
                        str(body["resource"]),
                        proposed_by=str(body.get("proposed_by") or "local-ui"),
                        risk_level=str(body.get("risk_level") or "medium"),
                        sensitivity=body.get("sensitivity"),
                        evidence=body.get("evidence"),
                        reasoning=body.get("reasoning"),
                        effective_from=_parse_iso_dt(body.get("effective_from")),
                        effective_until=_parse_iso_dt(body.get("effective_until")),
                    )
                    self._send_json(_serialize_grant(node), HTTPStatus.CREATED)
                    return

                if path == "/api/simulate":
                    agent_id = str(body["agent_id"])
                    action = str(body["action"])
                    resource = str(body["resource"])
                    on_behalf_of = body.get("on_behalf_of") or None
                    at_dt = _parse_iso_dt(body.get("at"))
                    allowed = state.graph.can_act(
                        agent_id,
                        action,
                        resource,
                        on_behalf_of=on_behalf_of,
                        at=at_dt,
                    )
                    self._send_json(
                        {
                            "allowed": allowed,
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
                    for item in grants_in:
                        node = state.graph.propose_grant(
                            agent_id,
                            str(item["action"]),
                            str(item["resource"]),
                            proposed_by="onboarding-wizard",
                            risk_level=str(item.get("risk_level") or "medium"),
                            sensitivity=item.get("sensitivity"),
                            evidence=item.get("evidence") or "onboarding-wizard",
                            reasoning=item.get("reasoning"),
                        )
                        staged.append(node)
                    snippets = generate_integration_snippets(
                        agent_id,
                        selected_tool_ids=selected_tools,
                    )
                    self._send_json(
                        {
                            "agent_id": agent_id,
                            "staged_count": len(staged),
                            "grants": [_serialize_grant(g) for g in staged],
                            "warnings": [w.model_dump() for w in warnings],
                            "snippets": snippets,
                        },
                        HTTPStatus.CREATED,
                    )
                    return

                if path == "/api/onboarding/sample":
                    staged = load_sample_billing_agent(state.graph, proposed_by="onboarding-demo")
                    snippets = generate_integration_snippets(
                        "billing-bot",
                        selected_tool_ids=["payments", "database"],
                    )
                    self._send_json(
                        {
                            "agent_id": "agent:billing-bot",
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
                    approver = str(body.get("approver_id") or state.approver_id)
                    if op == "approve":
                        ttl = body.get("ttl_seconds")
                        node = state.graph.approve_grant(
                            grant_id,
                            approver,
                            ttl_seconds=int(ttl) if ttl is not None else None,
                            effective_from=_parse_iso_dt(body.get("effective_from")),
                            effective_until=_parse_iso_dt(body.get("effective_until")),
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
                        )
                        self._send_json(_serialize_grant(node))
                        return
                    if op == "supersede":
                        ttl = body.get("ttl_seconds")
                        node = state.graph.edit_and_supersede_grant(
                            grant_id,
                            approver,
                            action=body.get("action"),
                            resource=body.get("resource"),
                            ttl_seconds=int(ttl) if ttl is not None else None,
                            effective_until=_parse_iso_dt(body.get("effective_until")),
                            risk_level=body.get("risk_level"),
                            reasoning=body.get("reasoning"),
                        )
                        self._send_json(_serialize_grant(node))
                        return

                self._send_json({"detail": f"Not found: {path}"}, HTTPStatus.NOT_FOUND)
            except KeyError as exc:
                self._send_json({"detail": f"Missing required field: {exc}"}, HTTPStatus.BAD_REQUEST)
            except LookupError as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
            except PermissionInvariantViolation as exc:
                self._send_json({"detail": str(exc), "code": "invariant_violation"}, HTTPStatus.CONFLICT)
            except PermissionError as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.FORBIDDEN)
            except (ValueError, TypeError, FileNotFoundError) as exc:
                self._send_json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive fallback
                self._send_json({"detail": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    return LocalUiHandler


def create_ui_server(
    graph: PermissionGraph,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    approver_id: str = "human:local-admin",
    scan_root: Path | None = None,
) -> ThreadingHTTPServer:
    """Instantiate a ``ThreadingHTTPServer`` serving the Agent RAC local OSS UI."""
    state = _LocalUiState(graph, approver_id=approver_id, scan_root=scan_root)
    handler_cls = create_ui_handler(state)
    return ThreadingHTTPServer((host, port), handler_cls)


def serve_ui(
    graph: PermissionGraph,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    approver_id: str = "human:local-admin",
    scan_root: Path | None = None,
    open_browser: bool = True,
) -> None:
    """Run the local Agent RAC Open Source UI until interrupted."""
    server = create_ui_server(
        graph,
        host=host,
        port=port,
        approver_id=approver_id,
        scan_root=scan_root,
    )
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}"
    print(f"Agent RAC Local UI (Open Source) running at {url}")
    if scan_root or get_scan_root():
        print(f"  Directory Explorer sandbox root: {scan_root or get_scan_root()}")
    else:
        print("  Directory Explorer: pass --scan-root <dir> or set AGENT_RAC_SCAN_ROOT to browse local dirs")
    print("  Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Agent RAC Local UI...")
    finally:
        server.server_close()


__all__ = ["create_ui_handler", "create_ui_server", "serve_ui"]
