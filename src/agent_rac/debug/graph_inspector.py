"""Read-only RDF Graph Inspector for debugging Agent RAC's Oxigraph store.

Opens the store strictly via ``pyoxigraph.Store.read_only()`` so it can run
safely alongside ``rac ui`` or an active agent without taking a write lock.
Bound exclusively to localhost (``127.0.0.1``).
"""

from __future__ import annotations

import json
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pyoxigraph

_RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_STATIC_HTML = Path(__file__).resolve().parent / "static" / "graph_inspector.html"


def _short(iri: str) -> str:
    if iri.startswith("urn:agent-rac/"):
        return "rac:" + iri[len("urn:agent-rac/"):]
    if iri == _RDF_TYPE:
        return "rdf:type"
    if "#" in iri:
        return iri.rsplit("#", 1)[1]
    return iri


def _term_info(term: Any) -> tuple[str, str, bool]:
    """Return ``(raw_id, display_label, is_literal)``."""
    if isinstance(term, pyoxigraph.Literal):
        return f"lit:{term.value}", term.value, True
    val = getattr(term, "value", str(term).strip("<>"))
    return val, _short(val), False


def read_rdf_snapshot(store_path: str | Path, graph_filter: str | None = None) -> dict[str, Any]:
    """Read a read-only snapshot of nodes, edges, and quads from an Oxigraph store."""
    store = pyoxigraph.Store.read_only(str(store_path))
    quads_out: list[dict[str, Any]] = []
    named_graphs: dict[str, int] = {}
    named_graph_nodes: dict[str, set[str]] = {}
    node_types: dict[str, str] = {}
    node_props: dict[str, list[dict[str, str]]] = {}

    for q in store:
        g_iri = getattr(q.graph_name, "value", "default")
        named_graphs[g_iri] = named_graphs.get(g_iri, 0) + 1
        s_id, s_lbl, _ = _term_info(q.subject)
        named_graph_nodes.setdefault(g_iri, set()).add(s_id)
        if graph_filter and graph_filter != "ALL" and g_iri != graph_filter:
            continue
        p_id, p_lbl, _ = _term_info(q.predicate)
        o_id, o_lbl, o_lit = _term_info(q.object)

        if p_id == _RDF_TYPE:
            node_types[s_id] = o_lbl
        node_props.setdefault(s_id, []).append(
            {"predicate": p_lbl, "object": o_lbl, "is_literal": o_lit, "graph": _short(g_iri)}
        )
        quads_out.append(
            {
                "s": s_id,
                "s_label": s_lbl,
                "p": p_id,
                "p_label": p_lbl,
                "o": o_id,
                "o_label": o_lbl,
                "o_literal": o_lit,
                "g": g_iri,
                "g_label": _short(g_iri),
            }
        )

    nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _ensure_node(nid: str, label: str, kind_hint: str | None = None) -> None:
        if nid not in nodes_map:
            props = node_props.get(nid, [])
            status = next((p["object"] for p in props if p["predicate"].endswith("/status")), None)
            ntype = node_types.get(nid) or kind_hint or "Entity"
            if "/grant/" in nid and "/cond/" in nid:
                ntype = "StepCondition"
            elif "/grant/" in nid:
                ntype = f"Grant:{status}" if status else "Grant"
            elif "/agent/" in nid or nid.startswith("agent:"):
                ntype = "Agent"
            elif "/run/" in nid and "/step/" in nid:
                ntype = "ActivityStep"
            elif "/run/" in nid:
                ntype = "AgentRun"
            elif "/resource/" in nid or any(
                nid.startswith(p) for p in ("mcp/", "code/", "table/", "infra/", "secret/", "api/")
            ):
                ntype = "Resource"
            nodes_map[nid] = {
                "id": nid,
                "label": label,
                "kind": ntype,
                "props": props,
            }

    def _add_edge(src: str, dst: str, label: str, graph_label: str) -> None:
        key = (src, dst, label)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({"source": src, "target": dst, "label": label, "graph": graph_label})

    for q in quads_out:
        _ensure_node(q["s"], q["s_label"])
        if not q["o_literal"] and q["p"] != _RDF_TYPE:
            _ensure_node(q["o"], q["o_label"])
            _add_edge(q["s"], q["o"], q["p_label"], q["g_label"])

    return {
        "store_path": str(store_path),
        "total_quads": len(quads_out),
        "named_graphs": [
            {
                "iri": k,
                "label": _short(k),
                "nodes": len(named_graph_nodes.get(k, set())),
                "quads": v,
            }
            for k, v in sorted(named_graphs.items())
        ],
        "nodes": list(nodes_map.values()),
        "edges": edges,
        "quads": quads_out[:2000],
    }


def serve_graph_inspector(
    store_path: str | Path,
    *,
    port: int = 8799,
    open_browser: bool = True,
) -> int:
    """Start the localhost-only read-only RDF Graph Inspector server (M-1 hardened)."""
    import hmac
    import secrets

    from ..hierarchy import register_permission_system_host

    resolved = Path(store_path).expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Permission store not found: {resolved}")

    register_permission_system_host(f"127.0.0.1:{port}")
    session_token = secrets.token_urlsafe(32)
    allowed_hosts = frozenset(
        {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
            "127.0.0.1",
            "localhost",
            "[::1]",
        }
    )

    class _InspectorHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _check_loopback_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host not in allowed_hosts:
                self.send_response(HTTPStatus.FORBIDDEN)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"Invalid Host header"}')
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and not origin.startswith(
                (f"http://127.0.0.1:{port}", f"http://localhost:{port}", f"http://[::1]:{port}")
            ):
                self.send_response(HTTPStatus.FORBIDDEN)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"Cross-origin request blocked"}')
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_loopback_host():
                return
            parsed = urlparse(self.path)
            if parsed.path == "/api/graph":
                provided = (self.headers.get("X-RAC-Inspector-Token") or "").strip()
                if not provided or not hmac.compare_digest(provided, session_token):
                    self.send_response(HTTPStatus.UNAUTHORIZED)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"Missing or invalid inspector token"}')
                    return
                qs = parse_qs(parsed.query)
                gf = (qs.get("graph") or [None])[0]
                try:
                    payload = json.dumps(read_rdf_snapshot(resolved, gf)).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except Exception as exc:  # noqa: BLE001
                    err = json.dumps({"error": str(exc)}).encode("utf-8")
                    self.send_response(HTTPStatus.INTERNAL_SERVER_ERROR)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                return

            nonce = secrets.token_urlsafe(18)
            html = _STATIC_HTML.read_text(encoding="utf-8")
            html = html.replace("<script>", f'<script nonce="{nonce}">', 1)
            html = html.replace(
                "</head>",
                f'<meta name="rac-inspector-token" content="{session_token}"></head>',
                1,
            )
            body = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    url = f"http://127.0.0.1:{port}"
    srv = ThreadingHTTPServer(("127.0.0.1", port), _InspectorHandler)
    print(f"Agent RAC Graph Inspector (read-only) running at {url}", flush=True)
    print(f"  Store: {resolved}", flush=True)
    print("  Press Ctrl+C to stop.", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
