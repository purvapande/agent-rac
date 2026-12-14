"""Column scope: model, grants, screening, request check, proxy, onboarding checks."""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pyoxigraph
import pytest
from pydantic import ValidationError

from agent_rac import grants as G
from agent_rac.column_scope import (
    SQL_NOT_UNDERSTOOD,
    check_scoped_request,
    sql_columns,
)
from agent_rac.data_scope import (
    COLUMN_NOT_ALLOWED,
    DATA_SCOPE_INVALID,
    DataScope,
    coerce_data_scope,
)
from agent_rac.db_checks import admin_key_reason
from agent_rac.graph import PermissionGraph
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import McpPolicyProxy
from agent_rac.policy_yaml import export_graph_to_yaml, import_yaml_as_proposals
from agent_rac.scanner import scan_directory
from agent_rac.screening import assess_proposal
from agent_rac.signing import (
    Ed25519Signer,
    canonical_approval_payload,
    generate_approver_keypair,
)

AGENT = "agent:upsell"
_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)

UPSELL: dict[str, Any] = {"columns": ["account", "amount", "account_owner"]}


# ── helpers ───────────────────────────────────────────────────────────────


def _propose(
    pg: PermissionGraph,
    resource: str,
    scope: Any = None,
    *,
    subject: str = AGENT,
    action: str = "read",
    **kw: Any,
) -> G.GrantNode:
    with G.proposer_for(pg, subject, "scanner", created_by="human:test") as by:
        return pg.propose_grant(subject, action, resource, proposed_by=by, data_scope=scope, **kw)


def _approve(
    pg: PermissionGraph,
    resource: str,
    scope: Any = None,
    *,
    subject: str = AGENT,
    action: str = "read",
    approve_scope: Any = None,
    **kw: Any,
) -> G.GrantNode:
    p = _propose(pg, resource, scope, subject=subject, action=action)
    return pg.approve_grant(
        p.grant_id,
        "human:alice",
        execution_mode="standing",
        data_scope=approve_scope if approve_scope is not None else scope,
        **kw,
    )


def _replace(pg: PermissionGraph, iri: str, pred: str, *values: str) -> None:
    node = pyoxigraph.NamedNode(iri)
    p = pyoxigraph.NamedNode(pred)
    for q in list(pg.store.quads_for_pattern(node, p, None, _GRAPH)):
        pg.store.remove(q)
    for v in values:
        pg.store.add(pyoxigraph.Quad(node, p, pyoxigraph.Literal(v), _GRAPH))


def _add(pg: PermissionGraph, iri: str, pred: str, value: str) -> None:
    pg.store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(iri), pyoxigraph.NamedNode(pred), pyoxigraph.Literal(value), _GRAPH
        )
    )


def _fake_jwt(payload: dict[str, Any]) -> str:
    def seg(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{seg({'alg': 'HS256', 'typ': 'JWT'})}.{seg(payload)}.c2lnbmF0dXJl"


def _log_records() -> list[dict[str, Any]]:
    path = Path(os.environ["AGENT_RAC_DECISION_LOG_PATH"])
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []

    def find(obj: Any) -> None:
        if isinstance(obj, dict):
            if obj.get("record_type") == "data_scope_decision":
                out.append(obj)
                return
            for v in obj.values():
                find(v)
        elif isinstance(obj, list):
            for v in obj:
                find(v)

    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            find(json.loads(line))
    return out


def _scope_record(decision_id: str) -> dict[str, Any]:
    for r in _log_records():
        if r.get("decision_id") == decision_id:
            return r
    raise AssertionError(f"data_scope_decision {decision_id} not in log")


# ── DataScope model ───────────────────────────────────────────────────────


@pytest.mark.parametrize("bad", ["a;b", "Upper", "1abc", "a b", "x" * 64, ""])
def test_bad_column_identifiers_refused(bad: str) -> None:
    with pytest.raises(ValidationError):
        DataScope(columns=[bad])


def test_scope_structure_rules() -> None:
    with pytest.raises(ValidationError):
        DataScope(columns=[])
    with pytest.raises(ValidationError):
        DataScope(columns=["id"], extra_field=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        DataScope(columns=[str(i) for i in range(300)])


@pytest.mark.parametrize(
    "value",
    [
        {"rows": "person", "columns": ["account"]},
        {"rows": "all", "all_columns": True},
        '{"columns":["account"],"rows":"all"}',
    ],
)
def test_unknown_keys_are_refused(value: Any) -> None:
    with pytest.raises(ValidationError):
        coerce_data_scope(value)


def test_columns_sorted_deduped_and_trimmed() -> None:
    s = DataScope(columns=["b", " a", "b", "c", "a"])
    assert s.columns == ["a", "b", "c"]
    assert s.allows_column("A") and not s.allows_column("d")
    assert DataScope(all_columns=True).allows_column("anything")


def test_to_json_and_digest_are_stable() -> None:
    a = DataScope.model_validate(UPSELL)
    b = DataScope.model_validate({"columns": ["amount", "account_owner", "account", "amount"]})
    assert a.to_json() == b.to_json()
    assert a.digest() == b.digest()
    assert len(a.digest()) == 12
    assert " " not in a.to_json()
    assert json.loads(a.to_json())["columns"] == ["account", "account_owner", "amount"]
    assert DataScope.from_json(a.to_json()) == a
    assert DataScope(columns=["account"]).digest() != a.digest()


def test_describe() -> None:
    assert DataScope(all_columns=True).describe() == "all columns (chosen on purpose)"
    assert DataScope.model_validate(UPSELL).describe() == (
        "columns account, account_owner, amount (every other column stays hidden)"
    )


def test_all_columns_must_be_chosen_on_purpose() -> None:
    with pytest.raises(ValueError, match="choose all columns on purpose"):
        DataScope()
    with pytest.raises(ValueError, match="not both"):
        DataScope(columns=["id"], all_columns=True)
    assert DataScope(all_columns=True).allows_column("anything")


# ── Grants ─────────────────────────────────────────────────────────────────


def test_propose_stores_requested_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", UPSELL)
    assert p.data_scope is None
    stored = pg.get_grant(p.grant_id)
    assert stored is not None
    assert stored.requested_data_scope == DataScope.model_validate(UPSELL)
    assert stored.data_scope is None
    assert not stored.tampered


def test_approver_overrides_requested_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", {"columns": ["account", "amount", "margin"]})
    narrower = {"columns": ["account"]}
    g = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=narrower)
    assert g.data_scope is not None and g.data_scope.columns == ["account"]
    assert pg.get_grant(p.grant_id).data_scope.columns == ["account"]  # type: ignore[union-attr]
    assert pg.get_grant(p.grant_id).requested_data_scope.columns == [  # type: ignore[union-attr]
        "account",
        "amount",
        "margin",
    ]


def test_requested_scope_used_when_approver_passes_none(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue", {"columns": ["account"]})
    assert g.data_scope == DataScope(columns=["account"])


def test_scope_with_rows_key_is_invalid_at_approval(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", {"columns": ["account"]})
    with pytest.raises(G.DataScopeError) as ei:
        pg.approve_grant(
            p.grant_id,
            "human:alice",
            execution_mode="standing",
            data_scope={"rows": "person", "columns": ["account"]},
        )
    assert ei.value.code == DATA_SCOPE_INVALID
    assert pg.get_grant(p.grant_id).status == G.GrantStatus.PROPOSED  # type: ignore[union-attr]


def test_scope_with_rows_key_is_invalid_at_proposal(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    with pytest.raises(G.DataScopeError) as ei:
        _propose(pg, "table/revenue", {"rows": "all", "all_columns": True})
    assert ei.value.code == DATA_SCOPE_INVALID


@pytest.mark.parametrize(
    "resource", ["file/reports/q4.csv", "table/*", "mcp/db/execute_sql", "table/rev*"]
)
def test_scope_on_non_table_or_wildcard_is_invalid(oxigraph_tmp_path: Path, resource: str) -> None:
    pg = PermissionGraph()
    with pytest.raises(G.DataScopeError) as ei:
        _propose(pg, resource, {"columns": ["id"]})
    assert ei.value.code == DATA_SCOPE_INVALID


def test_scope_on_non_table_at_approval_is_invalid(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "file/reports/q4.csv")
    with pytest.raises(G.DataScopeError) as ei:
        pg.approve_grant(
            p.grant_id, "human:alice", execution_mode="standing", data_scope={"columns": ["id"]}
        )
    assert ei.value.code == DATA_SCOPE_INVALID


def test_unscoped_grant_unchanged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue")
    assert g.data_scope is None and g.requested_data_scope is None
    stored = pg.get_grant(g.grant_id)
    assert stored is not None and not stored.tampered
    assert stored.data_scope is None
    assert pg.can_act(AGENT, "read", "table/revenue") is True


def _signed_graph(tmp_path: Path) -> tuple[PermissionGraph, str]:
    priv, pub, _ = generate_approver_keypair()
    pg = PermissionGraph(
        trusted_approver_keys=[pub],
        approval_signer=Ed25519Signer(priv),
        revocation_watermark_path=tmp_path / "wm",
    )
    return pg, pub


def test_signature_payload_includes_scope() -> None:
    base: dict[str, Any] = {
        "grant_id": "g1",
        "subject": AGENT,
        "action": "read",
        "resource": "table/revenue",
        "approved_by": "human:alice",
        "approved_at": datetime(2026, 1, 1, tzinfo=UTC),
        "effective_from": None,
        "approved_effective_until": None,
        "risk_level": "medium",
        "sensitivity": "internal",
        "status": "approved",
        "execution_mode": "standing",
    }
    plain = canonical_approval_payload(**base)
    a = canonical_approval_payload(**base, data_scope=DataScope(columns=["a"]).to_json())
    b = canonical_approval_payload(**base, data_scope=DataScope(columns=["b"]).to_json())
    assert len({plain, a, b}) == 3


def test_signed_scoped_grant_verifies_and_tampering_breaks_it(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    pg, _pub = _signed_graph(tmp_path)
    g = _approve(pg, "table/revenue", UPSELL)
    _, trusted, _ = pg._resolve_signature_policy()
    stored = pg.get_grant(g.grant_id)
    assert stored is not None and stored.approval_signed is True
    assert stored.verify_signature(trusted, store_id=pg.store_id) is True
    assert pg.can_act(AGENT, "read", "table/revenue") is True

    wider = {"columns": ["account", "account_owner", "amount", "margin"]}
    _replace(pg, g.iri, G.P_DATA_SCOPE, DataScope.model_validate(wider).to_json())
    forged = pg.get_grant(g.grant_id)
    assert forged is not None
    assert forged.data_scope is not None and "margin" in forged.data_scope.columns  # type: ignore[operator]
    assert forged.verify_signature(trusted, store_id=pg.store_id) is False
    assert pg.can_act(AGENT, "read", "table/revenue") is False

    # Removing the scope (whole table) also breaks the signature.
    _replace(pg, g.iri, G.P_DATA_SCOPE)
    stripped = pg.get_grant(g.grant_id)
    assert stripped is not None and stripped.data_scope is None
    assert stripped.verify_signature(trusted, store_id=pg.store_id) is False
    assert pg.can_act(AGENT, "read", "table/revenue") is False


def test_effective_scope_on_unapproved_grant_is_tampered(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", UPSELL)
    _add(pg, p.iri, G.P_DATA_SCOPE, DataScope(columns=["account"]).to_json())
    g = pg.get_grant(p.grant_id)
    assert g is not None and g.tampered
    assert any("dataScope" in r for r in g.tamper_reasons)
    with pytest.raises(ValueError, match="integrity"):
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


def test_two_data_scope_values_are_tampered(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue", {"columns": ["account"]})
    _add(pg, g.iri, G.P_DATA_SCOPE, DataScope(columns=["account", "margin"]).to_json())
    h = pg.get_grant(g.grant_id)
    assert h is not None and h.tampered
    assert any("multiple values for dataScope" in r for r in h.tamper_reasons)
    assert pg.can_act(AGENT, "read", "table/revenue") is False


def test_unreadable_data_scope_is_tampered(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue", {"columns": ["account"]})
    _replace(pg, g.iri, G.P_DATA_SCOPE, '{"columns":["a;b"]}')
    h = pg.get_grant(g.grant_id)
    assert h is not None and h.tampered
    assert pg.can_act(AGENT, "read", "table/revenue") is False


def test_stored_scope_with_rows_key_is_tampered(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue", {"columns": ["account"]})
    _replace(pg, g.iri, G.P_DATA_SCOPE, '{"columns":["account"],"rows":"all"}')
    h = pg.get_grant(g.grant_id)
    assert h is not None and h.tampered
    assert pg.can_act(AGENT, "read", "table/revenue") is False


# ── Screening ──────────────────────────────────────────────────────────────


def test_admin_key_fact_rejects() -> None:
    rec, reasons = assess_proposal(
        AGENT, "read", "table/revenue", sensitivity="internal", onboarding_facts={"admin_key"}
    )
    assert rec == "reject"
    assert "Admin key: the agent would see every row. Give it a user's key." in reasons


def test_admin_key_fact_on_proposal_is_stored(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", onboarding_facts=["admin_key"])
    assert p.recommendation == "reject"
    assert any("Admin key" in r for r in p.recommendation_reasons)


def test_human_subjects_not_flagged() -> None:
    rec, reasons = assess_proposal(
        "human:bob",
        "read",
        "table/revenue",
        sensitivity="confidential",
        onboarding_facts={"admin_key"},
    )
    assert rec == "review"
    assert not any("Admin key" in r or "Whole table" in r for r in reasons)


def test_whole_table_proposal_is_flagged_for_review() -> None:
    rec, why = assess_proposal("agent:x", "read", "table/orders")
    assert rec == "review"
    assert any("Whole table: every column" in r for r in why)
    _rec2, why2 = assess_proposal(
        "agent:x", "read", "table/orders", data_scope=DataScope(columns=["id"])
    )
    assert not any("Whole table" in r for r in why2)


# ── sql_columns / check_scoped_request ─────────────────────────────────────


def test_sql_columns_lists_tables_aliases_and_targets() -> None:
    c = sql_columns("SELECT r.account FROM revenue r WHERE r.amount > 1")
    assert c.tables == {"revenue": {"revenue", "r"}}
    assert ("r", "account") in c.refs and ("r", "amount") in c.refs
    ins = sql_columns("INSERT INTO revenue (account, amount) VALUES ('a', 1)")
    assert ins.targets == {"revenue": ["account", "amount"]}
    assert sql_columns("INSERT INTO revenue VALUES ('a', 1)").targets == {"revenue": None}
    upd = sql_columns("UPDATE revenue SET amount = 2 WHERE account = 'a'")
    assert upd.targets == {"revenue": ["amount"]}


@pytest.fixture
def scoped(oxigraph_tmp_path: Path) -> tuple[PermissionGraph, G.GrantNode]:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue", UPSELL, action="write")
    _approve(pg, "table/notes")  # unscoped table
    return pg, g


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM revenue",
        "SELECT r.* FROM revenue r",
        "SELECT revenue.* FROM revenue",
        "SELECT margin FROM revenue",
        "SELECT r.margin FROM revenue r",
        "SELECT revenue FROM revenue",  # whole-row reference
        "SELECT row_to_json(r) FROM revenue r",  # whole-row reference by alias
        "SELECT account FROM revenue WHERE margin > 10",
        "SELECT account FROM revenue ORDER BY margin",
        "SELECT count(*) FROM revenue GROUP BY margin",
        "INSERT INTO revenue VALUES ('a', 1, 'alice', 5)",
        "INSERT INTO revenue (account, margin) VALUES ('a', 5)",
        "UPDATE revenue SET margin = 5 WHERE account = 'a'",
        "UPDATE revenue SET amount = 5 RETURNING margin",
        "INSERT INTO revenue (account) VALUES ('a') RETURNING *",
        # Unqualified column in a join with an unscoped table: 'body' belongs to notes,
        # but the check cannot know that and fails closed (expected behaviour).
        "SELECT account, body FROM revenue JOIN notes ON notes.id = 1",
    ],
)
def test_column_not_allowed(scoped: tuple[PermissionGraph, G.GrantNode], sql: str) -> None:
    pg, g = scoped
    dec = check_scoped_request(pg, AGENT, sql)
    assert not dec.allowed, sql
    assert dec.code == COLUMN_NOT_ALLOWED, (sql, dec.message)
    rec = _scope_record(dec.decision_id)
    assert rec["decision"] == "deny" and rec["code"] == COLUMN_NOT_ALLOWED
    assert rec["agent_id"] == AGENT
    t = next(t for t in rec["tables"] if t["table"] == "revenue")
    assert t["grant_id"] == g.grant_id
    assert t["scope_digest"] == g.data_scope.digest()  # type: ignore[union-attr]
    assert "rows" not in t and "on_behalf_of" not in rec


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT account, amount FROM revenue ORDER BY account",
        "SELECT r.account FROM revenue r WHERE r.amount > 1",
        "SELECT count(*) FROM revenue",
        "INSERT INTO revenue (account, amount, account_owner) VALUES ('a', 1, 'alice')",
        "UPDATE revenue SET amount = 2 WHERE account = 'a' RETURNING account",
        "SELECT r.account, notes.body FROM revenue r JOIN notes ON notes.id = 1",
    ],
)
def test_listed_columns_allowed(scoped: tuple[PermissionGraph, G.GrantNode], sql: str) -> None:
    pg, g = scoped
    dec = check_scoped_request(pg, AGENT, sql)
    assert dec.allowed, (sql, dec.message)
    rec = _scope_record(dec.decision_id)
    assert rec["decision"] == "allow"
    t = next(t for t in rec["tables"] if t["grant_id"] == g.grant_id)
    assert t["columns"] == ["account", "account_owner", "amount"]


def test_unscoped_grant_nothing_logged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "table/notes")
    before = len(_log_records())
    dec = check_scoped_request(pg, AGENT, "SELECT * FROM notes")
    assert dec.allowed and dec.code is None
    assert dec.tables[0].scope is None
    assert len(_log_records()) == before


def test_multi_statement_is_not_understood(scoped: tuple[PermissionGraph, G.GrantNode]) -> None:
    pg, _ = scoped
    dec = check_scoped_request(pg, AGENT, "SELECT account FROM revenue; SELECT margin FROM revenue")
    assert not dec.allowed and dec.code == SQL_NOT_UNDERSTOOD
    assert _scope_record(dec.decision_id)["code"] == SQL_NOT_UNDERSTOOD


def test_all_columns_scope_allows_star(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "table/revenue", {"all_columns": True})
    dec = check_scoped_request(pg, AGENT, "SELECT * FROM revenue")
    assert dec.allowed
    assert dec.tables[0].scoped and dec.tables[0].columns is None


def test_unallowed_table_is_access_denied(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "table/revenue", {"columns": ["account"]})
    dec = check_scoped_request(pg, AGENT, "SELECT account FROM secrets")
    assert not dec.allowed and dec.code == "ACCESS_DENIED"


# ── MCP proxy ──────────────────────────────────────────────────────────────


class _Server:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(msg)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}


def _sql_call(sql: str, meta: dict[str, Any] | None = None, mid: int = 1) -> dict[str, Any]:
    params: dict[str, Any] = {"name": "execute_sql", "arguments": {"sql": sql}}
    if meta is not None:
        params["_meta"] = meta
    return {"jsonrpc": "2.0", "id": mid, "method": "tools/call", "params": params}


@pytest.fixture
def proxy_graph(oxigraph_tmp_path: Path) -> PermissionGraph:
    pg = PermissionGraph()
    _approve(pg, "table/revenue", UPSELL)
    _approve(pg, "mcp/db/execute_sql", action="execute")
    return pg


def _proxy(pg: PermissionGraph, server: _Server, **kw: Any) -> McpPolicyProxy:
    return McpPolicyProxy(pg, server, agent_id=AGENT, server_name="db", **kw)


def test_proxy_listed_columns_are_forwarded(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(
        _sql_call("SELECT account, amount FROM revenue")
    )
    assert "error" not in resp, resp
    assert resp["result"] == {"ok": True}
    assert len(server.calls) == 1


def test_proxy_hidden_column_is_refused(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(
        _sql_call("SELECT account, margin FROM revenue")
    )
    data = resp["error"]["data"]
    assert data["code"] == COLUMN_NOT_ALLOWED
    assert data["decision_id"]
    assert server.calls == []
    assert _scope_record(data["decision_id"])["code"] == COLUMN_NOT_ALLOWED


def test_proxy_shadow_mode_forwards(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    proxy = _proxy(proxy_graph, server, mode="shadow")
    resp = proxy.handle_message(_sql_call("SELECT margin FROM revenue"))
    assert "error" not in resp
    assert len(server.calls) == 1
    assert proxy.shadow_denials and proxy.shadow_denials[-1].decision_id


# ── db_checks.admin_key_reason ─────────────────────────────────────────────


def test_admin_key_reason_service_role_jwt() -> None:
    token = _fake_jwt({"role": "service_role", "iss": "supabase"})
    why = admin_key_reason("SUPABASE_KEY", token)
    assert why == "SUPABASE_KEY holds a Supabase service_role key"
    assert token not in why
    assert admin_key_reason("KEY", f'"{token}"') is not None  # quoted


def test_admin_key_reason_anon_jwt_not_flagged() -> None:
    assert admin_key_reason("SUPABASE_ANON_KEY", _fake_jwt({"role": "anon"})) is None


@pytest.mark.parametrize(
    "url",
    [
        "postgres://postgres:pw@db.example.com:5432/app",
        "postgresql://supabase_admin:pw@db.example.com/app",
        "postgresql://supabase_admin.abcd:pw@db.example.com/app",
    ],
)
def test_admin_key_reason_admin_db_url(url: str) -> None:
    why = admin_key_reason("DATABASE_URL", url)
    assert why is not None and "admin role" in why
    assert "pw" not in why


def test_admin_key_reason_app_user_not_flagged() -> None:
    assert admin_key_reason("DATABASE_URL", "postgres://app_user:pw@db.example.com/app") is None
    assert admin_key_reason("API_URL", "https://example.com") is None


def test_admin_key_reason_by_name() -> None:
    why = admin_key_reason("SUPABASE_SERVICE_ROLE_KEY", "opaque-value")
    assert why == "SUPABASE_SERVICE_ROLE_KEY is named like an admin or service-role key"
    assert admin_key_reason("SUPABASE_SERVICE_ROLE_KEY", "") is None


# ── Scanner ────────────────────────────────────────────────────────────────


def test_scanner_reports_admin_key_and_rejects_table_proposals(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    key = _fake_jwt({"role": "service_role", "ref": "abcd"})
    (proj / ".env").write_text(f"SUPABASE_SERVICE_ROLE_KEY={key}\n", encoding="utf-8")
    (proj / "report.sql").write_text("SELECT account, amount FROM revenue;\n", encoding="utf-8")
    pg = PermissionGraph()
    report = scan_directory(proj, AGENT, graph=pg, created_by="human:test")

    assert report.admin_keys, report
    joined = "\n".join(report.admin_keys)
    assert ".env:1" in joined and "SUPABASE_SERVICE_ROLE_KEY" in joined
    assert key not in joined
    assert key.split(".")[1] not in joined

    tables = [g for g in report.staged_grants if g.resource == "table/revenue"]
    assert tables, [g.resource for g in report.staged_grants]
    for g in tables:
        assert g.recommendation == "reject"
        assert any("Admin key" in r for r in g.recommendation_reasons)
    others = [g for g in report.staged_grants if not g.resource.startswith("table/")]
    assert all(not any("Admin key" in r for r in g.recommendation_reasons) for g in others)


# ── YAML ───────────────────────────────────────────────────────────────────


def test_yaml_import_export_round_trips_data_scope(
    oxigraph_tmp_path: Path, tmp_path: Path
) -> None:
    yaml_file = tmp_path / "rac.yaml"
    yaml_file.write_text(
        """
version: "0.2"
namespace: "urn:agent-rac"
grants:
  - subject: upsell
    action: read
    resource: table/revenue
    data_scope:
      columns: [amount, account]
  - subject: upsell
    action: read
    resource: table/deals
    data_scope:
      all_columns: true
""",
        encoding="utf-8",
    )
    pg = PermissionGraph()
    imported = import_yaml_as_proposals(pg, yaml_file, created_by="human:test")
    assert len(imported) == 2
    by_res = {g.resource: g for g in imported}
    assert by_res["table/revenue"].requested_data_scope == DataScope(columns=["account", "amount"])

    import yaml as _yaml

    exported = _yaml.safe_load(export_graph_to_yaml(pg))
    scopes = {g["resource"]: g["data_scope"] for g in exported["grants"]}
    assert scopes["table/revenue"]["columns"] == ["account", "amount"]
    assert scopes["table/deals"]["all_columns"] is True
    assert all("rows" not in s for s in scopes.values())

    # Re-import of the export gives the same scopes.
    again = tmp_path / "again.yaml"
    export_graph_to_yaml(pg, again)
    pg2 = PermissionGraph(store_path=tmp_path / "store2")
    re_imported = import_yaml_as_proposals(pg2, again, created_by="human:test")
    assert {g.resource: g.requested_data_scope for g in re_imported} == {
        g.resource: g.requested_data_scope for g in imported
    }

    # After approval the export shows the approved scope.
    pg.approve_grant(by_res["table/revenue"].grant_id, "human:alice", execution_mode="standing")
    exported2 = _yaml.safe_load(export_graph_to_yaml(pg))
    rev = next(g for g in exported2["grants"] if g["resource"] == "table/revenue")
    assert rev["status"] == "approved"
    assert rev["data_scope"]["columns"] == ["account", "amount"]


# ── ScopedSession (fake connection) ────────────────────────────────────────


class _FakeCursor:
    def __init__(self, conn: _FakeConn) -> None:
        self.conn = conn
        self.description: Any = None
        self._last = ""

    def execute(self, sql: str, params: Any = None) -> None:
        self.conn.executed.append((sql, params))
        self._last = sql
        login_check = sql.startswith("SELECT r.rolsuper") or "pg_class" in sql
        self.description = None if login_check else [("account",)]

    def fetchone(self) -> tuple[Any, ...] | None:
        if self._last.startswith("SELECT r.rolsuper"):
            return (self.conn.privileged,)
        if "pg_class" in self._last:
            return (self.conn.owner_unforced,)
        return None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return [("acme",)]

    def close(self) -> None:
        pass


class _FakeConn:
    def __init__(self, *, privileged: bool = False, owner_unforced: bool = False) -> None:
        self.privileged = privileged
        self.owner_unforced = owner_unforced
        self.executed: list[tuple[str, Any]] = []
        self.commits = 0
        self.rollbacks = 0

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self)

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1


@pytest.fixture
def session_graph(oxigraph_tmp_path: Path) -> PermissionGraph:
    pg = PermissionGraph()
    _approve(pg, "table/revenue", UPSELL)
    return pg


def test_session_runs_query_with_plain_login(session_graph: PermissionGraph) -> None:
    from agent_rac.column_scope import ScopedSession

    conn = _FakeConn()
    rows = ScopedSession(conn, session_graph, AGENT).run("SELECT account FROM revenue")
    assert rows == [("acme",)]
    assert conn.commits == 1 and conn.rollbacks == 0
    owner_checks = [p for s, p in conn.executed if "pg_class" in s]
    assert owner_checks == [("public", "revenue")]
    assert conn.executed[-1][0] == "SELECT account FROM revenue"


@pytest.mark.parametrize(
    "conn_kw", [{"privileged": True}, {"owner_unforced": True}], ids=["superuser", "owner"]
)
def test_session_refuses_admin_login(
    session_graph: PermissionGraph, conn_kw: dict[str, bool]
) -> None:
    from agent_rac.column_scope import ScopedSession, ScopeRefusedError
    from agent_rac.data_scope import PRIVILEGED_CONNECTION

    conn = _FakeConn(**conn_kw)
    with pytest.raises(ScopeRefusedError) as ei:
        ScopedSession(conn, session_graph, AGENT).run("SELECT account FROM revenue")
    assert ei.value.code == PRIVILEGED_CONNECTION
    assert str(ei.value).startswith("Admin login sees all rows.")
    assert conn.rollbacks == 1 and conn.commits == 0
    assert all(s != "SELECT account FROM revenue" for s, _ in conn.executed)
    # The refusal is logged under the same decision id as the column check.
    rec = [r for r in _log_records() if r["decision_id"] == ei.value.decision_id][-1]
    assert rec["decision"] == "deny" and rec["code"] == PRIVILEGED_CONNECTION
    assert rec["reason"] == "Admin login sees all rows."


def test_session_owner_check_uses_schema_of_qualified_table(oxigraph_tmp_path: Path) -> None:
    from agent_rac.column_scope import ScopedSession

    pg = PermissionGraph()
    _approve(pg, "table/sales.revenue", UPSELL)
    conn = _FakeConn()
    ScopedSession(conn, pg, AGENT, schema="app").run("SELECT account FROM sales.revenue")
    assert [p for s, p in conn.executed if "pg_class" in s] == [("sales", "revenue")]


def test_session_column_refusal_never_reaches_database(session_graph: PermissionGraph) -> None:
    from agent_rac.column_scope import ScopedSession, ScopeRefusedError

    class _NoCursor:
        def cursor(self) -> Any:
            raise AssertionError("the database must not be reached")

    with pytest.raises(ScopeRefusedError) as ei:
        ScopedSession(_NoCursor(), session_graph, AGENT).run("SELECT margin FROM revenue")
    assert ei.value.code == COLUMN_NOT_ALLOWED
