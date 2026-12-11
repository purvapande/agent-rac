"""Row and column scope: model, grants, screening, request check, proxy, onboarding checks."""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyoxigraph
import pytest
from pydantic import ValidationError

from agent_rac import grants as G
from agent_rac.data_scope import (
    COLUMN_NOT_ALLOWED,
    DATA_SCOPE_INVALID,
    ON_BEHALF_OF_MISMATCH,
    ON_BEHALF_OF_REQUIRED,
    ROW_LINK_REQUIRED,
    DataScope,
    RowFilter,
    RowLink,
)
from agent_rac.db_checks import admin_key_reason
from agent_rac.graph import PermissionGraph
from agent_rac.identity import PersonMapper, VerifiedLogin
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import McpPolicyProxy
from agent_rac.policy_yaml import export_graph_to_yaml, import_yaml_as_proposals
from agent_rac.row_scope import (
    SQL_NOT_UNDERSTOOD,
    check_scoped_request,
    row_rule_name,
    sql_columns,
)
from agent_rac.scanner import scan_directory
from agent_rac.screening import assess_proposal
from agent_rac.signing import (
    Ed25519Signer,
    canonical_approval_payload,
    generate_approver_keypair,
)

AGENT = "agent:upsell"
_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)

UPSELL: dict[str, Any] = {
    "rows": "person",
    "setup": "B",
    "link": {"column": "account_owner"},
    "columns": ["account", "amount", "account_owner"],
}
NO_LINK: dict[str, Any] = {"rows": "person", "setup": "B", "columns": ["account", "amount"]}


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


def _login(subject: str = "alice") -> VerifiedLogin:
    return VerifiedLogin(
        issuer="https://login.example.com",
        subject=subject,
        claims={"sub": subject},
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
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


@pytest.mark.parametrize(
    "link",
    [
        {"column": "Owner"},
        {"column": "a;b"},
        {"table": "pg_authid", "table_row_column": "a", "table_person_column": "b"},
        {"table": "pg_catalog.x", "table_row_column": "a", "table_person_column": "b"},
        {"table": "information_schema.t", "table_row_column": "a", "table_person_column": "b"},
        {"table": "a.b.c", "table_row_column": "a", "table_person_column": "b"},
        {"table": "team"},  # link table without its columns
        {"column": "owner", "table": "team", "table_row_column": "a", "table_person_column": "b"},
        {},  # neither
        {"column": "owner", "table_row_column": "a"},
        {"column": "owner", "row_key": "Id"},
    ],
)
def test_bad_row_links_refused(link: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        RowLink(**link)


def test_good_row_links_describe() -> None:
    assert RowLink(column="account_owner").describe() == "account_owner holds the person"
    lt = RowLink(table="sales.account_team", table_row_column="account_id", table_person_column="member")
    assert lt.describe() == "sales.account_team lists the person in member for each account_id"


@pytest.mark.parametrize(
    "flt",
    [
        {"column": "region", "op": "in", "value": "EU"},  # in needs a list
        {"column": "region", "op": "=", "value": ["EU"]},  # = needs one value
        {"column": "region", "op": "!=", "value": ["EU", "US"]},
        {"column": "region", "op": "in", "value": []},
        {"column": "region", "op": "in", "value": [str(i) for i in range(65)]},
        {"column": "region", "op": "=", "value": ""},
        {"column": "region", "op": "=", "value": "x" * 257},
        {"column": "region", "op": "=", "value": "EU\\"},  # backslash
        {"column": "region", "op": "=", "value": "E\nU"},  # control char
        {"column": "region", "op": "like", "value": "EU"},
        {"column": "Region", "op": "=", "value": "EU"},
    ],
)
def test_bad_filters_refused(flt: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        RowFilter(**flt)


def test_good_filters() -> None:
    assert RowFilter(column="region", value="EU").describe() == "region = EU"
    assert RowFilter(column="region", op="!=", value="EU").describe() == "region != EU"
    f = RowFilter(column="region", op="in", value=["EU", "UK"])
    assert f.values() == ["EU", "UK"]
    assert f.describe() == "region is one of EU, UK"
    # Quotes are allowed (compiled as literals), backslashes are not.
    assert RowFilter(column="name", value="O'Brien").values() == ["O'Brien"]


def test_scope_structure_rules() -> None:
    link = {"column": "account_owner"}
    flt = {"column": "region", "value": "EU"}
    with pytest.raises(ValidationError):
        DataScope(all_columns=True, rows="filter")  # filter rows without a filter
    with pytest.raises(ValidationError):
        DataScope(all_columns=True, rows="all", filter=flt)
    with pytest.raises(ValidationError):
        DataScope(all_columns=True, rows="all", link=link)  # link only with person
    with pytest.raises(ValidationError):
        DataScope(all_columns=True, rows="filter", filter=flt, link=link)
    with pytest.raises(ValidationError):
        DataScope(all_columns=True, rows="person", setup="A", link=link)  # setup A with link refused
    with pytest.raises(ValidationError):
        DataScope(columns=[])
    with pytest.raises(ValidationError):
        DataScope(rows="bogus")
    with pytest.raises(ValidationError):
        DataScope(rows="all", extra_field=1)
    assert DataScope(all_columns=True, rows="person", setup="B", link=link).missing_link() is False
    assert DataScope(all_columns=True, rows="person", setup="B").missing_link() is True
    assert DataScope(all_columns=True, rows="person", setup="A").missing_link() is False


def test_columns_sorted_deduped_and_trimmed() -> None:
    s = DataScope(columns=["b", " a", "b", "c", "a"])
    assert s.columns == ["a", "b", "c"]
    assert s.allows_column("A") and not s.allows_column("d")
    assert DataScope(all_columns=True).allows_column("anything")


def test_to_json_and_digest_are_stable() -> None:
    a = DataScope.model_validate(UPSELL)
    b = DataScope.model_validate(
        {
            "columns": ["amount", "account_owner", "account", "amount"],
            "link": {"column": "account_owner"},
            "setup": "B",
            "rows": "person",
        }
    )
    assert a.to_json() == b.to_json()
    assert a.digest() == b.digest()
    assert len(a.digest()) == 12
    assert " " not in a.to_json()
    assert json.loads(a.to_json())["columns"] == ["account", "account_owner", "amount"]
    assert DataScope.from_json(a.to_json()) == a
    assert DataScope(columns=["account"]).digest() != a.digest()


def test_describe_each_rows_kind() -> None:
    assert DataScope(all_columns=True).describe() == "all rows, all columns (chosen on purpose)"
    flt = DataScope(rows="filter", filter={"column": "region", "value": "EU"}, columns=["id"])
    assert flt.describe() == (
        "only rows where region = EU, columns: id (every other column stays hidden)"
    )
    assert DataScope(all_columns=True, rows="person", setup="A").describe() == (
        "only rows of the person it works for (the database's own user rules), "
        "all columns (chosen on purpose)"
    )
    assert DataScope(all_columns=True, rows="person").describe() == (
        "only rows of the person it works for (link not chosen yet), "
        "all columns (chosen on purpose)"
    )
    assert DataScope.model_validate(UPSELL).describe() == (
        "only rows of the person it works for (account_owner holds the person), "
        "columns: account, account_owner, amount (every other column stays hidden)"
    )


def test_row_rule_name_shape() -> None:
    s = DataScope.model_validate(UPSELL)
    name = row_rule_name("8BAD56ED-61e8-4c84-8aca-b710aaaaaaaa", s)
    assert name == f"rac_8bad56ed61e84c848acab710_{s.digest()}"
    assert len(name) <= 63


# ── Grants ─────────────────────────────────────────────────────────────────


def test_propose_stores_requested_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", NO_LINK)
    assert p.data_scope is None
    stored = pg.get_grant(p.grant_id)
    assert stored is not None
    assert stored.requested_data_scope == DataScope.model_validate(NO_LINK)
    assert stored.data_scope is None
    assert not stored.tampered


def test_approve_without_link_raises_row_link_required(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", NO_LINK)
    with pytest.raises(G.DataScopeError) as ei:
        pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    assert ei.value.code == ROW_LINK_REQUIRED
    assert pg.get_grant(p.grant_id).status == G.GrantStatus.PROPOSED  # type: ignore[union-attr]


def test_approve_with_link_sets_data_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", NO_LINK)
    final = {**NO_LINK, "link": {"column": "account_owner"}}
    g = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=final)
    assert g.data_scope == DataScope.model_validate(final)
    stored = pg.get_grant(p.grant_id)
    assert stored is not None and not stored.tampered
    assert stored.data_scope == DataScope.model_validate(final)
    assert stored.requested_data_scope == DataScope.model_validate(NO_LINK)


def test_approver_overrides_requested_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", {"rows": "all", "columns": ["account", "amount", "margin"]})
    narrower = {"rows": "all", "columns": ["account"]}
    g = pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing", data_scope=narrower)
    assert g.data_scope is not None and g.data_scope.columns == ["account"]
    assert pg.get_grant(p.grant_id).data_scope.columns == ["account"]  # type: ignore[union-attr]


def test_requested_scope_used_when_approver_passes_none(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _approve(pg, "table/revenue", {"rows": "all", "columns": ["account"]})
    assert g.data_scope == DataScope(columns=["account"])


@pytest.mark.parametrize(
    "resource", ["file/reports/q4.csv", "table/*", "mcp/db/execute_sql", "table/rev*"]
)
def test_scope_on_non_table_or_wildcard_is_invalid(oxigraph_tmp_path: Path, resource: str) -> None:
    pg = PermissionGraph()
    with pytest.raises(G.DataScopeError) as ei:
        _propose(pg, resource, {"rows": "all", "columns": ["id"]})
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

    wider = {**UPSELL, "columns": ["account", "account_owner", "amount", "margin"]}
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
    p = _propose(pg, "table/revenue", NO_LINK)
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


# ── Screening ──────────────────────────────────────────────────────────────


def test_admin_key_fact_rejects_with_master_key_message() -> None:
    rec, reasons = assess_proposal(
        AGENT, "read", "table/revenue", sensitivity="internal", onboarding_facts={"admin_key"}
    )
    assert rec == "reject"
    assert any("master key that skips all row rules" in r for r in reasons)


def test_admin_key_fact_on_proposal_is_stored(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    p = _propose(pg, "table/revenue", onboarding_facts=["admin_key"])
    assert p.recommendation == "reject"
    assert any("master key" in r for r in p.recommendation_reasons)


@pytest.mark.parametrize(
    "scope",
    [
        DataScope.model_validate(UPSELL),
        DataScope(all_columns=True, rows="filter", filter={"column": "region", "value": "EU"}),
    ],
)
def test_row_protection_off_with_person_or_filter_rejects(scope: DataScope) -> None:
    rec, reasons = assess_proposal(
        AGENT,
        "read",
        "table/revenue",
        sensitivity="internal",
        data_scope=scope,
        onboarding_facts={"row_protection_off"},
    )
    assert rec == "reject"
    assert any("does not protect rows" in r for r in reasons)


def test_row_protection_off_with_all_rows_not_rejected() -> None:
    rec, reasons = assess_proposal(
        AGENT,
        "read",
        "table/revenue",
        sensitivity="internal",
        data_scope=DataScope(all_columns=True),
        onboarding_facts={"row_protection_off"},
    )
    assert rec == "review"
    assert not any("does not protect rows" in r for r in reasons)


@pytest.mark.parametrize("sens", ["confidential", "restricted"])
@pytest.mark.parametrize("scope", [None, DataScope(all_columns=True)])
def test_all_rows_on_sensitive_table_is_flagged(sens: str, scope: DataScope | None) -> None:
    _rec, reasons = assess_proposal(AGENT, "read", "table/revenue", sensitivity=sens, data_scope=scope)
    assert "This agent will see every customer's records." in reasons


def test_person_rows_on_sensitive_table_not_flagged_as_every_customer() -> None:
    _rec, reasons = assess_proposal(
        AGENT,
        "read",
        "table/revenue",
        sensitivity="confidential",
        data_scope=DataScope.model_validate(UPSELL),
    )
    assert "This agent will see every customer's records." not in reasons


def test_missing_link_is_review_message() -> None:
    rec, reasons = assess_proposal(
        AGENT,
        "read",
        "table/revenue",
        sensitivity="internal",
        data_scope=DataScope.model_validate(NO_LINK),
    )
    assert rec == "review"
    assert "Choose how a row links to a person before approving." in reasons


def test_human_subjects_not_flagged() -> None:
    rec, reasons = assess_proposal(
        "human:bob",
        "read",
        "table/revenue",
        sensitivity="confidential",
        data_scope=DataScope.model_validate(NO_LINK),
        onboarding_facts={"admin_key", "row_protection_off"},
    )
    assert rec == "review"
    assert not any("master key" in r or "customer" in r or "links to a person" in r for r in reasons)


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


def test_no_login_is_on_behalf_of_required(scoped: tuple[PermissionGraph, G.GrantNode]) -> None:
    pg, g = scoped
    dec = check_scoped_request(pg, AGENT, "SELECT account FROM revenue")
    assert not dec.allowed and dec.code == ON_BEHALF_OF_REQUIRED
    assert dec.statements == []
    rec = _scope_record(dec.decision_id)
    assert rec["decision"] == "deny" and rec["code"] == ON_BEHALF_OF_REQUIRED
    assert rec["agent_id"] == AGENT
    assert rec["tables"][0]["grant_id"] == g.grant_id
    assert rec["tables"][0]["rows"] == "person"
    assert rec["tables"][0]["scope_digest"] == g.data_scope.digest()  # type: ignore[union-attr]


def test_claimed_person_without_login_is_still_required(
    scoped: tuple[PermissionGraph, G.GrantNode],
) -> None:
    pg, _ = scoped
    dec = check_scoped_request(pg, AGENT, "SELECT account FROM revenue", claimed_person="alice")
    assert dec.code == ON_BEHALF_OF_REQUIRED


def test_claimed_person_differs_is_mismatch(scoped: tuple[PermissionGraph, G.GrantNode]) -> None:
    pg, _ = scoped
    dec = check_scoped_request(
        pg, AGENT, "SELECT account FROM revenue", login=_login("alice"), claimed_person="bob"
    )
    assert not dec.allowed and dec.code == ON_BEHALF_OF_MISMATCH
    assert _scope_record(dec.decision_id)["code"] == ON_BEHALF_OF_MISMATCH
    same = check_scoped_request(
        pg, AGENT, "SELECT account FROM revenue", login=_login("alice"), claimed_person="alice"
    )
    assert same.allowed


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
    pg, _ = scoped
    dec = check_scoped_request(pg, AGENT, sql, login=_login())
    assert not dec.allowed, sql
    assert dec.code == COLUMN_NOT_ALLOWED, (sql, dec.message)
    assert dec.statements == []
    rec = _scope_record(dec.decision_id)
    assert rec["decision"] == "deny" and rec["code"] == COLUMN_NOT_ALLOWED
    assert rec["on_behalf_of"] == "alice"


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
def test_listed_columns_allowed_with_person_statement(
    scoped: tuple[PermissionGraph, G.GrantNode], sql: str
) -> None:
    pg, g = scoped
    dec = check_scoped_request(pg, AGENT, sql, login=_login("alice"))
    assert dec.allowed, (sql, dec.message)
    assert dec.person == "alice"
    assert dec.statements == [("SELECT set_config('rac.person', %s, true)", ("alice",))]
    rec = _scope_record(dec.decision_id)
    assert rec["decision"] == "allow"
    assert any(t["grant_id"] == g.grant_id for t in rec["tables"])


def test_person_mapper_maps_login_to_db_value(
    scoped: tuple[PermissionGraph, G.GrantNode],
) -> None:
    pg, _ = scoped
    mapper = PersonMapper(mapping={"00u-alice-okta": "alice"})
    dec = check_scoped_request(
        pg, AGENT, "SELECT account FROM revenue", login=_login("00u-alice-okta"), mapper=mapper
    )
    assert dec.allowed and dec.person == "alice"
    assert dec.statements == [("SELECT set_config('rac.person', %s, true)", ("alice",))]
    # The agent may name either the mapped value or the login subject.
    for claimed in ("alice", "00u-alice-okta"):
        ok = check_scoped_request(
            pg,
            AGENT,
            "SELECT account FROM revenue",
            login=_login("00u-alice-okta"),
            mapper=mapper,
            claimed_person=claimed,
        )
        assert ok.allowed
    unmapped = check_scoped_request(
        pg, AGENT, "SELECT account FROM revenue", login=_login("someone-else"), mapper=mapper
    )
    assert unmapped.code == ON_BEHALF_OF_REQUIRED


def test_unscoped_grant_no_statements_and_nothing_logged(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "table/notes")
    before = len(_log_records())
    dec = check_scoped_request(pg, AGENT, "SELECT * FROM notes", login=_login())
    assert dec.allowed and dec.code is None
    assert dec.statements == []
    assert dec.tables[0].scope is None
    assert len(_log_records()) == before


def test_multi_statement_is_not_understood(scoped: tuple[PermissionGraph, G.GrantNode]) -> None:
    pg, _ = scoped
    dec = check_scoped_request(
        pg, AGENT, "SELECT account FROM revenue; SELECT margin FROM revenue", login=_login()
    )
    assert not dec.allowed and dec.code == SQL_NOT_UNDERSTOOD
    assert _scope_record(dec.decision_id)["code"] == SQL_NOT_UNDERSTOOD


def test_columns_only_scope_needs_no_login(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "table/revenue", {"rows": "all", "columns": ["account"]})
    dec = check_scoped_request(pg, AGENT, "SELECT account FROM revenue")
    assert dec.allowed and dec.statements == []
    assert check_scoped_request(pg, AGENT, "SELECT amount FROM revenue").code == COLUMN_NOT_ALLOWED


# ── MCP proxy ──────────────────────────────────────────────────────────────


class _Server:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, msg: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(msg)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}


class _FakeVerifier:
    def __init__(self, tokens: dict[str, VerifiedLogin]) -> None:
        self.tokens = tokens

    def verify(self, token: str) -> VerifiedLogin:
        from agent_rac.identity import IdentityError

        if token not in self.tokens:
            raise IdentityError("LOGIN_INVALID", "unknown token")
        return self.tokens[token]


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
    return McpPolicyProxy(
        pg,
        server,
        agent_id=AGENT,
        server_name="db",
        login_verifier=_FakeVerifier({"tok-alice": _login("alice")}),
        **kw,
    )


def test_proxy_no_login_is_refused(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(_sql_call("SELECT account FROM revenue"))
    assert "error" in resp
    data = resp["error"]["data"]
    assert data["code"] == ON_BEHALF_OF_REQUIRED
    assert data["decision_id"]
    assert server.calls == []
    assert _scope_record(data["decision_id"])["code"] == ON_BEHALF_OF_REQUIRED


def test_proxy_bad_login_token_is_refused(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(
        _sql_call("SELECT account FROM revenue", {"rac_login": "forged"})
    )
    assert resp["error"]["data"]["code"] == ON_BEHALF_OF_REQUIRED
    assert server.calls == []


def test_proxy_verified_login_is_forwarded(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(
        _sql_call("SELECT account, amount FROM revenue", {"rac_login": "tok-alice"})
    )
    assert "error" not in resp, resp
    assert resp["result"] == {"ok": True}
    assert len(server.calls) == 1


def test_proxy_on_behalf_of_someone_else_is_mismatch(proxy_graph: PermissionGraph) -> None:
    # The named person needs their own grants for the table check to pass first.
    _approve(proxy_graph, "table/revenue", subject="user:mallory")
    _approve(proxy_graph, "mcp/db/execute_sql", subject="user:mallory", action="execute")
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(
        _sql_call(
            "SELECT account FROM revenue", {"rac_login": "tok-alice", "on_behalf_of": "mallory"}
        )
    )
    assert resp["error"]["data"]["code"] == ON_BEHALF_OF_MISMATCH
    assert resp["error"]["data"]["decision_id"]
    assert server.calls == []


def test_proxy_hidden_column_is_refused(proxy_graph: PermissionGraph) -> None:
    server = _Server()
    resp = _proxy(proxy_graph, server).handle_message(
        _sql_call("SELECT account, margin FROM revenue", {"rac_login": "tok-alice"})
    )
    assert resp["error"]["data"]["code"] == COLUMN_NOT_ALLOWED
    assert server.calls == []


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
        assert any("master key that skips all row rules" in r for r in g.recommendation_reasons)
    others = [g for g in report.staged_grants if not g.resource.startswith("table/")]
    assert all(
        not any("master key" in r for r in g.recommendation_reasons) for g in others
    )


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
      rows: person
      setup: B
      link:
        column: account_owner
      columns: [amount, account]
  - subject: upsell
    action: read
    resource: table/deals
    data_scope:
      rows: filter
      filter: {column: region, op: in, value: [EU, UK]}
      all_columns: true
""",
        encoding="utf-8",
    )
    pg = PermissionGraph()
    imported = import_yaml_as_proposals(pg, yaml_file, created_by="human:test")
    assert len(imported) == 2
    by_res = {g.resource: g for g in imported}
    assert by_res["table/revenue"].requested_data_scope == DataScope.model_validate(
        {"rows": "person", "link": {"column": "account_owner"}, "columns": ["account", "amount"]}
    )

    import yaml as _yaml

    exported = _yaml.safe_load(export_graph_to_yaml(pg))
    scopes = {g["resource"]: g["data_scope"] for g in exported["grants"]}
    assert scopes["table/revenue"] == {
        "rows": "person",
        "setup": "B",
        "link": {"column": "account_owner", "row_key": "id"},
        "columns": ["account", "amount"],
    }
    assert scopes["table/deals"]["filter"] == {"column": "region", "op": "in", "value": ["EU", "UK"]}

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
    assert rev["data_scope"]["link"] == {"column": "account_owner", "row_key": "id"}


def test_all_columns_must_be_chosen_on_purpose() -> None:
    with pytest.raises(ValueError, match="choose all columns on purpose"):
        DataScope(rows="all")
    with pytest.raises(ValueError, match="not both"):
        DataScope(rows="all", columns=["id"], all_columns=True)
    assert DataScope(rows="all", all_columns=True).allows_column("anything")


def test_whole_table_proposal_is_flagged_for_review() -> None:
    from agent_rac.screening import assess_proposal

    rec, why = assess_proposal("agent:x", "read", "table/orders")
    assert rec == "review"
    assert any("Whole table: every row and every column" in r for r in why)
    _rec2, why2 = assess_proposal(
        "agent:x", "read", "table/orders", data_scope=DataScope(columns=["id"])
    )
    assert not any("Whole table" in r for r in why2)
