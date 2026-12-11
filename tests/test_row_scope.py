"""Row and column scope on table permissions (spec: row and column scope for agents).

Covers the permission model, approval, screening, the request check refusals and their
decision IDs, integrity (tampering) and signatures.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pyoxigraph
import pytest

from agent_rac import grants as G
from agent_rac.graph import PermissionGraph
from agent_rac.invariants import GRAPH_IRI
from agent_rac.row_scope import (
    COLUMN_NOT_ALLOWED,
    ON_BEHALF_OF_REQUIRED,
    RowScope,
    RowScopeError,
    combine_scopes,
    parse_row_scope,
)
from agent_rac.screening import (
    ADMIN_KEY_REASON,
    NO_COLUMNS_REASON,
    NO_ROW_LINK_REASON,
    ROW_PROTECTION_OFF_REASON,
    WHOLE_TABLE_SENSITIVE_REASON,
    assess_proposal,
    is_admin_key_value,
)

_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)

UPSELL_SCOPE: dict[str, Any] = {
    "rows": "person",
    "person_source": "column",
    "person_column": "account_owner",
    "columns": ["account", "amount", "renewal_date"],
}
ANALYTICS_SCOPE: dict[str, Any] = {
    "rows": "all",
    "columns": ["amount", "date", "product", "region"],
}


def _propose(pg: PermissionGraph, subject: str, action: str, resource: str, **kw: Any) -> Any:
    session = pg.start_onboarding_session(subject, created_by="human:test")
    return pg.propose_grant(subject, action, resource, proposed_by=session.agent_id, **kw)


def _approved(pg: PermissionGraph, subject: str, resource: str, scope: Any, **kw: Any) -> Any:
    g = _propose(pg, subject, "read", resource, row_scope=scope)
    return pg.approve_grant(g.grant_id, "human:approver", execution_mode="standing", **kw)


# ── The permission model ──────────────────────────────────────────────────


def test_columns_must_be_listed_and_all_is_explicit() -> None:
    with pytest.raises(ValueError, match="columns must be listed"):
        RowScope.model_validate({"rows": "all"})
    with pytest.raises(ValueError, match="cannot be combined"):
        parse_row_scope({"rows": "all", "columns": ["*", "amount"]})
    assert RowScope.model_validate({"rows": "all", "columns": ["*"]}).all_columns
    s = RowScope.model_validate({"rows": "all", "columns": "Amount, region"})
    assert s.columns == ["amount", "region"]


def test_bad_identifiers_and_wrong_fields_are_refused() -> None:
    with pytest.raises(ValueError):
        parse_row_scope({"rows": "all", "columns": ["amount; drop table x"]})
    with pytest.raises(ValueError, match="does not apply"):
        parse_row_scope({"rows": "all", "person_column": "owner", "columns": ["a"]})
    with pytest.raises(ValueError, match="at least one value"):
        parse_row_scope({"rows": "filter", "filter_column": "region", "columns": ["a"]})
    with pytest.raises(ValueError):
        parse_row_scope(
            {"rows": "person", "person_source": "column", "person_column": "x y", "columns": ["a"]}
        )


def test_person_scope_without_link_is_incomplete() -> None:
    s = parse_row_scope({"rows": "person", "columns": ["a"]})
    assert s is not None and not s.complete
    assert parse_row_scope(UPSELL_SCOPE).complete  # type: ignore[union-attr]


def test_plain_words() -> None:
    s = parse_row_scope(UPSELL_SCOPE)
    assert s is not None
    words = s.describe("read", "table/revenue")
    assert words == (
        "may read revenue, only rows of the person it works for (matched on account_owner), "
        "columns: account, amount, renewal_date (every other column stays hidden)"
    )
    f = parse_row_scope(
        {"rows": "filter", "filter_column": "region", "filter_values": ["EU"], "columns": ["*"]}
    )
    assert f is not None
    assert f.describe("read", "table/revenue") == (
        "may read revenue, only rows where region is EU, all columns"
    )


def test_combine_scopes() -> None:
    a = parse_row_scope(UPSELL_SCOPE)
    b = parse_row_scope({"rows": "all", "columns": ["margin"]})
    assert combine_scopes([a]).requires_person
    both = combine_scopes([a, b])
    assert both.restricted and both.all_rows and not both.requires_person
    assert both.columns == ["account", "amount", "margin", "renewal_date"]
    assert not combine_scopes([a, None]).restricted  # an unscoped grant covers everything


# ── Proposals and approval ────────────────────────────────────────────────


def test_scope_is_stored_approved_and_shown(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:upsell", "read", "table/revenue", row_scope=UPSELL_SCOPE)
    assert g.requested_row_scope is not None and g.row_scope == g.requested_row_scope
    a = pg.approve_grant(g.grant_id, "human:approver", execution_mode="standing")
    assert not a.tampered
    assert a.row_scope is not None and a.row_scope.person_column == "account_owner"
    assert "only rows of the person it works for" in (a.scope_in_words() or "")


def test_approver_can_choose_the_link(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(
        pg,
        "agent:upsell",
        "read",
        "table/revenue",
        row_scope={"rows": "person", "columns": ["amount"]},
    )
    assert NO_ROW_LINK_REASON in g.recommendation_reasons
    with pytest.raises(RowScopeError, match="Blocked: choose how a row links"):
        pg.approve_grant(g.grant_id, "human:approver", execution_mode="standing")
    a = pg.approve_grant(
        g.grant_id,
        "human:approver",
        execution_mode="standing",
        row_scope={
            "rows": "person",
            "person_source": "link_table",
            "link_table": "account_team",
            "link_row_column": "account_id",
            "link_person_column": "member",
            "row_key_column": "id",
            "columns": ["amount"],
        },
    )
    assert a.row_scope is not None and a.row_scope.person_source == "link_table"
    assert a.requested_row_scope is not None and a.requested_row_scope.person_source is None


def test_scope_only_on_tables(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    with pytest.raises(RowScopeError, match="only to table resources"):
        _propose(pg, "agent:a", "read", "api/example.com/v1", row_scope=ANALYTICS_SCOPE)


def test_supersede_keeps_scope(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    a = _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    b = pg.grant_store.edit_and_supersede_grant(
        a.grant_id, "human:approver", execution_mode="standing"
    )
    assert b.row_scope == a.row_scope and not b.tampered


# ── Screening during onboarding ───────────────────────────────────────────


def test_screening_flags() -> None:
    rec, reasons = assess_proposal("agent:a", "read", "table/orders")
    assert rec == "review" and NO_COLUMNS_REASON in reasons
    rec, reasons = assess_proposal(
        "agent:a",
        "read",
        "table/customers",
        sensitivity="confidential",
        row_scope=parse_row_scope({"rows": "all", "columns": ["name"]}),
    )
    assert rec == "review" and WHOLE_TABLE_SENSITIVE_REASON in reasons
    rec, reasons = assess_proposal(
        "agent:a",
        "read",
        "table/revenue",
        row_scope=parse_row_scope(UPSELL_SCOPE),
        table_security={"row_security": False},
    )
    assert rec == "reject" and ROW_PROTECTION_OFF_REASON in reasons
    rec, reasons = assess_proposal(
        "agent:a",
        "read",
        "table/revenue",
        row_scope=parse_row_scope(UPSELL_SCOPE),
        table_security={"row_security": True},
    )
    assert rec == "review" and reasons == []


@pytest.mark.parametrize(
    "name",
    [
        "SUPABASE_SERVICE_ROLE_KEY",
        "SERVICE_ROLE_KEY",
        "DB_ADMIN_PASSWORD",
        "POSTGRES_PASSWORD",
        "ADMIN_DATABASE_URL",
    ],
)
def test_admin_key_names_are_not_recommended(name: str) -> None:
    rec, reasons = assess_proposal("agent:a", "read", f"secret/{name}")
    assert rec == "reject" and ADMIN_KEY_REASON in reasons


def test_admin_key_values() -> None:
    import base64

    def jwt(payload: dict[str, Any]) -> str:
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        return f"eyJhbGciOiJIUzI1NiJ9.{body}.sig"

    assert is_admin_key_value(jwt({"role": "service_role"}))
    assert not is_admin_key_value(jwt({"role": "anon"}))
    assert is_admin_key_value("postgresql://postgres:pw@db.example.com:5432/app")
    assert not is_admin_key_value("postgresql://agent_reader:pw@db.example.com/app")
    assert not is_admin_key_value("plain-value")


def test_scanner_flags_admin_key_value_in_env_file(oxigraph_tmp_path: Path, tmp_path: Path) -> None:
    from agent_rac.scanner import scan_directory

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".env").write_text(
        "SUPABASE_KEY=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.sig\nAPP_NAME=x\n"
    )
    pg = PermissionGraph()
    report = scan_directory(proj, "agent:billing", graph=pg, created_by="human:test")
    by_res = {f.resource: f for f in report.findings}
    assert "admin_key" in by_res["secret/SUPABASE_KEY"].flags
    assert "admin_key" not in by_res["secret/APP_NAME"].flags
    staged = {g.resource: g for g in report.staged_grants}
    g = staged["secret/SUPABASE_KEY"]
    assert g.recommendation == "reject"
    assert any(ADMIN_KEY_REASON in r for r in g.recommendation_reasons)


# ── The request check ─────────────────────────────────────────────────────


def test_person_scope_needs_a_person(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    r = pg.explain_access("agent:upsell", "read", "table/revenue")
    assert r.decision == "deny" and r.rule == ON_BEHALF_OF_REQUIRED and r.decision_id
    r = pg.explain_access("agent:upsell", "read", "table/revenue", on_behalf_of="alice")
    assert r.decision == "allow"
    assert r.scope is not None and r.scope["requires_person"] is True


def test_columns_not_listed_are_refused(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    ok = pg.explain_access(
        "agent:upsell", "read", "table/revenue", on_behalf_of="alice", columns=["amount"]
    )
    assert ok.decision == "allow"
    hidden = pg.explain_access(
        "agent:upsell", "read", "table/revenue", on_behalf_of="alice", columns=["margin"]
    )
    assert hidden.decision == "deny" and hidden.rule == COLUMN_NOT_ALLOWED
    assert "margin" in (hidden.rule_detail or "")
    star = pg.explain_access(
        "agent:upsell", "read", "table/revenue", on_behalf_of="alice", columns=["*"]
    )
    assert star.decision == "deny" and star.rule == COLUMN_NOT_ALLOWED


def test_analytics_agent_needs_no_person(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approved(pg, "agent:analytics", "table/revenue", ANALYTICS_SCOPE)
    r = pg.explain_access("agent:analytics", "read", "table/revenue", columns=["amount", "region"])
    assert r.decision == "allow"


def test_unscoped_grants_keep_working(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    g = _propose(pg, "agent:legacy", "read", "table/revenue")
    pg.approve_grant(g.grant_id, "human:approver", execution_mode="standing")
    r = pg.explain_access("agent:legacy", "read", "table/revenue", columns=["*"])
    assert r.decision == "allow" and r.scope is None


def test_refusals_are_in_the_decision_log(
    oxigraph_tmp_path: Path, _isolated_decision_log: Path
) -> None:
    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    r = pg.explain_access("agent:upsell", "read", "table/revenue")
    lines = (_isolated_decision_log / "decisions.jsonl").read_text().splitlines()
    rec = json.loads(lines[-1])
    assert rec["decision_id"] == r.decision_id and rec["rule"] == ON_BEHALF_OF_REQUIRED


# ── Integrity and signatures ──────────────────────────────────────────────


def test_deleting_the_approved_scope_is_tampering(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    a = _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    node = pyoxigraph.NamedNode(a.iri)
    for q in list(
        pg.store.quads_for_pattern(node, pyoxigraph.NamedNode(G.P_APPROVED_ROW_SCOPE), None, _GRAPH)
    ):
        pg.store.remove(q)
    b = pg.get_grant(a.grant_id)
    assert b is not None and b.tampered
    r = pg.explain_access("agent:upsell", "read", "table/revenue", on_behalf_of="alice")
    assert r.decision == "deny"


def test_widening_the_scope_breaks_the_signature(oxigraph_tmp_path: Path) -> None:
    from agent_rac.signing import Ed25519Signer, generate_approver_keypair

    priv_pem, pub_pem, _ = generate_approver_keypair()
    signer = Ed25519Signer(priv_pem)
    pg = PermissionGraph(store_path=oxigraph_tmp_path, trusted_approver_keys=pub_pem)
    a = _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE, signer=signer)
    assert (
        pg.explain_access("agent:upsell", "read", "table/revenue", on_behalf_of="alice").decision
        == "allow"
    )
    node = pyoxigraph.NamedNode(a.iri)
    pred = pyoxigraph.NamedNode(G.P_APPROVED_ROW_SCOPE)
    for q in list(pg.store.quads_for_pattern(node, pred, None, _GRAPH)):
        pg.store.remove(q)
    wide = parse_row_scope({"rows": "all", "columns": ["*"]})
    assert wide is not None
    pg.store.add(pyoxigraph.Quad(node, pred, pyoxigraph.Literal(wide.to_json()), _GRAPH))
    r = pg.explain_access("agent:upsell", "read", "table/revenue", on_behalf_of="alice")
    assert r.decision == "deny"


# ── rac compile writes the row rules ──────────────────────────────────────


def test_compile_writes_column_grants_and_row_rules(oxigraph_tmp_path: Path) -> None:
    from agent_rac.compiler import compile_postgres_grants, expected_row_rules

    pg = PermissionGraph()
    a = _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    sql = compile_postgres_grants(pg, "agent:upsell", role_name="rac_upsell")
    assert (
        'GRANT SELECT ("account", "amount", "renewal_date") ON TABLE "public"."revenue" TO "rac_upsell";'
        in sql
    )
    assert 'GRANT SELECT ON TABLE "public"."revenue"' not in sql
    assert 'ALTER TABLE "public"."revenue" ENABLE ROW LEVEL SECURITY;' in sql
    names = expected_row_rules(pg, "agent:upsell")["public.revenue"]
    assert len(names) == 1 and names[0].startswith("rac_")
    assert (
        f'CREATE POLICY "{names[0]}" ON "public"."revenue" AS PERMISSIVE FOR SELECT TO "rac_upsell" '
        "USING (\"account_owner\"::text = current_setting('rac.on_behalf_of', true));"
    ) in sql
    assert a.grant_id.replace("-", "")[:16] in names[0]


def test_compile_link_table_filter_and_setup_a(oxigraph_tmp_path: Path) -> None:
    from agent_rac.compiler import compile_postgres_grants, expected_row_rules

    pg = PermissionGraph()
    _approved(
        pg,
        "agent:x",
        "table/accounts",
        {
            "rows": "person",
            "person_source": "link_table",
            "link_table": "account_team",
            "link_row_column": "account_id",
            "link_person_column": "member",
            "row_key_column": "id",
            "columns": ["*"],
        },
    )
    _approved(
        pg,
        "agent:x",
        "table/revenue",
        {
            "rows": "filter",
            "filter_column": "region",
            "filter_values": ["EU", "O'Brien"],
            "columns": ["amount"],
        },
    )
    _approved(
        pg,
        "agent:x",
        "table/tickets",
        {"rows": "person", "person_source": "database_users", "columns": ["status"]},
    )
    sql = compile_postgres_grants(pg, "agent:x", role_name="rac_x")
    assert (
        'EXISTS (SELECT 1 FROM "account_team" rac_link WHERE rac_link."account_id" = "public"."accounts"."id"'
        in sql
    )
    assert "\"region\"::text IN ('EU', 'O''Brien')" in sql
    assert 'GRANT SELECT ON TABLE "public"."accounts" TO "rac_x";' in sql  # '*' = every column
    assert "rows decided by the database's own per-user rules" in sql
    assert expected_row_rules(pg, "agent:x")["public.tickets"] == []


def test_unscoped_grant_on_a_scoped_table_keeps_all_rows(oxigraph_tmp_path: Path) -> None:
    from agent_rac.compiler import compile_postgres_grants

    pg = PermissionGraph()
    _approved(pg, "agent:y", "table/revenue", UPSELL_SCOPE)
    g = _propose(pg, "agent:y", "write", "table/revenue")
    pg.approve_grant(g.grant_id, "human:approver", execution_mode="standing")
    sql = compile_postgres_grants(pg, "agent:y", role_name="rac_y")
    assert 'FOR ALL TO "rac_y" USING (true) WITH CHECK (true);' in sql
    assert 'GRANT SELECT, INSERT, UPDATE ON TABLE "public"."revenue" TO "rac_y";' in sql


# ── The guard reads the columns of a query ────────────────────────────────


def test_parse_sql_columns() -> None:
    from agent_rac.guard import parse_sql_columns

    assert parse_sql_columns("SELECT amount FROM revenue") == {"table/revenue": ["amount"]}
    assert parse_sql_columns("SELECT * FROM revenue") == {"table/revenue": ["*"]}
    assert parse_sql_columns("SELECT row_to_json(r) FROM revenue r") == {"table/revenue": ["*"]}
    assert parse_sql_columns("INSERT INTO revenue VALUES (1)") == {"table/revenue": ["*"]}
    assert parse_sql_columns("UPDATE revenue SET amount = 1 WHERE account = 2") == {
        "table/revenue": ["account", "amount"]
    }
    # A renamed column is still read from the table.
    cte = parse_sql_columns("WITH x AS (SELECT margin AS m FROM revenue) SELECT m FROM x")
    assert "margin" in cte["table/revenue"]
    joined = parse_sql_columns(
        "SELECT r.amount, a.name FROM revenue r JOIN accounts a ON a.id = r.account"
    )
    assert joined == {"table/accounts": ["id", "name"], "table/revenue": ["account", "amount"]}


def test_guard_refuses_hidden_columns_and_claimed_person(oxigraph_tmp_path: Path) -> None:
    from agent_rac.guard import AccessDeniedError, RacGuard, extract_sql_resource

    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    rac = RacGuard(pg, "agent:upsell", on_behalf_of="alice")

    @rac.guard(extractor=extract_sql_resource("query"))
    def run(query: str, on_behalf_of: str | None = None) -> str:
        return "ran"

    assert run("SELECT account, amount FROM revenue") == "ran"
    with pytest.raises(AccessDeniedError) as e1:
        run("SELECT margin FROM revenue")
    assert e1.value.decision_id
    with pytest.raises(AccessDeniedError, match="ON_BEHALF_OF_MISMATCH") as e2:
        run("SELECT amount FROM revenue", on_behalf_of="ceo")
    assert e2.value.decision_id

    nobody = RacGuard(pg, "agent:upsell")

    @nobody.guard(extractor=extract_sql_resource("query"))
    def run2(query: str) -> str:
        return "ran"

    with pytest.raises(AccessDeniedError):
        run2("SELECT amount FROM revenue")
    last = pg.explain_access("agent:upsell", "read", "table/revenue")
    assert last.rule == ON_BEHALF_OF_REQUIRED


# ── The database session helper ───────────────────────────────────────────


class FakeCursor:
    """Answers the catalog queries ``prepare_session`` runs."""

    def __init__(
        self, *, superuser: bool = False, rls: bool = True, policies: list[str] | None = None
    ) -> None:
        self.superuser = superuser
        self.rls = rls
        self.policies = policies or []
        self.executed: list[tuple[str, Any]] = []
        self._rows: list[tuple[Any, ...]] = []

    def execute(self, sql: str, params: Any = None) -> None:
        self.executed.append((sql, params))
        if "FROM pg_roles" in sql:
            self._rows = [("agent_role", self.superuser)]
        elif "relrowsecurity" in sql:
            self._rows = [(self.rls,)]
        elif "FROM pg_policies" in sql:
            self._rows = [(p,) for p in self.policies]
        else:
            self._rows = [("",)]

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[Any]:
        return list(self._rows)


def test_session_refuses_admin_connection(oxigraph_tmp_path: Path) -> None:
    from agent_rac.pg_session import ScopeRefusedError, prepare_session
    from agent_rac.row_scope import PRIVILEGED_CONNECTION

    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    with pytest.raises(ScopeRefusedError) as e:
        prepare_session(FakeCursor(superuser=True), pg, "agent:upsell", on_behalf_of="alice")
    assert e.value.code == PRIVILEGED_CONNECTION and e.value.decision_id


def test_session_refuses_missing_or_stale_rules(oxigraph_tmp_path: Path) -> None:
    from agent_rac.compiler import expected_row_rules
    from agent_rac.pg_session import ScopeRefusedError, prepare_session
    from agent_rac.row_scope import ROW_SCOPE_NOT_ENFORCED

    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    names = expected_row_rules(pg, "agent:upsell")["public.revenue"]
    with pytest.raises(ScopeRefusedError) as e1:
        prepare_session(
            FakeCursor(rls=False, policies=names), pg, "agent:upsell", on_behalf_of="alice"
        )
    assert e1.value.code == ROW_SCOPE_NOT_ENFORCED
    with pytest.raises(ScopeRefusedError) as e2:
        prepare_session(
            FakeCursor(policies=["rac_old_rule"]), pg, "agent:upsell", on_behalf_of="alice"
        )
    assert e2.value.code == ROW_SCOPE_NOT_ENFORCED and "out of date" in str(e2.value)
    with pytest.raises(ScopeRefusedError) as e3:
        prepare_session(FakeCursor(policies=names), pg, "agent:upsell", on_behalf_of=None)
    assert e3.value.code == ON_BEHALF_OF_REQUIRED


def test_session_sets_the_person(oxigraph_tmp_path: Path) -> None:
    from agent_rac.compiler import expected_row_rules
    from agent_rac.pg_session import prepare_session

    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    cur = FakeCursor(policies=expected_row_rules(pg, "agent:upsell")["public.revenue"])
    prepare_session(cur, pg, "agent:upsell", on_behalf_of="alice", tables=["table/revenue"])
    assert cur.executed[-1] == ("SELECT set_config(%s, %s, true)", ("rac.on_behalf_of", "alice"))


# ── Verified company logins ───────────────────────────────────────────────


def _hs256(claims: dict[str, Any], secret: bytes = b"s3cret", alg: str = "HS256") -> str:
    import base64
    import hashlib
    import hmac

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    h = b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    p = b64(json.dumps(claims).encode())
    sig = b64(hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def _claims(**kw: Any) -> dict[str, Any]:
    import time

    base = {
        "iss": "https://login.example.com",
        "aud": "agent-rac",
        "exp": int(time.time()) + 300,
        "email": "alice@example.com",
    }
    base.update(kw)
    return base


def test_oidc_hs256_and_claim_checks() -> None:
    from agent_rac.identity import LoginNotVerifiedError, OidcLoginVerifier

    v = OidcLoginVerifier(
        issuer="https://login.example.com",
        audience="agent-rac",
        jwks={"keys": []},
        hs256_secret="s3cret",
    )
    assert v.person(_hs256(_claims())) == "alice@example.com"
    for bad in (
        _hs256(_claims(), secret=b"wrong"),
        _hs256(_claims(iss="https://evil.example.com")),
        _hs256(_claims(aud="other-app")),
        _hs256(_claims(exp=1)),
        _hs256(_claims(), alg="none"),
        "not-a-token",
    ):
        with pytest.raises(LoginNotVerifiedError):
            v.person(bad)
    mapped = OidcLoginVerifier(
        issuer="https://login.example.com",
        audience="agent-rac",
        jwks={"keys": []},
        hs256_secret="s3cret",
        person_map={"alice@example.com": "42"},
    )
    assert mapped.person(_hs256(_claims())) == "42"
    with pytest.raises(LoginNotVerifiedError, match="no match"):
        mapped.person(_hs256(_claims(email="bob@example.com")))


def test_oidc_rs256_with_discovered_keys() -> None:
    import base64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    from agent_rac.identity import LoginNotVerifiedError, OidcLoginVerifier

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    def b64int(i: int) -> str:
        return b64(i.to_bytes((i.bit_length() + 7) // 8, "big"))

    jwk = {
        "kty": "RSA",
        "kid": "k1",
        "alg": "RS256",
        "use": "sig",
        "n": b64int(nums.n),
        "e": b64int(nums.e),
    }
    h = b64(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
    p = b64(json.dumps(_claims()).encode())
    sig = b64(key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256()))
    token = f"{h}.{p}.{sig}"
    fetched: list[str] = []

    def fetch(url: str) -> Any:
        fetched.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            return {
                "issuer": "https://login.example.com",
                "jwks_uri": "https://login.example.com/keys",
            }
        return {"keys": [jwk]}

    v = OidcLoginVerifier(issuer="https://login.example.com", audience="agent-rac", fetch=fetch)
    assert v.person(token) == "alice@example.com"
    assert fetched == [
        "https://login.example.com/.well-known/openid-configuration",
        "https://login.example.com/keys",
    ]
    with pytest.raises(LoginNotVerifiedError):
        v.person(token[:-4] + "AAAA")
    # HS256 is refused when no shared secret is configured (no algorithm confusion).
    with pytest.raises(LoginNotVerifiedError, match="shared secret"):
        v.person(_hs256(_claims()))


def test_guard_with_login_verifier(oxigraph_tmp_path: Path) -> None:
    from agent_rac.guard import AccessDeniedError, RacGuard, extract_sql_resource
    from agent_rac.identity import OidcLoginVerifier

    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    v = OidcLoginVerifier(
        issuer="https://login.example.com",
        audience="agent-rac",
        jwks={"keys": []},
        hs256_secret="s3cret",
    )
    rac = RacGuard(pg, "agent:upsell", on_behalf_of=v.resolver("login_token"))

    @rac.guard(extractor=extract_sql_resource("query"))
    def run(query: str, login_token: str = "") -> str:
        return "ran"

    assert run("SELECT amount FROM revenue", login_token=_hs256(_claims())) == "ran"
    with pytest.raises(AccessDeniedError, match="LOGIN_NOT_VERIFIED") as e:
        run("SELECT amount FROM revenue", login_token=_hs256(_claims(), secret=b"forged"))
    assert e.value.decision_id


def test_proxy_refuses_claimed_or_unverified_person(oxigraph_tmp_path: Path) -> None:
    from agent_rac.identity import OidcLoginVerifier
    from agent_rac.mcp_proxy import McpPolicyProxy

    pg = PermissionGraph()
    _approved(pg, "agent:upsell", "table/revenue", UPSELL_SCOPE)
    g = _propose(pg, "agent:upsell", "execute", "mcp/db/query")
    pg.approve_grant(g.grant_id, "human:approver", execution_mode="standing")
    # The existing delegation rule: the person must also be allowed to use the tool.
    u = _propose(pg, "user:alice@example.com", "execute", "mcp/db/query")
    pg.approve_grant(u.grant_id, "human:approver", execution_mode="standing")
    v = OidcLoginVerifier(
        issuer="https://login.example.com",
        audience="agent-rac",
        jwks={"keys": []},
        hs256_secret="s3cret",
    )
    upstream = lambda msg: {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    def call(proxy: McpPolicyProxy, sql: str, meta: dict[str, Any]) -> dict[str, Any]:
        return proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "query", "arguments": {"sql": sql}, "_meta": meta},
            }
        )

    proxy = McpPolicyProxy(pg, upstream, "agent:upsell", server_name="db", login_verifier=v)
    ok = call(proxy, "SELECT amount FROM revenue", {"rac_login": _hs256(_claims())})
    assert "result" in ok, ok
    hidden = call(proxy, "SELECT margin FROM revenue", {"rac_login": _hs256(_claims())})
    assert "error" in hidden
    mismatch = call(
        proxy, "SELECT amount FROM revenue", {"rac_login": _hs256(_claims()), "on_behalf_of": "ceo"}
    )
    assert mismatch["error"]["data"]["reason"] == "ON_BEHALF_OF_MISMATCH"
    assert mismatch["error"]["data"]["decision_id"]
    unverified = call(proxy, "SELECT amount FROM revenue", {"on_behalf_of": "alice"})
    assert unverified["error"]["data"]["reason"] == "LOGIN_NOT_VERIFIED"

    legacy = McpPolicyProxy(pg, upstream, "agent:upsell", server_name="db")
    claimed = call(legacy, "SELECT amount FROM revenue", {"on_behalf_of": "alice"})
    assert "error" in claimed  # a claimed person never picks whose rows are seen


# ── Dashboard: scope in plain words and the link picker ───────────────────


def test_dashboard_shows_scope_and_requires_a_row_link(oxigraph_tmp_path: Path) -> None:
    import threading

    import httpx

    from agent_rac.ui_server import create_ui_server

    graph = PermissionGraph(store_path=oxigraph_tmp_path)
    server = create_ui_server(graph, host="127.0.0.1", port=0, approver_id="human:alice")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{server.server_address[1]}",
            headers={"X-RAC-Token": server.auth_token},
            timeout=5.0,
        ) as client:
            g = _propose(
                graph,
                "agent:upsell",
                "read",
                "table/revenue",
                row_scope={"rows": "person", "columns": ["amount"]},
            )
            listed = [
                x for x in client.get("/api/grants").json()["grants"] if x["grant_id"] == g.grant_id
            ]
            assert listed and listed[0]["scope_complete"] is False
            assert "only rows of the person" in listed[0]["scope_in_words"]
            blocked = client.post(
                f"/api/grants/{g.grant_id}/approve",
                json={"execution_mode": "standing", "acknowledge_recommendation": True},
            )
            assert blocked.status_code >= 400
            ok = client.post(
                f"/api/grants/{g.grant_id}/approve",
                json={
                    "execution_mode": "standing",
                    "acknowledge_recommendation": True,
                    "row_scope": {
                        "rows": "person",
                        "person_source": "column",
                        "person_column": "account_owner",
                        "columns": ["amount"],
                    },
                },
            )
            assert ok.status_code == 200, ok.text
            assert "matched on account_owner" in ok.json()["scope_in_words"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
