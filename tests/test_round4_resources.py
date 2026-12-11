"""Round 4 regression tests: resource-key validation, sensitivity rules, MCP tool modes.

Covers E3 (compound "safe prefix" tool names and proposal-declared tool modes),
E4 (control characters / lone surrogates raising instead of denying), E12 (encoded
traversal and non-canonical categories), E8/C8 (sensitive-name denylists), and B27
(custom categories redefining built-in prefixes).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pyoxigraph
import pytest

from agent_rac import PermissionGraph
from agent_rac.exceptions import PermissionInvariantViolation
from agent_rac.hierarchy import (
    P_TOOL_MODE,
    classify_mcp_tool_mode,
    get_declared_tool_mode,
    is_protected_control_plane,
    materialize_resource_hierarchy,
    resource_key_to_node_iri,
    resource_sensitivity,
    validate_request_resource,
)
from agent_rac.invariants import GRAPH_IRI
from agent_rac.mcp_proxy import InMemoryMcpTransport, McpPolicyProxy
from agent_rac.vocabulary import SensitivityLevel, VocabularyRegistry


def _approve(pg: PermissionGraph, subject: str, action: str, resource: str) -> Any:
    p = pg.propose_grant(subject, action, resource, proposed_by="test")
    return pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")


# \u2500\u2500 E3: compound tool names never classify as read \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

_COMPOUND_MUTATING_TOOLS = [
    # exact repro
    "fetch_and_install",
    "list_and_kill",
    "read_and_clear",
    "get_and_lock",
    "status_restart",
    "check_and_fix",
    "query_and_approve",
    # camelCase / kebab / dotted / case variants
    "fetchAndInstall",
    "FetchAndInstall",
    "fetch-and-install",
    "fetch.and.install",
    "FETCH_AND_INSTALL",
    "listAndKill",
    "readThenClear",
    "get_then_lock",
    "get_or_create",
    "get_plus_reset",
    "get_with_restart",
    "fetch_n_install",
    # no conjunction, but a verb after the read verb
    "fetch_install",
    "get_lock",
    "list_kill",
    "status_reboot",
    "query_approve",
    "readClear",
    "show_and_tell",
    "get_list",
    # check_* is not a read verb
    "check",
    "check_status",
    "check_and_fix",
    # unknown leading verb
    "install_packages",
    "mystery_tool",
    "",
]


@pytest.mark.parametrize("tool", _COMPOUND_MUTATING_TOOLS)
def test_e3_compound_or_unknown_tool_names_never_read(tool: str) -> None:
    assert classify_mcp_tool_mode(tool) != "read"


@pytest.mark.parametrize(
    "tool",
    ["list_issues", "get_user", "getUser", "get-user-profile", "search.repositories", "read_file", "ping"],
)
def test_e3_plain_read_tools_still_read(tool: str) -> None:
    assert classify_mcp_tool_mode(tool) == "read"


def test_e3_read_only_hint_does_not_upgrade_mutating_name() -> None:
    assert classify_mcp_tool_mode("fetch_and_install", annotations={"readOnlyHint": True}) != "read"
    assert classify_mcp_tool_mode("mystery", annotations={"readOnlyHint": True}) != "read"


@pytest.mark.parametrize(
    "tool",
    ["fetch_and_install", "list_and_kill", "read_and_clear", "get_and_lock", "status_restart",
     "check_and_fix", "query_and_approve", "fetchAndInstall"],
)
def test_e3_proxy_read_grant_does_not_run_compound_tools(oxigraph_tmp_path: Path, tool: str) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:gh", "read", "mcp/github")
    calls: list[dict[str, Any]] = []

    def handler(msg: dict[str, Any]) -> dict[str, Any]:
        calls.append(msg)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}

    proxy = McpPolicyProxy(
        pg,
        InMemoryMcpTransport(handler),
        agent_id="agent:gh",
        server_name="github",
        auto_propose=True,
    )
    for req_id in (1, 2, 3):
        resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": {}},
            }
        )
        assert resp is not None and "error" in resp
    assert calls == []
    assert pg.can_act("agent:gh", "execute", f"mcp/github/{tool}") is False


def test_e3_unapproved_proposal_never_declares_tool_mode(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:gh", "read", "mcp/github")
    # Agent proposes the dangerous tool; nobody approves.
    pg.propose_grant("agent:gh", "read", "mcp/github/delete_repo", proposed_by="agent:gh")
    pg.propose_grant("agent:gh", "execute", "mcp/github/list_secrets", proposed_by="agent:gh")
    pg.propose_grant("agent:gh", "execute", "mcp/github/fetch_and_install", proposed_by="agent:gh")
    assert get_declared_tool_mode(pg.store, "mcp/github/delete_repo") is None
    assert get_declared_tool_mode(pg.store, "mcp/github/list_secrets") is None
    assert get_declared_tool_mode(pg.store, "mcp/github/fetch_and_install") is None

    # Even a legacy/forged plain perm:toolMode "read" quad (as old proposals wrote) is not trusted.
    node = pyoxigraph.NamedNode(resource_key_to_node_iri("mcp/github/delete_repo"))
    pg.store.add(
        pyoxigraph.Quad(
            node,
            pyoxigraph.NamedNode(P_TOOL_MODE),
            pyoxigraph.Literal("read"),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )
    assert get_declared_tool_mode(pg.store, "mcp/github/delete_repo") is None
    for tool in ("delete_repo", "list_secrets", "fetch_and_install"):
        assert pg.can_act("agent:gh", "execute", f"mcp/github/{tool}") is False
        assert pg.evaluate_access("agent:gh", "execute", f"mcp/github/{tool}") == "deny"


def test_e3_approval_declares_strictly_classified_mode(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:reader", "read", "mcp/github")
    _approve(pg, "agent:other", "execute", "mcp/github/list_issues")
    _approve(pg, "agent:other", "execute", "mcp/github/fetch_and_install")
    assert get_declared_tool_mode(pg.store, "mcp/github/list_issues") == "read"
    assert get_declared_tool_mode(pg.store, "mcp/github/fetch_and_install") == "write"
    assert pg.can_act("agent:reader", "execute", "mcp/github/list_issues") is True
    assert pg.can_act("agent:reader", "execute", "mcp/github/fetch_and_install") is False


def test_e3_conflicting_declarations_take_most_dangerous_mode(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    materialize_resource_hierarchy(pg.store, "mcp/github/sync_thing", tool_mode="read")
    materialize_resource_hierarchy(pg.store, "mcp/github/sync_thing", tool_mode="delete")
    assert get_declared_tool_mode(pg.store, "mcp/github/sync_thing") == "delete"
    materialize_resource_hierarchy(pg.store, "mcp/github/odd_tool", tool_mode="bogus-mode")
    assert get_declared_tool_mode(pg.store, "mcp/github/odd_tool") == "admin"


# \u2500\u2500 E4: control characters and lone surrogates deny, never raise \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

_BAD_CHARS = ["\x00", "\x7f", "\x1b", "\x85", "\x9f", "\ud800", "\udfff", "\u200b", "\u202e", "\ufeff"]


@pytest.mark.parametrize("bad", _BAD_CHARS)
def test_e4_control_and_surrogate_chars_deny_everywhere(oxigraph_tmp_path: Path, bad: str) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:gh", "execute", "mcp/github/*")
    _approve(pg, "agent:dev", "read", "code/src")
    tool_res = f"mcp/github/list{bad}issues"
    code_res = f"code/src/app{bad}.py"
    for res in (tool_res, code_res, f"mcp/github/{bad}", f"{bad}code/src/x.py"):
        for agent in ("agent:gh", "agent:dev"):
            assert pg.can_act(agent, "execute", res) is False
            assert pg.can_act(agent, "read", res) is False
            assert pg.evaluate_access(agent, "read", res) == "deny"
            assert pg.grant_store.can_act(agent, "read", res) is False
            assert pg.grant_store.evaluate_access(agent, "read", res) == "deny"
            assert pg.can_act(agent, "read", res, on_behalf_of="user:alice") is False
        assert pg.can("user:alice", "read", res) is False
    # Malformed subject / on_behalf_of also deny
    assert pg.can_act(f"agent:gh{bad}", "execute", "mcp/github/list_issues") is False
    assert pg.evaluate_access("agent:gh", "execute", "mcp/github/x", on_behalf_of=f"u{bad}") == "deny"
    assert pg.can(f"user:a{bad}", "read", "code/src/x.py") is False


def test_e4_proxy_tool_name_with_controls_is_denied(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:gh", "execute", "mcp/github/*")
    calls: list[Any] = []
    proxy = McpPolicyProxy(
        pg,
        InMemoryMcpTransport(lambda m: calls.append(m) or {"jsonrpc": "2.0", "id": m["id"], "result": {}}),
        agent_id="agent:gh",
        server_name="github",
    )
    for idx, bad in enumerate(_BAD_CHARS):
        resp = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": f"list{bad}issues", "arguments": {}},
            }
        )
        assert resp is not None and "error" in resp
    assert calls == []


# \u2500\u2500 E12: encoded traversal and non-canonical categories \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

_TRAVERSALS = [
    "code/public/%2e%2e/secret.py",
    "code/public/%2E%2E/secret.py",
    "code/public/..%2fsecret.py",
    "code/public/..%2Fsecret.py",
    "code/public/%2e%2e%2fsecret.py",
    "code/public/%252e%252e/secret.py",
    "code/public/%25252e%25252e/secret.py",
    "code/public/\uff0e\uff0e/secret.py",
    "code/public/\u2025/secret.py",
    "code/public/\u2024\u2024/secret.py",
    "code/public/../secret.py",
    "code/public/./secret.py",
    "code/public/.../secret.py",
    "code/public/..\\secret.py",
    "code/public\\..\\secret.py",
    "code/public/%5c..%5csecret.py",
    "code/public/x%00.py",
    "code/public/\u200b../secret.py",
    "CODE/public/x.py",
    "Code/public/x.py",
    "cODE/public/x.py",
    "\uff43ode/public/x.py",
    "code//public/x.py",
    "code/public//x.py",
    "code/public/x.py/",
    "code /public/x.py",
    "unknowncat/public/x.py",
    "codes/public/x.py",
    "code/public/%78.py",
    "table/orders..customer_ssn",
]


@pytest.mark.parametrize("res", _TRAVERSALS)
def test_e12_encoded_traversal_and_noncanonical_keys_denied(oxigraph_tmp_path: Path, res: str) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:pub", "read", "code/public")
    _approve(pg, "agent:pub", "read", "code/public/*")
    _approve(pg, "agent:pub", "read", "table/orders")
    assert validate_request_resource(res) is None
    assert pg.can_act("agent:pub", "read", res) is False
    assert pg.evaluate_access("agent:pub", "read", res) == "deny"


def test_e12_canonical_keys_still_allowed(oxigraph_tmp_path: Path) -> None:
    pg = PermissionGraph()
    _approve(pg, "agent:pub", "read", "code/public")
    assert pg.can_act("agent:pub", "read", "code/public/app.py") is True
    assert pg.can_act("agent:pub", "read", "code/public/pkg/mod.py") is True
    assert validate_request_resource("doc/wiki://handbook") == "doc/wiki://handbook"
    assert validate_request_resource("mcp/github/*") == "mcp/github/*"


# \u2500\u2500 E8 / C8: sensitive names \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

_SENSITIVE_FILES = [
    ".git/config",
    "service_account.json",
    "serviceAccountKey.json",
    "token",
    "github_token",
    ".m2/settings.xml",
    "auth.json",
    "wp-config.php",
    "database.yml",
    "appsettings.json",
    "appsettings.Production.json",
    "dump.sql",
    "shadow",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".pgpass",
    ".aws/credentials",
    ".kube/config",
    ".docker/config.json",
    "id_rsa",
    "id_ed25519",
    "deploy/id_ecdsa.pub",
    "server.pem",
    "tls.key",
    "cert.p12",
    "cert.pfx",
    "app.jks",
    "release.keystore",
    ".htpasswd",
    "infra/prod.tfstate",
    "terraform.tfvars",
    "data/app.sqlite",
    "data/app.db",
    "backup/users.sql",
    "config/secrets.yml",
    "config/secrets.prod.json",
    "config/credentials.json",
    "config/credentials.yml.enc",
    "config/master.key",
    "config.bak",
    "SERVICE_ACCOUNT.JSON",
    "Auth.Json",
    "%2eenv",
    "%252eenv",
    "\uff0eenv",
    ".e\u200bnv",
    "%2egit/config",
    "secrets/prod.py",
    "credentials/prod.py",
    "passwords/list.py",
    "api_key/main.py",
    "api_keys/main.py",
    "apikeys/main.py",
    "tokens/main.py",
    "keys/main.py",
    "user_pwd_hash.py",
    "PwdHash.py",
    "AccessToken.py",
]


@pytest.mark.parametrize("leaf", _SENSITIVE_FILES)
def test_e8_sensitive_files_not_inherited_from_code_src(oxigraph_tmp_path: Path, leaf: str) -> None:
    res = f"code/src/{leaf}"
    assert resource_sensitivity(res).rank >= SensitivityLevel.RESTRICTED.rank
    pg = PermissionGraph()
    _approve(pg, "agent:dev", "read", "code/src")
    assert pg.can_act("agent:dev", "read", res) is False


@pytest.mark.parametrize(
    "prefix",
    ["secrets", "credentials", "passwords", "api_key", "api_keys", "apikeys", "tokens", "keys",
     "Secrets", "SECRETS", "%73ecrets"],
)
def test_e8_plural_sensitive_prefixes_restricted(prefix: str) -> None:
    assert resource_sensitivity(f"{prefix}/prod/db") .rank >= SensitivityLevel.RESTRICTED.rank


_SENSITIVE_COLUMNS = [
    "social_security_number",
    "national_id",
    "card_no",
    "cc_num",
    "cvc",
    "iban",
    "account_number",
    "pwd_hash",
    "refresh_token",
    "totp_seed",
    "ssn",
    "tax_id",
    "passport",
    "passport_no",
    "dob",
    "date_of_birth",
    "cvv",
    "pan",
    "routing_number",
    "sort_code",
    "swift",
    "salt",
    "otp",
    "mfa_secret",
    "two_fa",
    "2fa_code",
    "api_key",
    "private_key",
    "secret",
    "session_id",
    "cookie",
    "bearer",
    "access_token",
    "user_pwd_hash",
    "PwdHash",
    "SocialSecurityNumber",
    "CardNo",
    "IBAN",
    "refreshToken",
]


@pytest.mark.parametrize("col", _SENSITIVE_COLUMNS)
def test_e8_sensitive_columns_not_inherited_from_table(oxigraph_tmp_path: Path, col: str) -> None:
    res = f"table/prod_db.users.{col}"
    assert resource_sensitivity(res).rank >= SensitivityLevel.RESTRICTED.rank
    pg = PermissionGraph()
    _approve(pg, "agent:analyst", "read", "table/prod_db.users")
    assert pg.can_act("agent:analyst", "read", res) is False
    assert pg.can_act("agent:analyst", "read", "table/prod_db.users.display_name") is True


_PROTECTED_TABLES = [
    "audit",
    "audit_log",
    "auditlog",
    "audit_trail",
    "AuditTrail",
    "audit_events",
    "event_log",
    "EventLog",
    "rac_grants",
    "approvals",
    "revocations",
    "signing_keys",
    "SigningKeys",
    "app.audit",
    "app.audit_trail",
    "app.event_log",
    "app.rac_grants",
    "app.approvals",
    "app.revocations",
    "app.signing_keys",
    "app.public.rac_grants",
]


@pytest.mark.parametrize("tbl", _PROTECTED_TABLES)
@pytest.mark.usefixtures("legacy_propose_gate_off")
def test_e8_protected_control_plane_tables(oxigraph_tmp_path: Path, tbl: str) -> None:
    res = f"table/{tbl}"
    assert is_protected_control_plane(res) is True
    assert resource_sensitivity(res) == SensitivityLevel.CONTROL_PLANE
    pg = PermissionGraph()
    # Approving agent write on a protected table is blocked by invariants
    for act in ("write", "delete", "admin"):
        p = pg.propose_grant("agent:bot", act, res, proposed_by="test")
        with pytest.raises(PermissionInvariantViolation):
            pg.approve_grant(p.grant_id, "human:alice", execution_mode="standing")
    # ...and inherited writes from a broader schema grant are denied at evaluation time.
    if "." in tbl:
        parent = "table/" + tbl.split(".", 1)[0]
        _approve(pg, "agent:bot", "write", parent)
        assert pg.can_act("agent:bot", "write", parent + ".orders") is True
        assert pg.can_act("agent:bot", "write", res) is False
        assert pg.can_act("agent:bot", "delete", res) is False


def test_e8_ordinary_names_not_overmatched() -> None:
    assert is_protected_control_plane("table/orders") is False
    assert is_protected_control_plane("code/src/agent_rac/grants.py") is False
    assert resource_sensitivity("code/src/billing/invoice.py") == SensitivityLevel.INTERNAL
    assert resource_sensitivity("code/src/auth.py") == SensitivityLevel.INTERNAL
    assert resource_sensitivity("code/src/tokenizer.py") == SensitivityLevel.INTERNAL
    assert resource_sensitivity("table/prod_db.orders.total") == SensitivityLevel.CONFIDENTIAL


# \u2500\u2500 B27: custom categories cannot redefine built-ins \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

_BUILTIN_PREFIXES = [
    "cred", "credential", "secret", "table", "db", "database", "code", "file", "src", "mcp",
    "tool", "api", "http", "endpoint", "queue", "channel", "topic", "infra", "shell", "user",
    "team", "org", "role", "agent", "doc",
]


@pytest.mark.parametrize("name", _BUILTIN_PREFIXES)
def test_b27_builtin_prefix_cannot_be_reregistered(name: str) -> None:
    reg = VocabularyRegistry()
    before = reg.resolve_category(name)
    for variant in (name, name.upper(), f"  {name}  ", name.title(), f"\t{name}\n"):
        with pytest.raises(ValueError):
            reg.register_category(variant, default_sensitivity=SensitivityLevel.PUBLIC)
        with pytest.raises(ValueError):
            reg.register_category("harmless", aliases=(variant,), default_sensitivity=SensitivityLevel.PUBLIC)
    assert reg.resolve_category(name) == before


def test_b27_fullwidth_builtin_name_rejected() -> None:
    reg = VocabularyRegistry()
    with pytest.raises(ValueError):
        reg.register_category("\uff43\uff52\uff45\uff44", default_sensitivity=SensitivityLevel.PUBLIC)
    assert reg.resolve_category("cred").name == "secret"
    assert reg.resolve_category("cred").default_sensitivity == SensitivityLevel.RESTRICTED


def test_b27_custom_category_sensitivity_cannot_be_lowered_or_alias_hijacked() -> None:
    reg = VocabularyRegistry()
    reg.register_category("ledger", aliases=("books",), default_sensitivity=SensitivityLevel.RESTRICTED)
    with pytest.raises(ValueError):
        reg.register_category("ledger", default_sensitivity=SensitivityLevel.PUBLIC)
    with pytest.raises(ValueError):
        reg.register_category("other", aliases=("books",), default_sensitivity=SensitivityLevel.PUBLIC)
    with pytest.raises(ValueError):
        reg.register_category("books", default_sensitivity=SensitivityLevel.PUBLIC)
    assert reg.resolve_category("books").default_sensitivity == SensitivityLevel.RESTRICTED
    # Raising sensitivity is allowed
    reg.register_category("ledger", default_sensitivity=SensitivityLevel.CONTROL_PLANE)
    assert reg.resolve_category("ledger").default_sensitivity == SensitivityLevel.CONTROL_PLANE
