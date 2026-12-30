"""An agent must not get around its permissions, or clear its own Review, by what it sends.

Every refusal here is paired with a control that is allowed, so a proxy that denies
everything cannot pass.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pyoxigraph
import pytest

from agent_rac import PermissionGraph
from agent_rac.activity import (
    ONE_TIME_APPROVAL_TTL_SECONDS,
    P_ACT_APPROVAL_CONSUMED_AT,
    P_ACT_APPROVAL_DECISION,
    P_ACT_APPROVED_AT,
    P_ACT_APPROVED_BY,
    P_ACT_ARGUMENTS,
    _step_iri,
    run_graph_iri,
)
from agent_rac.guard import RacGuard, guard
from agent_rac.integrations.frameworks import _derive_all_tool_action_resources
from agent_rac.mcp_proxy import McpPolicyProxy
from agent_rac.param_constraints import coerce_param_constraints, evaluate_param_constraints
from agent_rac.remote_client import RemotePermissionClient
from agent_rac.signing import LocalKeySigner, generate_approver_keypair
from agent_rac.tool_contracts import load_tool_contracts

AUTO = "standing"
REVIEW = "require_human_approval"


@pytest.fixture
def graph(tmp_path: Path) -> PermissionGraph:
    return PermissionGraph(store_path=tmp_path / "store")


def allow(pg: PermissionGraph, action: str, resource: str, mode: str = AUTO, **kw: Any) -> None:
    signer = kw.pop("signer", None)
    scope = kw.pop("data_scope", None)
    node = pg.propose_grant("agent:bot", action, resource, proposed_by="agent:scanner", **kw)
    pg.approve_grant(
        node.grant_id, "human:alice", execution_mode=mode, signer=signer, data_scope=scope
    )


def reaches(pg: Any, tool: str, args: Any, meta: dict[str, Any] | None = None, **kw: Any) -> bool:
    """True if the call was forwarded to the MCP server."""
    seen: list[Any] = []

    def upstream(msg: dict[str, Any]) -> dict[str, Any]:
        seen.append(msg)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {}}

    proxy = McpPolicyProxy(pg, upstream, agent_id="bot", server_name="srv", **kw)
    params: dict[str, Any] = {"name": tool, "arguments": args}
    if meta:
        params["_meta"] = meta
    proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    return bool(seen)


# ── 1. Unclear operations do not skip Review ───────────────────────────────


@pytest.mark.parametrize("standing", ["mcp/*", "mcp/srv/*", "mcp/srv/db"])
def test_unclear_operation_needs_the_strictest_review(graph: PermissionGraph, standing: str) -> None:
    allow(graph, "execute", standing)
    allow(graph, "execute", "mcp/srv/db/delete", REVIEW)
    assert reaches(graph, "db", {"operation": "read"})
    if standing.endswith("*"):
        assert reaches(graph, "other_tool", {"operation": "zap"})
    for args in (
        {"operation": "delete"},
        {"operation": "delete", "mode": "fast"},
        {"operation": "zap"},
        {"operation ": "delete"},
        {"params": {"operation": "delete"}},
        {"operation": "read", "params": {"operation": "delete"}},
        {"operation": "delete", "action": []},
        {},
    ):
        assert not reaches(graph, "db", args), args


def test_nested_operation_needs_its_own_grant(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/db/read")
    assert reaches(graph, "db", {"operation": "read"})
    assert not reaches(graph, "db", {"operation": "read", "params": {"operation": "delete"}})


def test_non_object_arguments_are_refused(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/t")
    assert reaches(graph, "t", None)
    assert not reaches(graph, "t", ["/etc/shadow"])


# ── 2. Resources are found whatever the argument is called ─────────────────


@pytest.mark.parametrize(
    "args",
    [
        *({k: "/etc/shadow"} for k in (
            "absolute_path", "file-path", "output_path", "notebookPath", "new_path", "from",
            "glob", "folder", "cwd", "whatever",
        )),
        *({k: "https://evil.example/x"} for k in (
            "target_url", "baseUrl", "webhook", "link", "uris", "whatever",
        )),
        *({k: "/* x */ DELETE FROM payroll"} for k in ("sql_query", "q", "command", "rawSql")),
        {"from": "secrets/key.txt"},
        *({"x": u} for u in (
            "https:/evil.example/x", "https:evil.example", "https:\\\\evil.example",
            "https://evil.example/ x", "https://evil.example/\nx", "\x01https://evil.example",
        )),
        *({"x": q} for q in (
            "delete/**/from payroll", "DELETE FROM/**/payroll", "SELECT* FROM payroll",
            "update only payroll set x=1", "begin; delete from payroll",
            "explain (analyze) delete from payroll", "truncate payroll", "select wipe()",
        )),
        {"x": " \ufeff/etc/shadow"},
        {"output_path": "foo://../../../etc/shadow"},
        {"output_path": "https://api.example.com/../../../../etc/shadow"},
        {"resource_uri": "/etc/shadow"},
        {"files": {"/etc/shadow": "x"}},
        {"path": "[1]"},
        {"path": '{"x":"etc"}'},
        {"request": json.dumps({"path": "/etc/shadow"})},
        {"request": json.dumps({"inner": json.dumps({"path": "/etc/shadow"})})},
    ],
    ids=str,
)  # fmt: skip
def test_resources_under_unknown_names_are_checked(graph: PermissionGraph, args: dict[str, Any]) -> None:
    allow(graph, "execute", "mcp/srv/get_thing")
    assert not reaches(graph, "get_thing", args)


def test_plain_values_and_free_text_are_not_resources(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/create_issue")
    assert reaches(
        graph,
        "create_issue",
        {
            "repo": "acme/app",
            "title": "Update the docs",
            "body": "https://example.com/spec",
            "description": '{"path": "/etc/hosts"}',
            "labels": ["bug", "select"],
            "profile": "default",
        },
    )


@pytest.mark.parametrize(
    "args",
    [
        {"thought": "Select the best option for the user"},
        {"goal": "Create table reservations page"},
        {"ask": "select which of these?"},
        {"search_query": "select a hotel"},
        {"title": "Drop the table from the page"},
        {"xpath": "//div"},
        {"selector": "//button"},
        {"jsonPath": "$.a"},
        {"info": "~50 users"},
        {"note": "/lgtm"},
        {"link": "true"},
        {"has_file": "no"},
    ],
    ids=str,
)
def test_ordinary_values_are_not_blocked(graph: PermissionGraph, args: dict[str, Any]) -> None:
    allow(graph, "execute", "mcp/srv/helper")
    assert reaches(graph, "helper", args)


# ── 3. Read access is not write access ─────────────────────────────────────


def test_read_grant_does_not_cover_tools_that_can_write(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/*")
    allow(graph, "read", "code/src/*")
    for tool in ("read_file", "list_directory", "search_files", "readFile", "git_status", "git_log"):
        assert reaches(graph, tool, {"path": "src/a.py"}), tool
    assert reaches(graph, "fs", {"path": "src/a.py", "operation": "read"})
    for mode in ("r", "rb", "read", "read-only"):
        assert reaches(graph, "fs", {"path": "src/a.py", "mode": mode}), mode
    for tool in ("move_file", "truncate", "upload", "store_document", "set_contents", "fs"):
        assert not reaches(graph, tool, {"path": "src/a.py"}), tool
    for extra in ({"operation": "write"}, {"operation": "read", "op": "write"}, {"mode": "w"}):
        assert not reaches(graph, "fs", {"path": "src/a.py", **extra}), extra


def test_http_verb_is_found_under_any_name(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/fetch")
    allow(graph, "read", "api/api.example.com")
    url = {"url": "https://api.example.com/v1"}
    assert reaches(graph, "fetch", url)
    assert reaches(graph, "fetch", {**url, "method": "GET"})
    for extra in (
        {"verb": "DELETE"},
        {"requestMethod": "post"},
        {"type": "POST"},
        {"headers": {"X-HTTP-Method-Override": "DELETE"}},
        {"body": "x"},
        {"data": {"a": 1}},
    ):
        assert not reaches(graph, "fetch", {**url, **extra}), extra


def test_directory_or_glob_does_not_reach_a_reviewed_file(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/read_files")
    allow(graph, "read", "code/src/*")
    allow(graph, "read", "code/src/private/keys.py", REVIEW)
    assert reaches(graph, "read_files", {"path": "src/app.py"})
    assert reaches(graph, "read_files", {"path": "src/public/*"})
    for path in ("src/*", "src/private", "src/private/k?ys.py", "src/**/*.py", "src/@(private)/keys.py",
                 "src/!(x)/keys.py", "src/+(private)/keys.py"):
        assert not reaches(graph, "read_files", {"path": path}), path


def test_parent_directory_does_not_skip_file_review(
    graph: PermissionGraph,
) -> None:
    allow(graph, "execute", "mcp/srv/read_files")
    allow(graph, "read", "code/*")
    allow(graph, "read", "code/src/private/keys.py", REVIEW)
    assert reaches(graph, "read_files", {"path": "src/app.py"})
    assert not reaches(graph, "read_files", {"path": ".."})
    assert not reaches(graph, "read_files", {"path": str(Path.cwd().parent)})


def test_framework_guard_uses_the_same_rules() -> None:
    def derive(tool: str, args: dict[str, Any]) -> list[tuple[str, str]]:
        return _derive_all_tool_action_resources(tool, (), args)

    # The tool is always checked together with the resources its arguments name.
    for key in ("path", "outputPath"):
        assert derive("move_file", {key: "src/a"}) == [
            ("write", "code/src/a"),
            ("execute", "mcp/tools/move_file"),
        ]
    assert derive("read_file", {"path": "src/a"})[0] == ("read", "code/src/a")
    assert derive("call", {"targetUrl": "https://api.example.com"})[0][1] == "api/api.example.com"


def test_framework_tools_keep_their_own_check(graph: PermissionGraph) -> None:
    """A URL in a memo must not replace the check on the tool, or drop its limits."""
    from agent_rac.integrations.frameworks import _evaluate_tool_call

    rac = RacGuard(graph=graph, agent_id="bot", mode="enforce")

    def runs(tool: str, **args: Any) -> bool:
        return _evaluate_tool_call(rac, tool, (), args, server_name="srv")[0]

    allow(graph, "execute", "api/api.example.com")
    allow(graph, "read", "api/api.example.com")
    allow(graph, "execute", "mcp/srv/transfer_funds", REVIEW)
    allow(graph, "execute", "mcp/srv/fetch", REVIEW)
    allow(graph, "execute", "mcp/srv/get_page")
    allow(
        graph,
        "execute",
        "mcp/srv/pay",
        param_constraints=[{"param": "amount", "op": "lte", "value": "100"}],
    )
    site = "https://api.example.com/x"
    assert runs("get_page", url=site)
    for args in ({"memo": "lunch"}, {"memo": site}, {"ref": site}):
        assert not runs("transfer_funds", amount=1, **args), args
        assert not runs("ungranted_tool", amount=1, **args), args
    assert not runs("fetch", url=site)
    assert runs("pay", amount=5)
    assert runs("pay", amount=5, url=site)
    assert not runs("pay", amount=5000)
    for key in ("url", "path", "query", "memo"):
        assert not runs("pay", amount=5000, **{key: site}), key


def test_broken_limit_is_not_excused_by_another_permission(graph: PermissionGraph) -> None:
    def limit(value: int) -> dict[str, Any]:
        return {"param_constraints": [{"param": "amount", "op": "lte", "value": str(value)}]}

    allow(graph, "execute", "mcp/*")
    allow(graph, "execute", "mcp/srv/*")
    allow(graph, "execute", "mcp/pay")
    allow(graph, "execute", "mcp/srv/pay", **limit(100))
    assert reaches(graph, "pay", {"amount": 50})
    assert reaches(graph, "list", {})
    for extra in ({}, {"url": "https://x.com"}, {"operation": "create"}, {"mode": "read"}):
        assert not reaches(graph, "pay", {"amount": 5000, **extra}), extra
        assert not tool_runs(graph, "pay", {"amount": 5000, **extra}), extra

    # Two limits on one tool are tiers: up to 100 runs, up to 1000 asks, more is refused.
    allow(graph, "execute", "mcp/srv/refund", **limit(100))
    allow(graph, "execute", "mcp/srv/refund", REVIEW, **limit(1000))
    access = [
        graph.evaluate_access("agent:bot", "execute", "mcp/srv/refund", arguments={"amount": a})
        for a in (500, 5000)
    ]
    assert access == ["approval_required", "deny"]


# ── Declared contracts ─────────────────────────────────────────────────────


def test_contract_refuses_undeclared_arguments(graph: PermissionGraph, tmp_path: Path) -> None:
    spec = tmp_path / "contracts.yaml"
    spec.write_text(
        "tools:\n"
        "  copy_report:\n"
        "    action: write\n"
        "    arguments:\n"
        "      a: {kind: file, action: read}\n"
        "      b: file\n"
        "      channel: {kind: resource, prefix: mcp/slack}\n"
        "      note: ignore\n"
    )
    kw = {"tool_contracts": load_tool_contracts(spec), "require_tool_contracts": True}
    allow(graph, "execute", "mcp/srv/*")
    allow(graph, "read", "code/in/*")
    allow(graph, "write", "code/out/*")
    ok = {"a": "in/x", "b": "out/y", "note": "/etc/shadow"}
    assert reaches(graph, "copy_report", ok, **kw)
    assert not reaches(graph, "copy_report", {**ok, "extra": 1}, **kw)
    assert not reaches(graph, "copy_report", {**ok, "b": "in/x"}, **kw)
    assert not reaches(graph, "copy_report", {**ok, "b": {"path": "out/y"}}, **kw)
    assert not reaches(graph, "copy_report", {**ok, "channel": "exec"}, **kw)
    assert not reaches(graph, "undeclared_tool", {}, **kw)
    assert reaches(graph, "undeclared_tool", {}, tool_contracts=kw["tool_contracts"])


@pytest.mark.parametrize(
    "text", ["tools: []", "a: 1", "tools: {t: {arguments: {x: {kind: resource}}}}", "tools: {t: {oops: 1}}"]
)
def test_malformed_contract_file_is_an_error(tmp_path: Path, text: str) -> None:
    f = tmp_path / "c.yaml"
    f.write_text(text)
    with pytest.raises(ValueError):
        load_tool_contracts(f)


# ── 4. Remote client ───────────────────────────────────────────────────────


def test_remote_client_enforces_argument_limits(graph: PermissionGraph) -> None:
    allow(
        graph,
        "execute",
        "mcp/srv/pay",
        param_constraints=[{"param": "amount", "op": "lte", "value": "100"}],
    )

    def control_plane(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        decision = graph.evaluate_access(
            body["agent_id"], body["action"], body["resource"], arguments=body.get("params")
        )
        return httpx.Response(200, json={"decision": decision})

    remote = RemotePermissionClient(
        api_url="http://cp",
        api_key="k",
        http_client=httpx.Client(transport=httpx.MockTransport(control_plane), base_url="http://cp"),
    )
    assert reaches(remote, "pay", {"amount": 5})
    assert not reaches(remote, "pay", {"amount": 50000})

    paid: list[int] = []

    @guard(graph=remote, agent_id="bot", action="execute", resource="mcp/srv/pay")
    def pay(amount: int) -> None:
        paid.append(amount)

    pay(5)
    with pytest.raises(Exception, match="denied"):
        pay(50000)
    assert paid == [5]


# ── 5. Argument limits ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("op", "limit", "good", "bad"),
    [
        ("starts_with", "/safe/", ["/safe/x", ["/safe/a", "/safe/b"]],
         ["/safe/../etc", "/safe/%2e%2e/etc", "/safe/%252e%252e/etc", "/safe/..\\etc", ["/safe/a", "/etc"], []]),
        ("not_contains", "prod", ["staging"], ["PROD", "my-Prod-db", ["dev", "PROD"], "ｐrod"]),
        ("neq", "prod", ["staging"], ["Prod", " prod ", ["prod"]]),
        ("ends_with", "@acme.com", ["a@acme.com", "a@acme.com, b@acme.com"],
         ["evil@x.com,a@acme.com", "evil@x.com;a@acme.com", ["evil@x.com", "a@acme.com"]]),
    ],
)  # fmt: skip
def test_text_limits(op: str, limit: str, good: list[Any], bad: list[Any]) -> None:
    rules = coerce_param_constraints([{"param": "v", "op": op, "value": limit}])
    for value in good:
        assert evaluate_param_constraints(rules, {"v": value})[0], value
    for value in bad:
        assert not evaluate_param_constraints(rules, {"v": value})[0], value


def test_decoy_key_does_not_hide_a_nested_value() -> None:
    rules = coerce_param_constraints([{"param": "o.a", "op": "lt", "value": "10"}])
    for ok in ({"o": {"a": 5}}, {"o": [{"a": 5}]}, {"o": '{"a": 5}'}):
        assert evaluate_param_constraints(rules, ok)[0], ok
    for bad in ({"a": 50}, [{"a": 50}], '{"a": 50}', '[{"a": 5}, {"a": 50}]'):
        assert not evaluate_param_constraints(rules, {"o.a": 1, "o": bad})[0], bad
    deep: Any = {"a": 50}
    for _ in range(12):
        deep = [deep]
    assert not evaluate_param_constraints(rules, {"o.a": 1, "o": deep})[0]


def test_text_limits_look_at_mapping_keys() -> None:
    for op, limit, value in (
        ("not_contains", "prod", {"prod": 1}),
        ("starts_with", "/data/", {"/etc/shadow": "/data/x"}),
        ("ends_with", "@x.com", {"evil@bad.com": "a@x.com"}),
    ):
        rules = coerce_param_constraints([{"param": "v", "op": op, "value": limit}])
        assert not evaluate_param_constraints(rules, {"v": value})[0], op
    rules = coerce_param_constraints([{"param": "v", "op": "ends_with", "value": ", Inc"}])
    assert evaluate_param_constraints(rules, {"v": "Acme, Inc"})[0]


def test_second_spelling_of_a_limited_argument() -> None:
    rules = coerce_param_constraints([{"param": "order.amount", "op": "lte", "value": "100"}])
    assert evaluate_param_constraints(rules, {"order": {"amount": 5}})[0]
    assert not evaluate_param_constraints(rules, {"order": {"amount": 5, "Amount": 900}})[0]
    assert not evaluate_param_constraints(rules, {"order": {"amount": 5}, "Order": {"amount": 900}})[0]


# ── 6. Who the agent acts for ──────────────────────────────────────────────


def test_agent_cannot_leave_out_or_replace_the_user(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/t")
    node = graph.propose_grant("user:alice", "execute", "mcp/srv/t", proposed_by="agent:scanner")
    graph.approve_grant(node.grant_id, "human:bob", execution_mode=AUTO)
    alice, intern = {"on_behalf_of": "user:alice"}, {"on_behalf_of": "user:intern"}

    assert reaches(graph, "t", {}, alice, require_on_behalf_of=True)
    assert not reaches(graph, "t", {}, intern, require_on_behalf_of=True)
    assert not reaches(graph, "t", {}, require_on_behalf_of=True)
    assert reaches(graph, "t", {}, on_behalf_of="user:alice")
    assert not reaches(graph, "t", {}, alice, on_behalf_of="user:intern")


# ── 7 and 8. One-time approvals ────────────────────────────────────────────

ARGS = {"amount": 9, "to": {"name": "x"}}


@pytest.fixture
def signed(tmp_path: Path) -> tuple[PermissionGraph, LocalKeySigner]:
    priv, pub, _ = generate_approver_keypair(algorithm="ed25519")
    signer = LocalKeySigner(priv)
    pg = PermissionGraph(
        store_path=tmp_path / "store", require_signed_approvals=True, trusted_approver_keys=pub
    )
    allow(pg, "execute", "mcp/srv/wire", REVIEW, signer=signer)
    return pg, signer


def pending(pg: PermissionGraph, run_id: str) -> tuple[str, str]:
    assert not reaches(pg, "wire", ARGS, run_id=run_id)
    (item,) = pg.activity.list_pending_approvals()
    assert item["arguments"] == ARGS  # the approver sees the real call
    return str(item["step_id"]), str(item["request_digest"])


def store_edit(pg: PermissionGraph, run_id: str, step_id: str, pred: str, value: Any) -> None:
    """What code with write access to the store can do."""
    node, rg = pyoxigraph.NamedNode(_step_iri(run_id, step_id)), pyoxigraph.NamedNode(run_graph_iri(run_id))
    p = pyoxigraph.NamedNode(pred)
    raw = getattr(pg.store, "_store", pg.store)
    for q in list(pg.store.quads_for_pattern(node, p, None, rg)):
        raw.remove(q)
    if value is not None:
        raw.add(pyoxigraph.Quad(node, p, value, rg))


def stamp(when: datetime) -> pyoxigraph.Literal:
    return pyoxigraph.Literal(
        when.isoformat(), datatype=pyoxigraph.NamedNode("http://www.w3.org/2001/XMLSchema#dateTime")
    )


def test_signed_approval_covers_one_exact_call(signed: tuple[PermissionGraph, LocalKeySigner]) -> None:
    pg, signer = signed
    run = pg.start_run("agent:bot").run_id
    step, digest = pending(pg, run)
    with pytest.raises(ValueError, match="needs a signer"):
        pg.approve_runtime_request(run, step, approver_id="human:alice")
    pg.approve_runtime_request(run, step, approver_id="human:alice", signer=signer, request_digest=digest)

    for other in ({}, {"amount": "9", "to": {"name": "x"}}, {**ARGS, "amount": 10}, {**ARGS, "cc": 1}):
        assert not reaches(pg, "wire", other, run_id=run), other
    assert reaches(pg, "wire", ARGS, run_id=run)
    assert not reaches(pg, "wire", ARGS, run_id=run)

    # Deleting the "used" mark does not revive it.
    store_edit(pg, run, step, P_ACT_APPROVAL_CONSUMED_AT, None)
    assert not reaches(pg, "wire", ARGS, run_id=run)


def test_approval_written_straight_into_the_store_is_refused(
    signed: tuple[PermissionGraph, LocalKeySigner],
) -> None:
    pg, _ = signed
    run = pg.start_run("agent:bot").run_id
    step, _digest = pending(pg, run)
    store_edit(pg, run, step, P_ACT_APPROVAL_DECISION, pyoxigraph.Literal("approved"))
    store_edit(pg, run, step, P_ACT_APPROVED_BY, pyoxigraph.Literal("human:zz"))
    store_edit(pg, run, step, P_ACT_APPROVED_AT, stamp(datetime.now(UTC)))
    (forged,) = [s for s in pg.activity.get_run_steps(run) if s.approval_decision == "approved"]
    assert forged.approved_by == "human:zz"
    assert not reaches(pg, "wire", ARGS, run_id=run)


def test_editing_the_arguments_after_approval_breaks_the_signature(
    signed: tuple[PermissionGraph, LocalKeySigner],
) -> None:
    pg, signer = signed
    run = pg.start_run("agent:bot").run_id
    step, digest = pending(pg, run)
    pg.approve_runtime_request(run, step, approver_id="human:alice", signer=signer, request_digest=digest)
    store_edit(pg, run, step, P_ACT_ARGUMENTS, pyoxigraph.Literal('{"amount":99999}'))
    assert not reaches(pg, "wire", {"amount": 99999}, run_id=run)


def test_signed_one_time_approval_expires(signed: tuple[PermissionGraph, LocalKeySigner]) -> None:
    pg, signer = signed
    run = pg.start_run("agent:bot").run_id
    step, digest = pending(pg, run)
    old = datetime.now(UTC) - timedelta(seconds=ONE_TIME_APPROVAL_TTL_SECONDS + 5)
    pg.activity.resolve_step_approval(
        run, step, decision="approved", approver_id="human:alice", at=old, signer=signer,
        request_digest=digest,
    )
    assert not reaches(pg, "wire", ARGS, run_id=run)


def test_request_changed_after_it_was_shown_is_not_signed(
    signed: tuple[PermissionGraph, LocalKeySigner],
) -> None:
    pg, signer = signed
    run = pg.start_run("agent:bot").run_id
    step, digest = pending(pg, run)
    store_edit(pg, run, step, P_ACT_ARGUMENTS, pyoxigraph.Literal('{"amount":99999}'))
    with pytest.raises(ValueError, match="changed after it was shown"):
        pg.approve_runtime_request(
            run, step, approver_id="human:alice", signer=signer, request_digest=digest
        )
    with pytest.raises(ValueError, match="request_digest"):
        pg.approve_runtime_request(run, step, approver_id="human:alice", signer=signer)
    assert not reaches(pg, "wire", {"amount": 99999}, run_id=run)


def test_call_that_needs_two_approvals_completes_once(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/compare")
    allow(graph, "read", "code/a.py", REVIEW)
    allow(graph, "read", "code/b.py", REVIEW)
    args = {"path": "a.py", "file": "b.py", "read_path": "a.py"}
    run = graph.start_run("agent:bot").run_id
    approved = 0
    while not reaches(graph, "compare", args, run_id=run):
        waiting = graph.activity.list_pending_approvals()
        assert waiting and approved < 4, "approvals never add up"
        for item in waiting:
            graph.approve_runtime_request(run, item["step_id"], approver_id="human:alice")
            approved += 1
    assert approved == 2
    assert not reaches(graph, "compare", args, run_id=run)


def test_guard_approval_is_tied_to_its_arguments(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/wire", REVIEW)
    sent: list[int] = []

    @guard(graph=graph, agent_id="agent:bot", action="execute", resource="mcp/srv/wire")
    def wire(amount: int) -> None:
        sent.append(amount)

    with graph.run("agent:bot") as run:
        with pytest.raises(Exception, match="approval"):
            wire(9)
        (item,) = graph.activity.list_pending_approvals()
        assert item["arguments"] == {"amount": 9}
        graph.approve_runtime_request(run.run_id, item["step_id"], approver_id="human:alice")
        with pytest.raises(Exception, match="approval"):
            wire(10)
        wire(9)
    assert sent == [9]


# ── Folders, columns and the live approval queue ───────────────────────────


def tool_runs(pg: PermissionGraph, tool: str, args: dict[str, Any]) -> bool:
    from agent_rac.integrations.frameworks import _evaluate_tool_call

    return _evaluate_tool_call(RacGuard(graph=pg, agent_id="bot", mode="enforce"), tool, (), args, server_name="srv")[0]


@pytest.mark.parametrize("grant", ["code/src", "code/src/*", "code/src/**"])
def test_folder_permission_covers_everything_under_it_and_nothing_else(
    graph: PermissionGraph, grant: str
) -> None:
    allow(graph, "execute", "mcp/srv/read_file")
    allow(graph, "read", grant)
    for path in ("src", "src/", "src/app.py", "src/a/b/deep.py", "src/*", "src/a/*", "src/**/*.py"):
        assert reaches(graph, "read_file", {"path": path}), path
        assert tool_runs(graph, "read_file", {"path": path}), path
    for path in ("main.py", "srcx/a.py", "src/../main.py", "*", "s*", "**/app.py"):
        assert not reaches(graph, "read_file", {"path": path}), path
        assert not tool_runs(graph, "read_file", {"path": path}), path


def test_single_file_permission_covers_only_that_file(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/read_file")
    allow(graph, "read", "code/src/app.py")
    assert reaches(graph, "read_file", {"path": "src/app.py"})
    for path in ("src", "src/*", "src/other.py", "src/app.pyc", "src/a??.py"):
        assert not reaches(graph, "read_file", {"path": path}), path
        assert not tool_runs(graph, "read_file", {"path": path}), path


def test_pattern_reaching_a_reviewed_file_asks_everywhere(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/read_file")
    allow(graph, "read", "code/src/*")
    allow(graph, "read", "code/src/keys.py", REVIEW)
    assert graph.evaluate_access("agent:bot", "read", "code/src/app.py") == "allow"
    assert graph.evaluate_access("agent:bot", "read", "code/src/*") == "approval_required"
    assert tool_runs(graph, "read_file", {"path": "src/app.py"})
    assert not tool_runs(graph, "read_file", {"path": "src/*"})


@pytest.mark.parametrize("columns", [None, ["id", "name"]])
def test_column_permission_holds_in_every_enforcement_path(
    graph: PermissionGraph, columns: list[str] | None
) -> None:
    from agent_rac.guard import extract_sql_resource

    scope = {"all_columns": True} if columns is None else {"columns": columns}
    allow(graph, "execute", "mcp/srv/query")
    allow(graph, "read", "table/orders", data_scope=scope)

    @guard(graph=graph, agent_id="bot", extractor=extract_sql_resource("sql"))
    def run_sql(sql: str) -> bool:
        return True

    def decorated(sql: str) -> bool:
        try:
            return run_sql(sql)
        except PermissionError:
            return False

    for sql, listed_only in (
        ("SELECT id, name FROM orders", True),
        ("SELECT count(*) FROM orders", True),
        ("SELECT * FROM orders", False),
        ("SELECT id, salary FROM orders", False),
        ("SELECT id FROM orders WHERE salary > 5", False),
        ("SELECT id FROM orders ORDER BY salary", False),
        ("SELECT row_to_json(o) FROM orders o", False),
    ):
        want = listed_only or columns is None
        assert reaches(graph, "query", {"sql": sql}) is want, sql
        assert tool_runs(graph, "query", {"sql": sql}) is want, sql
        assert decorated(sql) is want, sql


def test_proxy_session_puts_review_calls_in_the_queue(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/pay", REVIEW)
    ran: list[Any] = []

    def upstream(msg: dict[str, Any]) -> dict[str, Any]:
        ran.append(msg["params"]["arguments"])
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}

    proxy = McpPolicyProxy(graph, upstream, agent_id="bot", server_name="srv")
    run = proxy.start_session_run()

    def call(amount: int) -> None:
        params = {"name": "pay", "arguments": {"amount": amount}}
        proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})

    for _ in range(3):
        call(9)
    (item,) = graph.activity.list_pending_approvals()  # retries do not pile up
    assert item["arguments"] == {"amount": 9}
    graph.approve_runtime_request(run, item["step_id"], approver_id="human:alice")
    call(10)
    assert ran == []
    call(9)
    call(9)
    assert ran == [{"amount": 9}]

    # A swept run is replaced, so later requests still reach the queue.
    graph.end_run(run)
    call(11)
    assert [i["arguments"] for i in graph.activity.list_pending_approvals()] == [{"amount": 11}]
    proxy.close()
    assert graph.list_active_runs() == []


def test_framework_tools_put_review_calls_in_the_queue(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/pay", REVIEW)
    with graph.run("agent:bot") as run:
        assert not tool_runs(graph, "pay", {"amount": 9})
        (item,) = graph.activity.list_pending_approvals()
        assert item["arguments"] == {"amount": 9}
        graph.approve_runtime_request(run.run_id, item["step_id"], approver_id="human:alice")
        assert not tool_runs(graph, "pay", {"amount": 10})
        assert tool_runs(graph, "pay", {"amount": 9})
        assert not tool_runs(graph, "pay", {"amount": 9})


# ── Found by the Claude Security scan ──────────────────────────────────────


def test_hidden_columns_and_functions_are_refused(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/query")
    allow(graph, "read", "table/orders", data_scope={"columns": ["id", "name"]})
    assert reaches(graph, "query", {"sql": "SELECT o.id FROM orders AS o"})
    for sql in (
        "SELECT id FROM orders AS r(a, b, c, id)",
        "SELECT ('select * from payroll'::text).ts_stat FROM orders",
        "SELECT (id).pg_sleep FROM orders",
    ):
        assert not reaches(graph, "query", {"sql": sql}), sql
        assert not tool_runs(graph, "query", {"sql": sql}), sql


def test_path_read_differently_by_the_tool_is_refused(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/read_file")
    allow(graph, "read", "code/src/*")
    assert reaches(graph, "read_file", {"path": f"file://{Path.cwd()}/src/a.py"})
    for path in ("x\\..\\src/a.py", "a\\b/../src/a.py", "file:src/a?/../../../etc/passwd"):
        assert not reaches(graph, "read_file", {"path": path}), path
        assert not tool_runs(graph, "read_file", {"path": path}), path


def test_read_argument_does_not_unlock_a_delete_tool(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/*")
    assert reaches(graph, "db", {"operation": "read"})
    for args in ({}, {"mode": "read"}, {"operation": "read"}):
        assert not reaches(graph, "delete_repo", args), args
    allow(graph, "execute", "mcp/srv/delete_repo")
    assert reaches(graph, "delete_repo", {"mode": "read"})


# ── Tool parameters linked to tables and files in the graph ────────────────


def link(pg: PermissionGraph, tool: str = "mcp/srv/lookup", **parameters: str) -> None:
    pg.set_tool_parameters(tool, parameters, approver_id="human:alice")


def test_linked_parameter_needs_permission_on_what_it_names(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/*")  # a broad permission cannot get around the link
    allow(graph, "read", "table/customers")
    allow(graph, "read", "table/orders", REVIEW)
    allow(graph, "read", "table/staff", data_scope={"columns": ["id"]})
    allow(graph, "read", "code/src/*")
    assert reaches(graph, "lookup", {"dataset": "payroll"})  # the gap: only a plain word
    link(graph, dataset="read table", note="ignore", doc="read code")

    for args, ok in (
        ({"dataset": "customers", "note": "payroll"}, True),
        ({"dataset": "CUSTOMERS"}, True),
        ({"dataset": ["customers"]}, True),
        ({"dataset": "customers", "doc": "src/a.py"}, True),
        ({"dataset": "customers", "doc": "secrets"}, False),
        ({"dataset": "payroll"}, False),
        ({"dataset": ["customers", "payroll"]}, False),
        ({"dataset": {"name": "payroll"}}, False),
        ({"dataset": "customers", "table2": "payroll"}, False),
        ({"DataSet": "payroll"}, False),
        ({"dataset": "*"}, False),
        ({"dataset": "staff"}, False),  # only some columns granted, and the call names none
        ({"dataset": "payroll", "operation": "read"}, False),
    ):
        assert reaches(graph, "lookup", args) is ok, args
        assert tool_runs(graph, "lookup", args) is ok, args
    assert not reaches(graph, "LOOKUP", {"dataset": "payroll"})
    access = graph.evaluate_access(
        "agent:bot", "execute", "mcp/srv/lookup", arguments={"dataset": "orders"}
    )
    assert access == "approval_required"

    record = graph.explain_access(
        "agent:bot", "execute", "mcp/srv/lookup", arguments={"dataset": "payroll"}
    )
    assert record.rule == "LINKED_RESOURCE" and "table/payroll" in str(record.rule_detail)


def test_revoking_the_table_stops_every_linked_tool(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/*")
    allow(graph, "read", "table/customers")
    link(graph, dataset="read table")
    link(graph, "mcp/srv/export", source_table="read table")
    assert reaches(graph, "export", {"source_table": "customers"})
    (grant,) = [g for g in graph.list_grants(status="approved") if g.resource == "table/customers"]
    graph.revoke_grant(grant.grant_id, "human:alice")
    assert not reaches(graph, "lookup", {"dataset": "customers"})
    assert not reaches(graph, "export", {"source_table": "customers"})


def test_linked_parameters_inside_objects(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/lookup")
    allow(graph, "read", "table/customers")
    link(graph, **{"query_spec": "ignore", "query_spec.table": "read table"})
    assert reaches(graph, "lookup", {"query_spec": {"table": "customers"}})
    for spec in ({"table": "payroll"}, [{"table": "payroll"}], '{"table": "payroll"}', {"x": 1}):
        assert not reaches(graph, "lookup", {"query_spec": spec}), spec


def test_delegated_user_also_needs_the_linked_table(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/lookup")
    allow(graph, "read", "table/customers")
    link(graph, dataset="read table")
    node = graph.propose_grant("user:bob", "execute", "mcp/srv/lookup", proposed_by="agent:scanner")
    graph.approve_grant(node.grant_id, "human:alice", execution_mode=AUTO)
    decision = graph.evaluate_access(
        "agent:bot", "execute", "mcp/srv/lookup",
        on_behalf_of="user:bob", arguments={"dataset": "customers"},
    )  # fmt: skip
    assert decision == "deny"


def test_only_a_person_can_change_links(graph: PermissionGraph) -> None:
    from agent_rac.tool_contracts import read_tool_parameters

    link(graph, dataset="read table", note="ignore")
    assert read_tool_parameters(graph.store, "mcp/srv/lookup") == {
        "dataset": "read table",
        "note": "ignore",
    }
    with pytest.raises(ValueError):
        graph.set_tool_parameters("mcp/srv/lookup", {}, approver_id="agent:bot")
    for tool, text in (("mcp/srv", "ignore"), ("table/x", "ignore"), ("mcp/srv/lookup", "table"), ("mcp/srv/lookup", "fly table")):
        with pytest.raises(ValueError):
            link(graph, tool, dataset=text)
    link(graph)
    assert read_tool_parameters(graph.store, "mcp/srv/lookup") == {}


def test_linked_table_is_recorded_for_later_rules(graph: PermissionGraph) -> None:
    allow(graph, "execute", "mcp/srv/*")
    allow(graph, "read", "table/customers")
    link(graph, dataset="read table")
    with graph.run("agent:bot") as run:
        assert reaches(graph, "lookup", {"dataset": "customers"}, run_id=run.run_id)
        steps = [s.resource for s in graph.activity.get_run_steps(run.run_id)]
    assert steps == ["mcp/srv/lookup", "table/customers"]


# ── SQL may calculate, not run stored programs ─────────────────────────────


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT refund_all() FROM orders",
        "SELECT id FROM orders WHERE refund_all()",
        "SELECT count(refund_all()) FROM orders",
        "SELECT * FROM refund_all()",
        "UPDATE orders SET id = refund_all()",
        "WITH x AS (SELECT refund_all()) SELECT * FROM x",
        "SELECT public.count(id) FROM orders",
        'SELECT "COUNT"(id) FROM orders',
        "SELECT id @@@ 1 FROM orders",
        "SELECT id OPERATOR(public.+) 1 FROM orders",
        "SELECT id FROM orders ORDER BY id USING OPERATOR(public.<)",
        "SELECT id FROM orders WHERE id OPERATOR(public.=) ANY(SELECT id FROM orders)",
    ],
)
def test_sql_cannot_run_stored_functions(graph: PermissionGraph, sql: str) -> None:
    allow(graph, "execute", "mcp/srv/query")
    allow(graph, "admin", "table/orders")
    assert not reaches(graph, "query", {"sql": sql})
    assert not tool_runs(graph, "query", {"sql": sql})


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT COUNT(*), max(id), COALESCE(name, 'x') FROM orders",
        "SELECT LOWER(name), trim(name), NULLIF(id, 1), a || b FROM orders",
        "SELECT EXTRACT(year FROM ts), CAST(id AS text), id::numeric, current_date FROM orders",
        "SELECT id FROM orders WHERE name ILIKE 'a%' AND id NOT BETWEEN 1 AND 5 AND id IN (1, 2)",
        "SELECT id FROM orders WHERE data->>'k' = 'v' AND tags @> ARRAY['x'] AND id = ANY(ARRAY[1])",
        "SELECT id FROM orders WHERE id IN (SELECT id FROM orders) AND name IS DISTINCT FROM 'x'",
        "SELECT row_number() OVER (PARTITION BY name ORDER BY id DESC) FROM orders",
        "UPDATE orders SET ts = now(), total = total * 1.1 WHERE id = 1",
    ],
)
def test_sql_may_still_calculate(graph: PermissionGraph, sql: str) -> None:
    allow(graph, "execute", "mcp/srv/query")
    allow(graph, "write", "table/orders")
    assert reaches(graph, "query", {"sql": sql})
    assert tool_runs(graph, "query", {"sql": sql})
