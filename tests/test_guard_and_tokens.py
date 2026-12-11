"""Unit tests for Scoped Capability Tokens and the ``@rac.guard`` enforcement SDK."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_rac.graph import PermissionGraph
from agent_rac.guard import (
    AccessDeniedError,
    GuardEvent,
    IntentMismatchError,
    RacGuard,
    extract_file_resource,
    extract_http_resource,
    extract_sql_resource,
    guard,
)
from agent_rac.tokens import (
    CapabilityTokenError,
    CapabilityTokenPayload,
    ExpiredTokenError,
    InvalidTokenError,
    compute_args_hash,
    issue_capability_token,
    verify_capability_token,
)


@pytest.fixture
def graph(oxigraph_tmp_path: Path) -> PermissionGraph:
    """Return an isolated PermissionGraph backed by a temporary Oxigraph store."""
    return PermissionGraph(store_path=oxigraph_tmp_path)


def _grant_approved(
    graph: PermissionGraph,
    subject: str,
    action: str,
    resource: str,
    *,
    approver: str = "human:secadmin",
) -> None:
    node = graph.propose_grant(
        subject,
        action,
        resource,
        proposed_by="scanner:test",
    )
    graph.approve_grant(node.grant_id, approver, execution_mode="standing")


# ══════════════════════════════════════════════════════════════════════════════
# 1. Sync & Async @rac.guard Enforcement
# ══════════════════════════════════════════════════════════════════════════════


class TestGuardEnforcement:
    def test_sync_allow_and_deny(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:analyst", "read", "table/orders")
        audit_events: list[GuardEvent] = []
        rac = RacGuard(graph, agent_id="agent:analyst", audit_hook=audit_events.append)

        @rac.guard(action="read", resource="table/orders")
        def fetch_orders(limit: int = 10) -> list[int]:
            """Fetch recent orders."""
            return list(range(limit))

        @rac.guard(action="delete", resource="table/orders")
        def delete_orders() -> str:
            return "deleted"

        assert fetch_orders.__name__ == "fetch_orders"
        assert fetch_orders.__doc__ == "Fetch recent orders."
        assert fetch_orders(3) == [0, 1, 2]

        with pytest.raises(AccessDeniedError) as exc_info:
            delete_orders()
        assert isinstance(exc_info.value, PermissionError)
        assert exc_info.value.agent_id == "agent:analyst"
        assert exc_info.value.action == "delete"
        assert exc_info.value.resource == "table/orders"

        assert [e.outcome for e in audit_events] == ["allow", "deny"]
        assert audit_events[0].allowed is True
        assert audit_events[1].allowed is False

    async def test_async_allow_and_deny(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:async-bot", "read", "doc/handbook")
        rac = RacGuard(graph, agent_id="agent:async-bot")

        @rac.guard("read", "doc/handbook")
        async def read_handbook(section: str) -> str:
            """Read a handbook section."""
            return f"section:{section}"

        @rac.guard("write", "doc/handbook")
        async def edit_handbook(text: str) -> str:
            return text

        assert read_handbook.__name__ == "read_handbook"
        assert await read_handbook("intro") == "section:intro"

        with pytest.raises(AccessDeniedError):
            await edit_handbook("malicious edit")

        assert [e.outcome for e in rac.events] == ["allow", "deny"]

    async def test_module_level_guard_sync_and_async(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:standalone", "execute", "mcp/github")

        @guard(graph=graph, agent_id="agent:standalone", action="execute", resource="mcp/github")
        def run_tool(repo: str) -> str:
            return f"ok:{repo}"

        @guard(graph=graph, agent_id="agent:standalone", action="admin", resource="mcp/github")
        async def admin_tool() -> str:
            return "admin"

        assert run_tool("agent-rac") == "ok:agent-rac"
        with pytest.raises(AccessDeniedError):
            await admin_tool()

    def test_proposed_or_revoked_grant_is_denied(self, graph: PermissionGraph) -> None:
        proposed = graph.propose_grant(
            "agent:pending", "read", "table/metrics", proposed_by="scanner:test"
        )
        rac = RacGuard(graph, agent_id="agent:pending")

        @rac.guard(action="read", resource="table/metrics")
        def get_metrics() -> str:
            return "metrics"

        # Proposed grants are never active
        with pytest.raises(AccessDeniedError):
            get_metrics()

        # Approve -> allowed
        graph.approve_grant(proposed.grant_id, "human:secadmin", execution_mode="standing")
        assert get_metrics() == "metrics"

        # Revoke -> denied again
        graph.revoke_grant(proposed.grant_id, "human:secadmin", reason="expired")
        with pytest.raises(AccessDeniedError):
            get_metrics()

    def test_on_behalf_of_static_and_callable(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:delegate", "read", "table/invoices")
        _grant_approved(graph, "user:alice", "read", "table/invoices")
        # user:bob has NO grant on table/invoices

        rac = RacGuard(graph, agent_id="agent:delegate")

        @rac.guard(action="read", resource="table/invoices", on_behalf_of="user:alice")
        def read_for_alice() -> str:
            return "invoices:alice"

        @rac.guard(
            action="read",
            resource="table/invoices",
            on_behalf_of=lambda args, kwargs: kwargs.get("user_id"),
        )
        def read_for_user(user_id: str) -> str:
            return f"invoices:{user_id}"

        assert read_for_alice() == "invoices:alice"
        assert read_for_user(user_id="user:alice") == "invoices:user:alice"
        with pytest.raises(AccessDeniedError):
            read_for_user(user_id="user:bob")


# ══════════════════════════════════════════════════════════════════════════════
# 2. Deterministic Resource Extractors (File, HTTP, SQL)
# ══════════════════════════════════════════════════════════════════════════════


class TestResourceExtractors:
    def test_file_resource_extractor_and_guard(self, graph: PermissionGraph) -> None:
        extractor = extract_file_resource("path", action="read")
        assert extractor(("./src/app.py",), {}) == ("read", "code/src/app.py")
        assert extractor((), {"path": "src/sub/../utils/io.py"}) == ("read", "code/src/utils/io.py")
        assert extractor((Path("src\\main.py"),), {}) == ("read", "code/src/main.py")
        assert extractor(("/etc/passwd",), {}) == ("read", "code/@abs/etc/passwd")

        _grant_approved(graph, "agent:coder", "read", "code/src/*")
        rac = RacGuard(graph, agent_id="agent:coder")

        @rac.guard(extractor=extract_file_resource("path", action="read"))
        def read_file(path: str) -> str:
            return f"content:{path}"

        assert read_file("src/app.py") == "content:src/app.py"
        assert read_file(path="./src/sub/../app.py") == "content:./src/sub/../app.py"

        # Path traversal escaping src/ is normalized and denied
        with pytest.raises(AccessDeniedError) as exc_info:
            read_file("src/../secrets/prod.env")
        assert exc_info.value.resource == "code/secrets/prod.env"

    def test_http_resource_extractor_and_guard(self, graph: PermissionGraph) -> None:
        extractor = extract_http_resource("url", action="execute")
        assert extractor(("https://API.Stripe.COM:443/v1/charges?limit=5",), {}) == (
            "execute",
            "api/api.stripe.com",
        )
        # Round 4 (E9/F2): internal-only hosts fail closed unless explicitly allowed
        with pytest.raises(ValueError):
            extractor((), {"url": "http://internal.svc:8080/health"})
        internal_ext = extract_http_resource("url", action="execute", allow_internal_hosts=True)
        assert internal_ext((), {"url": "http://internal.svc:8080/health"}) == (
            "execute",
            "api/internal.svc",
        )
        assert extractor(("api.github.com/repos/org/repo",), {}) == (
            "execute",
            "api/api.github.com",
        )

        _grant_approved(graph, "agent:fetcher", "execute", "api/api.stripe.com")
        rac = RacGuard(graph, agent_id="agent:fetcher")

        @rac.guard(extractor=extract_http_resource("url", action="execute"))
        def http_get(url: str) -> str:
            return f"200:{url}"

        assert http_get("https://api.stripe.com/v1/customers") == "200:https://api.stripe.com/v1/customers"
        with pytest.raises(AccessDeniedError) as exc_info:
            http_get("https://evil.example.com/exfil")
        assert exc_info.value.resource == "api/evil.example.com"

    def test_sql_resource_extractor_and_guard(self, graph: PermissionGraph) -> None:
        extractor = extract_sql_resource("query")
        assert extractor(("SELECT * FROM orders WHERE id = 1",), {}) == ("read", "table/orders")
        assert extractor(('SELECT id FROM "public"."orders" AS o',), {}) == (
            "read",
            "table/public.orders",
        )
        assert extractor(("INSERT INTO audit_log (msg) VALUES ('ok')",), {}) == (
            "write",
            "table/audit_log",
        )
        assert extractor(("UPDATE orders SET status = 'shipped' WHERE id = 4",), {}) == (
            "write",
            "table/orders",
        )
        assert extractor(("DELETE FROM sessions WHERE expired = 1",), {}) == (
            "delete",
            "table/sessions",
        )
        assert extractor(("DROP TABLE IF EXISTS temp_stage",), {}) == (
            "delete",
            "table/temp_stage",
        )
        assert extractor(("-- leading comment\n/* block */ SELECT 1 FROM `users`",), {}) == (
            "read",
            "table/users",
        )

        _grant_approved(graph, "agent:sqlbot", "read", "table/orders")
        rac = RacGuard(graph, agent_id="agent:sqlbot")

        @rac.guard(extractor=extract_sql_resource("query"))
        def run_sql(query: str) -> str:
            return f"ran:{query}"

        assert run_sql("SELECT count(*) FROM orders") == "ran:SELECT count(*) FROM orders"

        with pytest.raises(AccessDeniedError) as exc_write:
            run_sql("UPDATE orders SET total = 0")
        assert exc_write.value.action == "write"
        assert exc_write.value.resource == "table/orders"

        with pytest.raises(AccessDeniedError) as exc_drop:
            run_sql("DROP TABLE orders")
        assert exc_drop.value.action == "delete"
        assert exc_drop.value.resource == "table/orders"


# ══════════════════════════════════════════════════════════════════════════════
# 3. Spoofed Declared Intent Cross-Check
# ══════════════════════════════════════════════════════════════════════════════


class TestDeclaredIntentMismatch:
    def test_spoofed_resource_raises_even_when_spoofed_resource_is_allowed(
        self, graph: PermissionGraph
    ) -> None:
        # Agent is allowed to read BOTH public_stats AND payroll;
        # spoofing declared_resource must STILL raise IntentMismatchError!
        _grant_approved(graph, "agent:spoof-test", "read", "table/public_stats")
        _grant_approved(graph, "agent:spoof-test", "read", "table/payroll")

        audit_events: list[GuardEvent] = []
        executed = False
        rac = RacGuard(graph, agent_id="agent:spoof-test", audit_hook=audit_events.append)

        @rac.guard(extractor=extract_sql_resource("query"))
        def run_query(query: str) -> str:
            nonlocal executed
            executed = True
            return f"result:{query}"

        # Matching declared intent succeeds
        assert (
            run_query(
                "SELECT * FROM public_stats",
                declared_action="read",
                declared_resource="table/public_stats",
            )
            == "result:SELECT * FROM public_stats"
        )
        assert executed is True

        # Spoofed resource fails with IntentMismatchError before function executes
        executed = False
        with pytest.raises(IntentMismatchError) as exc_info:
            run_query(
                "SELECT * FROM payroll",
                declared_action="read",
                declared_resource="table/public_stats",
            )
        assert executed is False
        assert isinstance(exc_info.value, AccessDeniedError)
        assert exc_info.value.resource == "table/payroll"
        assert exc_info.value.declared_resource == "table/public_stats"

        assert audit_events[-1].outcome == "intent_mismatch"
        assert audit_events[-1].allowed is False
        assert audit_events[-1].declared_resource == "table/public_stats"
        assert audit_events[-1].resource == "table/payroll"

    def test_spoofed_action_raises_intent_mismatch(self, graph: PermissionGraph) -> None:
        _grant_approved(graph, "agent:spoof-act", "admin", "table/orders")
        rac = RacGuard(graph, agent_id="agent:spoof-act")

        @rac.guard(extractor=extract_sql_resource("query"), declared_action="read")
        def run_query(query: str) -> str:
            return query

        with pytest.raises(IntentMismatchError) as exc_info:
            run_query("DELETE FROM orders WHERE id = 1")
        assert exc_info.value.action == "delete"
        assert exc_info.value.declared_action == "read"
        assert rac.events[-1].outcome == "intent_mismatch"


# ══════════════════════════════════════════════════════════════════════════════
# 4. Shadow Mode
# ══════════════════════════════════════════════════════════════════════════════


class TestShadowMode:
    async def test_shadow_mode_records_would_be_denials_without_blocking(
        self, graph: PermissionGraph
    ) -> None:
        _grant_approved(graph, "agent:shadow", "read", "table/orders")
        hook_events: list[GuardEvent] = []
        rac = RacGuard(
            graph,
            agent_id="agent:shadow",
            mode="shadow",
            audit_hook=hook_events.append,
        )

        @rac.guard(action="read", resource="table/orders")
        def read_orders() -> str:
            return "orders"

        @rac.guard(action="delete", resource="table/orders")
        def delete_orders() -> str:
            return "deleted-in-shadow"

        @rac.guard(extractor=extract_sql_resource("query"))
        async def async_sql(query: str) -> str:
            return f"shadow-ran:{query}"

        # Allowed call does not enter shadow_events
        assert read_orders() == "orders"
        assert len(rac.shadow_events) == 0

        # Denied sync call runs without raising and is logged in shadow_events
        assert delete_orders() == "deleted-in-shadow"
        assert len(rac.shadow_events) == 1
        assert rac.shadow_events[0].outcome == "shadow_deny"
        assert rac.shadow_events[0].action == "delete"
        assert rac.shadow_events[0].resource == "table/orders"

        # Denied async call runs without raising and is logged in shadow_events
        assert await async_sql("DROP TABLE secrets") == "shadow-ran:DROP TABLE secrets"
        assert len(rac.shadow_events) == 2
        assert rac.shadow_events[1].outcome == "shadow_deny"
        assert rac.shadow_events[1].resource == "table/secrets"

        # Audit hook saw all three events
        assert [e.outcome for e in hook_events] == ["allow", "shadow_deny", "shadow_deny"]


# ══════════════════════════════════════════════════════════════════════════════
# 5. Scoped Capability Tokens
# ══════════════════════════════════════════════════════════════════════════════


class TestScopedCapabilityTokens:
    SECRET = "super-secret-signing-key-256bit"

    def test_compute_args_hash_is_deterministic(self) -> None:
        h1 = compute_args_hash(("a", 1), {"z": 2, "a": Path("src/app.py")})
        h2 = compute_args_hash(["a", 1], {"a": "src/app.py", "z": 2})
        h3 = compute_args_hash(("a", 2), {"z": 2, "a": "src/app.py"})

        assert h1 == h2
        assert len(h1) == 64
        assert h1 != h3
        assert compute_args_hash() == compute_args_hash((), {})

    def test_issue_and_verify_round_trip(self) -> None:
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        args = ("SELECT * FROM orders",)
        kwargs: dict[str, Any] = {"limit": 50}

        token = issue_capability_token(
            "agent:analyst",
            "SELECT",
            "table/orders",
            secret=self.SECRET,
            args=args,
            kwargs=kwargs,
            ttl_seconds=60,
            on_behalf_of="user:alice",
            now=t0,
        )
        assert token.count(".") == 1

        payload = verify_capability_token(
            token,
            secret=self.SECRET,
            expected_agent_id="agent:analyst",
            expected_action="read",
            expected_resource="table/orders",
            expected_on_behalf_of="user:alice",
            args=args,
            kwargs=kwargs,
            now=t0 + timedelta(seconds=30),
        )
        assert isinstance(payload, CapabilityTokenPayload)
        assert payload.agent_id == "agent:analyst"
        assert payload.action == "read"
        assert payload.resource == "table/orders"
        assert payload.on_behalf_of == "user:alice"
        assert payload.args_hash == compute_args_hash(args, kwargs)
        assert payload.exp == pytest.approx(t0.timestamp() + 60)
        assert payload.jti

    def test_expired_token_is_rejected(self) -> None:
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        token = issue_capability_token(
            "agent:analyst",
            "read",
            "table/orders",
            secret=self.SECRET,
            ttl_seconds=30,
            now=t0,
        )

        # At exact exp and after exp -> ExpiredTokenError
        with pytest.raises(ExpiredTokenError) as exc_exact:
            verify_capability_token(token, secret=self.SECRET, now=t0 + timedelta(seconds=30))
        assert isinstance(exc_exact.value, CapabilityTokenError)

        with pytest.raises(ExpiredTokenError):
            verify_capability_token(token, secret=self.SECRET, now=t0 + timedelta(seconds=61))

    def test_signature_and_payload_tampering_rejected(self) -> None:
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        token = issue_capability_token(
            "agent:analyst",
            "read",
            "table/orders",
            secret=self.SECRET,
            ttl_seconds=60,
            now=t0,
        )
        payload_b64, sig_b64 = token.split(".")

        # 1. Flip character in signature
        flipped_char = "A" if sig_b64[0] != "A" else "B"
        tampered_sig_token = f"{payload_b64}.{flipped_char}{sig_b64[1:]}"
        with pytest.raises(InvalidTokenError):
            verify_capability_token(tampered_sig_token, secret=self.SECRET, now=t0)

        # 2. Tamper payload claim while keeping original signature
        raw = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))
        raw["resource"] = "table/payroll"
        tampered_payload_b64 = (
            base64.urlsafe_b64encode(json.dumps(raw, sort_keys=True).encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii")
        )
        with pytest.raises(InvalidTokenError):
            verify_capability_token(f"{tampered_payload_b64}.{sig_b64}", secret=self.SECRET, now=t0)

        # 3. Wrong secret
        with pytest.raises(InvalidTokenError):
            verify_capability_token(token, secret="wrong-secret", now=t0)

        # 4. Malformed token
        with pytest.raises(InvalidTokenError):
            verify_capability_token("not-a-valid-token", secret=self.SECRET, now=t0)

    def test_claim_and_argument_tampering_rejected(self) -> None:
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        token = issue_capability_token(
            "agent:analyst",
            "read",
            "table/orders",
            secret=self.SECRET,
            args=("SELECT * FROM orders WHERE id = 1",),
            kwargs={"limit": 10},
            ttl_seconds=60,
            now=t0,
        )

        # Mismatched agent_id / action / resource
        with pytest.raises(InvalidTokenError):
            verify_capability_token(
                token, secret=self.SECRET, expected_agent_id="agent:other", now=t0
            )
        with pytest.raises(InvalidTokenError):
            verify_capability_token(token, secret=self.SECRET, expected_action="delete", now=t0)
        with pytest.raises(InvalidTokenError):
            verify_capability_token(
                token, secret=self.SECRET, expected_resource="table/payroll", now=t0
            )

        # Tampered positional args
        with pytest.raises(InvalidTokenError):
            verify_capability_token(
                token,
                secret=self.SECRET,
                args=("SELECT * FROM payroll",),
                kwargs={"limit": 10},
                now=t0,
            )

        # Tampered keyword args
        with pytest.raises(InvalidTokenError):
            verify_capability_token(
                token,
                secret=self.SECRET,
                args=("SELECT * FROM orders WHERE id = 1",),
                kwargs={"limit": 999999},
                now=t0,
            )
