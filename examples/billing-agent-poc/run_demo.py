#!/usr/bin/env python3
"""Agent RAC — Interactive 6-Act Proof-of-Concept (POC) Demo.

Demonstrates the complete Agent RAC lifecycle locally with zero external API keys:
  Act 1: Zero-to-policy discovery (`rac scan`) + Lethal Trifecta risk report
  Act 2: Default-deny runtime enforcement (`@rac.guard`) before human approval
  Act 3: Human approval with a 1-hour TTL → immediate tool execution
  Act 4: Non-bypassable SPARQL safety invariants (Self-Escalation & Lethal Trifecta)
  Act 5: Prompt-injection / intent-spoofing detection + Scoped Capability Tokens
  Act 6: Revocation & time-travel compliance forensics (`can_act(..., at=...)`)

Usage:
  python examples/billing-agent-poc/run_demo.py          # Interactive presenter mode
  python examples/billing-agent-poc/run_demo.py --auto   # Run all 6 acts without pausing
"""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from agent_app.tools import create_sample_db

from agent_rac import (
    AccessDeniedError,
    IntentMismatchError,
    InvalidTokenError,
    PermissionGraph,
    PermissionInvariantViolation,
    RacGuard,
    extract_sql_resource,
    issue_capability_token,
    verify_capability_token,
)
from agent_rac.scanner import scan_directory

POC_DIR = Path(__file__).resolve().parent
AGENT_APP_DIR = POC_DIR / "agent_app"
OUTPUT_DIR = POC_DIR / ".demo-output"
STORE_DIR = OUTPUT_DIR / "demo-store"
YAML_OUT = OUTPUT_DIR / "rac.yaml"
REPORT_OUT = OUTPUT_DIR / "rac-risk-report.md"

AGENT_ID = "billing-bot"
HUMAN_APPROVER = "human:alice"
SIGNING_SECRET = "poc-demo-hmac-secret-do-not-use-in-prod"


# ── Minimal ANSI formatting helpers ────────────────────────────────────────

USE_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def banner(title: str) -> None:
    line = "=" * 74
    print(f"\n{_c('1;36', line)}")
    print(_c("1;36", f"  {title}"))
    print(_c("1;36", line))


def ok(msg: str) -> None:
    print(f"  {_c('1;32', '[ALLOW / PASS]')} {msg}")


def blocked(msg: str) -> None:
    print(f"  {_c('1;31', '[BLOCKED]     ')} {msg}")


def info(msg: str) -> None:
    print(f"  {_c('33', '[INFO]        ')} {msg}")


def pause(auto: bool) -> None:
    if not auto:
        input(_c("2", "\n  Press Enter to continue to the next act... "))


# ── Demo runner ────────────────────────────────────────────────────────────


def run_demo(*, auto: bool = False) -> None:
    # Start from a clean output directory so every demo run is repeatable.
    if OUTPUT_DIR.exists():
        shutil.rmtree(OUTPUT_DIR)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print(_c("1;35", "\n  AGENT RAC — LIVE PROOF-OF-CONCEPT (Acme Billing Support Agent)"))
    print(f"  Sample repo: {AGENT_APP_DIR}")
    print(f"  Graph store: {STORE_DIR}")

    graph = PermissionGraph(store_path=STORE_DIR)
    db = create_sample_db()

    # Guarded SQL tool: derives (action, resource) directly from the SQL string.
    rac = RacGuard(graph, agent_id=AGENT_ID, mode="enforce")

    @rac.guard(extractor=extract_sql_resource())
    def run_sql_query(query: str) -> list[dict[str, Any]]:
        rows = db.execute(query).fetchall()
        return [dict(row) for row in rows]

    # ── ACT 1: Zero-to-Policy Discovery ────────────────────────────────────
    banner("ACT 1: Zero-to-Policy Discovery (rac scan)")
    info(f"Scanning {AGENT_APP_DIR.name}/ across Python AST, SQL, MCP configs, and .env...")

    report = scan_directory(
        AGENT_APP_DIR,
        agent_id=AGENT_ID,
        graph=graph,
        yaml_out=YAML_OUT,
        report_out=REPORT_OUT,
    )

    info(
        f"Discovered {len(report.findings)} capabilities | "
        f"Staged {len(report.staged_grants)} grants as status='proposed'"
    )
    if report.lethal_trifecta_detected:
        blocked(
            "LETHAL TRIFECTA FLAGGED: billing-bot touches secrets AND external HTTP egress!"
        )

    print("\n  Top discovered findings:")
    for finding in report.findings[:8]:
        print(
            f"    - [{finding.risk_level.value.upper():8s}] "
            f"{finding.action:7s} {finding.resource:26s} ({finding.evidence})"
        )
    info(f"Generated Policy-as-Code YAML: {YAML_OUT.relative_to(POC_DIR)}")
    info(f"Generated Risk Report:         {REPORT_OUT.relative_to(POC_DIR)}")
    pause(auto)

    # ── ACT 2: Default-Deny Runtime Enforcement ────────────────────────────
    banner("ACT 2: Default-Deny Enforcement (@rac.guard)")
    info("17 grants are staged as 'proposed', but ZERO have been approved by a human.")
    info("Attempting: run_sql_query('SELECT id, customer, total_usd FROM orders')")

    try:
        run_sql_query("SELECT id, customer, total_usd FROM orders")
        raise RuntimeError("Expected AccessDeniedError before approval!")
    except AccessDeniedError as exc:
        blocked(f"AccessDeniedError: {exc}")

    pause(auto)

    # ── ACT 3: Human Approval with 1-Hour TTL ──────────────────────────────
    banner("ACT 3: Human Approval with 1-Hour JIT TTL")
    proposals = graph.list_grants(status="proposed", subject=f"agent:{AGENT_ID}")
    read_orders_proposal = next(
        g for g in proposals if g.action == "read" and g.resource == "table/orders"
    )

    approved_orders = graph.approve_grant(
        read_orders_proposal.grant_id,
        approver_id=HUMAN_APPROVER,
        ttl_seconds=3600,
        execution_mode="standing",
    )
    ok(
        f"{HUMAN_APPROVER} approved {approved_orders.action} {approved_orders.resource} "
        f"(grant={approved_orders.grant_id[:8]}..., expires={approved_orders.effective_until})"
    )

    # Capture a timestamp right after approval for Act 6 time-travel forensics.
    time.sleep(0.05)
    t_during_grant = datetime.now(UTC)

    rows = run_sql_query("SELECT id, customer, total_usd, status FROM orders")
    ok(f"run_sql_query succeeded! Returned {len(rows)} orders:")
    for row in rows:
        print(f"    - {row['id']}: {row['customer']} (${row['total_usd']:.2f}, {row['status']})")
    pause(auto)

    # ── ACT 4: Non-Bypassable SPARQL Safety Invariants ─────────────────────
    banner("ACT 4: Non-Bypassable SPARQL Safety Invariants")

    # 4a. Agent tries to approve its own grant -> blocked by no-self-escalation
    info("4a) Self-escalation test: billing-bot tries to approve its own refund write grant...")
    write_refunds = next(
        g for g in proposals if g.action == "write" and g.resource == "table/refunds"
    )
    try:
        graph.approve_grant(write_refunds.grant_id, approver_id=f"agent:{AGENT_ID}", execution_mode="standing")
        raise RuntimeError("Expected self-escalation to be blocked!")
    except (PermissionInvariantViolation, ValueError) as exc:
        blocked(f"Invariant blocked self-approval: {exc}")

    # 4b. Lethal Trifecta: secret read + external HTTP/API egress -> atomic rollback
    print()
    info(
        "4b) Lethal Trifecta test: human approves read on secret/STRIPE_API_KEY, "
        "then tries to ALSO approve write on api/* (external egress)..."
    )
    secret_proposal = next(
        g for g in proposals if g.resource == "secret/STRIPE_API_KEY"
    )
    api_proposal = next(g for g in proposals if g.resource == "api/*")

    approved_secret = graph.approve_grant(
        secret_proposal.grant_id,
        approver_id=HUMAN_APPROVER,
        ttl_seconds=900,
        execution_mode="standing",
    )
    ok(f"Approved read on {approved_secret.resource} (safe on its own, 15m TTL)")

    try:
        graph.approve_grant(api_proposal.grant_id, approver_id=HUMAN_APPROVER, execution_mode="standing")
        raise RuntimeError("Expected Lethal Trifecta invariant to block approval!")
    except PermissionInvariantViolation as exc:
        blocked(f"SPARQL Invariant rolled back approval: {exc}")

    info(
        f"Verified rollback: can_act(write, api/*) == "
        f"{graph.can_act(AGENT_ID, 'write', 'api/*')}"
    )
    pause(auto)

    # ── ACT 5: Prompt Injection / Intent Spoofing & Capability Tokens ──────
    banner("ACT 5: Prompt Injection Defense & Scoped Capability Tokens")

    # 5a. Intent mismatch
    info(
        "5a) Prompt injection simulation: agent claims declared_action='read' on "
        "'table/orders', but passes SQL 'DROP TABLE orders'..."
    )
    try:
        run_sql_query(
            "DROP TABLE orders",
            declared_action="read",
            declared_resource="table/orders",
        )
        raise RuntimeError("Expected IntentMismatchError!")
    except IntentMismatchError as exc:
        blocked(f"IntentMismatchError caught deterministically: {exc}")

    # 5b. Scoped Capability Token
    print()
    info("5b) Issuing a 60s HMAC-SHA256 Scoped Capability Token bound to exact SQL args...")
    safe_sql = "SELECT id, total_usd FROM orders LIMIT 2"
    token = issue_capability_token(
        agent_id=AGENT_ID,
        action="read",
        resource="table/orders",
        args=(safe_sql,),
        secret=SIGNING_SECRET,
        ttl_seconds=60,
    )
    payload = verify_capability_token(
        token,
        secret=SIGNING_SECRET,
        expected_agent_id=AGENT_ID,
        expected_action="read",
        expected_resource="table/orders",
        args=(safe_sql,),
    )
    ok(f"Token verified for exact args (jti={payload.jti[:12]}..., ttl=60s)")

    info("Tampering test: replaying the same token with 'SELECT * FROM customers'...")
    try:
        verify_capability_token(
            token,
            secret=SIGNING_SECRET,
            expected_agent_id=AGENT_ID,
            expected_action="read",
            expected_resource="table/orders",
            args=("SELECT * FROM customers",),
        )
        raise RuntimeError("Expected InvalidTokenError on tampered args!")
    except InvalidTokenError as exc:
        blocked(f"InvalidTokenError: {exc}")
    pause(auto)

    # ── ACT 6: Emergency Revocation & Time-Travel Forensics ────────────────
    banner("ACT 6: Revocation & Time-Travel Compliance Forensics")
    time.sleep(0.05)
    revoked = graph.revoke_grant(
        approved_orders.grant_id,
        revoker_id="human:secops",
        reason="POC incident containment drill",
    )
    t_after_revoke = datetime.now(UTC) + timedelta(milliseconds=10)
    ok(f"human:secops revoked {revoked.action} {revoked.resource} (append-only, never deleted)")

    allowed_then = graph.can_act(AGENT_ID, "read", "table/orders", at=t_during_grant)
    allowed_now = graph.can_act(AGENT_ID, "read", "table/orders", at=t_after_revoke)
    info(f"Time-travel check at {t_during_grant.isoformat()}: can_act = {allowed_then}")
    info(f"Time-travel check at {t_after_revoke.isoformat()}: can_act = {allowed_now}")

    assert allowed_then is True
    assert allowed_now is False

    # ── Wrap-up & Local UI launch instructions ─────────────────────────────
    banner("DEMO COMPLETE — READY FOR LOCAL UI WALKTHROUGH")
    print(
        f"""
  The Oxigraph store at {STORE_DIR.relative_to(POC_DIR.parent.parent)} is now populated with:
    • Pending proposals from `rac scan` (ready to approve/reject in the UI)
    • An active 15m TTL grant (`read secret/STRIPE_API_KEY`)
    • A revoked grant with full immutable audit history (`read table/orders`)

  To launch the embedded Local UI live on this exact store:

    rac ui \\
      --store {STORE_DIR.relative_to(POC_DIR.parent.parent)} \\
      --scan-root examples/billing-agent-poc/agent_app \\
      --approver human:alice

    # Open http://127.0.0.1:8787 and paste the session unlock token from your terminal.
"""
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Agent RAC 6-Act POC demo.")
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Run all 6 acts continuously without waiting for Enter.",
    )
    args = parser.parse_args()
    run_demo(auto=args.auto)


if __name__ == "__main__":
    main()
