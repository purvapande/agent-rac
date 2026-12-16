# Agent RAC — 5-Minute Billing Agent POC

A self-contained, zero-API-key Proof of Concept demonstrating **Agent RAC** on a realistic sample AI agent (**Acme Billing Support Agent**, `billing-bot`).

Use this to test Agent RAC locally or run a live 5-minute walkthrough.

## What's Inside

- [`agent_app/tools.py`](agent_app/tools.py) — Sample Python agent tools touching SQL tables (`orders`, `refunds`, `customers`), local invoice files, `.env` secrets (`STRIPE_API_KEY`), and an external HTTP webhook.
- [`agent_app/mcp_config.json`](agent_app/mcp_config.json) — Sample MCP server configuration (`postgres-billing` and `stripe`).
- [`agent_app/.env.example`](agent_app/.env.example) — Sample secret declarations.
- [`run_demo.py`](run_demo.py) — Interactive 6-act walkthrough covering:
  1. **Zero-to-Policy Discovery (`rac scan`)** — Discovers capabilities across Python AST, SQL, MCP, and `.env`, generates `rac.yaml` + `rac-risk-report.md`, and flags a **Lethal Trifecta**.
  2. **Default-Deny Enforcement (`@rac.guard`)** — Proves `proposed` grants cannot execute until a human approves them.
  3. **Human JIT Approval (1h TTL)** — Approves `read table/orders` and runs a real SQLite query.
  4. **SPARQL Safety Invariants** — Blocks both agent self-escalation and the **Lethal Trifecta** (`secret/STRIPE_API_KEY` + external `api/*` egress) with atomic rollback.
  5. **Runtime Argument Verification & Scoped Capability Tokens** — Catches mismatched SQL intent (`DROP TABLE orders` disguised as `read`) with `IntentMismatchError` and verifies argument-bound HMAC-SHA256 tokens.
  6. **Revocation & Time-Travel Forensics** — Revokes access and proves point-in-time `can_act(..., at=...)` compliance replay.

---

## Quickstart (2 Minutes)

From the repository root:

```bash
# 1. Install agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# 2. Run the interactive POC (pauses between each act)
python examples/billing-agent-poc/run_demo.py

# Or run all 6 acts non-interactively
python examples/billing-agent-poc/run_demo.py --auto
```

Generated artifacts (`demo-store/`, `rac.yaml`, and `rac-risk-report.md`) are written to `examples/billing-agent-poc/.demo-output/` (gitignored).

---

## Bonus: Live Local UI Walkthrough (`rac ui`)

`run_demo.py` leaves `.demo-output/demo-store` populated with pending proposals, an active TTL grant, and a revoked grant history. Launch the embedded Local UI on top of it:

```bash
rac ui \
  --store examples/billing-agent-poc/.demo-output/demo-store \
  --scan-root examples/billing-agent-poc/agent_app \
  --approver human:alice
```

Open **`http://127.0.0.1:8787`** and paste the session unlock token printed in your terminal to explore:
- **Approval Queue:** Approve (with `15m` / `1h` / `24h` TTL) or Reject pending `billing-bot` proposals, and watch the Lethal Trifecta invariant block unsafe combinations live.
- **Agents (`By Agent` | `By Resource`):** Open **`Review Permissions`** on `billing-bot` to inspect and update permissions (including `Auto` ↔ `Review` execution mode) in the 5-step permission editor.
- **Activity & History:** Inspect per-agent decisions, trace coverage, and **History & Time-Travel** to test `billing-bot` access at historical timestamps.

---

## Trying the CLI Directly on This Sample Repo

```bash
# Scan the sample agent directly via CLI
rac scan examples/billing-agent-poc/agent_app \
  --agent billing-bot \
  --store examples/billing-agent-poc/.demo-output/demo-store

# Check access (exits 0=ALLOW, 1=DENY)
rac check --agent billing-bot --action read --resource secret/STRIPE_API_KEY \
  --store examples/billing-agent-poc/.demo-output/demo-store

# Inspect full temporal grant history
rac history --subject agent:billing-bot \
  --store examples/billing-agent-poc/.demo-output/demo-store
```
