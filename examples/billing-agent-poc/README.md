# Agent RAC — 5-Minute Billing Agent POC

A self-contained, zero-API-key Proof of Concept demonstrating **Agent RAC** on a realistic sample AI agent (**Acme Billing Support Agent**, `billing-bot`).

Use this to test Agent RAC locally or run a live 5-minute demo for engineering leaders, security reviewers, or developers.

## What's Inside

- [`agent_app/tools.py`](agent_app/tools.py) — Sample Python agent tools touching SQL tables (`orders`, `refunds`, `customers`), local invoice files, `.env` secrets (`STRIPE_API_KEY`), and an external HTTP webhook.
- [`agent_app/mcp_config.json`](agent_app/mcp_config.json) — Sample MCP server configuration (`postgres-billing` and `stripe`).
- [`agent_app/.env.example`](agent_app/.env.example) — Sample secret declarations.
- [`run_demo.py`](run_demo.py) — Interactive 6-act live walkthrough covering:
  1. **Zero-to-Policy Discovery (`rac scan`)** — Discovers 17 capabilities across Python AST, SQL, MCP, and `.env`, generates `rac.yaml` + `rac-risk-report.md`, and flags a **Lethal Trifecta**.
  2. **Default-Deny Enforcement (`@rac.guard`)** — Proves `proposed` grants cannot execute until a human approves them.
  3. **Human JIT Approval (1h TTL)** — Approves `read table/orders` and runs a real SQLite query.
  4. **Non-Bypassable SPARQL Safety Invariants** — Blocks both agent self-escalation and the **Lethal Trifecta** (`secret/STRIPE_API_KEY` + external `api/*` egress) with atomic rollback.
  5. **Prompt Injection Defense & Scoped Capability Tokens** — Catches SQL intent spoofing (`DROP TABLE orders` disguised as `read`) with `IntentMismatchError` and verifies argument-bound HMAC-SHA256 tokens.
  6. **Revocation & Time-Travel Forensics** — Revokes access and proves point-in-time `can_act(..., at=...)` compliance replay.

---

## Quickstart (2 Minutes)

From the repository root:

```bash
# 1. Install agent-rac (with Admin API support)
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[api]"

# 2. Run the interactive POC (pauses between each act for live presenting)
python examples/billing-agent-poc/run_demo.py

# Or run all 6 acts non-interactively
python examples/billing-agent-poc/run_demo.py --auto
```

Generated artifacts (`demo-store/`, `rac.yaml`, and `rac-risk-report.md`) are written to `examples/billing-agent-poc/.demo-output/` (gitignored).

---

## Bonus: Live Admin Dashboard Walkthrough

`run_demo.py` leaves `.demo-output/demo-store` populated with pending proposals, an active TTL grant, and a revoked grant history. Launch the full UI on top of it:

```bash
# Terminal 1: Start the FastAPI Admin API on the demo store
AGENT_RAC_DEFAULT_CALLER_ID=human:alice \
  OXIGRAPH_STORE_PATH=examples/billing-agent-poc/.demo-output/demo-store \
  rac serve --port 8000

# Terminal 2: Start the Next.js Admin Dashboard
cd dashboard
npm ci
npm run dev
```

Open **`http://localhost:3002`** to walk through:
- **Approval Queue:** Approve, Edit & Approve (with `15m` / `1h` / `24h` TTL), or Reject pending `billing-bot` proposals.
- **History & Lineage:** Inspect the append-only audit trail and revocation record for `read table/orders`.
- **Time-Travel Simulator:** Test `billing-bot` access at historical timestamps.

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
