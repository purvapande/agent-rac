# Getting Started with Agent RAC

This guide walks you through installing **Agent RAC**, setting up your first permission graph, onboarding an AI agent with least-privilege policies, and enforcing permissions in Python and MCP servers.

---

## 1. Choosing Your Setup Mode

Agent RAC supports two storage backends — you can start locally with zero infrastructure and scale to a shared Oxigraph server later without changing application code:

| Mode | Best For | How to Configure |
| --- | --- | --- |
| **Embedded Oxigraph** | Local dev, unit tests, single-process agents, CLI workflows | Pass `store_path=Path("./perm-store")` or set `OXIGRAPH_STORE_PATH=./perm-store` |
| **Remote Oxigraph HTTP** | Production, multi-replica API + agents + Admin Dashboard | Run `ghcr.io/oxigraph/oxigraph` and set `PERMISSION_STORE_URL=http://oxigraph:7878` |

---

## 2. Installation

### Option A: Install the Python package directly from GitHub

```bash
# Core library + CLI (`rac`) + MCP Policy Proxy
pip install "git+https://github.com/purvapande/agent-rac.git"

# With FastAPI Admin API (`rac serve`)
pip install "agent-rac[api] @ git+https://github.com/purvapande/agent-rac.git"
```

### Option B: Clone & install in editable mode

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,api]"
```

Confirm the CLI is available:

```bash
rac --help
```

### Option C: Full Stack with Docker Compose

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
docker compose up --build
```

Services started:
- **Oxigraph SPARQL Store:** `http://localhost:7878`
- **FastAPI Admin API:** `http://localhost:8000` (Swagger UI at `/docs`)
- **Next.js Admin Dashboard:** `http://localhost:3002`

---

## 3. Tutorial: Protect a Python AI Agent End-to-End

### Step 1 — Propose & Approve Permissions

Every permission starts as a `proposed` Grant Node. Proposed grants **never** evaluate to `True` until a human approves them:

```python
from pathlib import Path
from agent_rac import PermissionGraph, RiskLevel

graph = PermissionGraph(store_path=Path("./my-rac-store"))

# 1. Stage a proposal (e.g., from a scanner, CI pipeline, or developer)
proposal = graph.propose_grant(
    subject="support-agent",
    action="read",
    resource="table/tickets",
    proposed_by="onboarding-cli",
    risk_level=RiskLevel.MEDIUM,
    evidence="src/tools/tickets.py:18",
    reasoning="Needs to look up open support tickets for customers",
)

# Before approval: always False
assert graph.can_act("support-agent", "read", "table/tickets") is False

# 2. Human approves (indefinite or with a TTL in seconds)
approved = graph.approve_grant(
    proposal.grant_id,
    approver_id="human:alice",
    ttl_seconds=3600,  # expires automatically in 1 hour
)

assert graph.can_act("support-agent", "read", "table/tickets") is True
assert graph.can_act("support-agent", "delete", "table/tickets") is False
```

> **Separation of Duties:** `approver_id` must be a non-empty human ID (never `agent:*`) and must differ from `proposed_by` when the built-in `separation-of-duties` invariant is active.

### Step 2 — Enforce with `@rac.guard`

Decorate your agent's tool functions so every call is checked against Oxigraph at runtime:

```python
from agent_rac import (
    AccessDeniedError,
    IntentMismatchError,
    RacGuard,
    extract_file_resource,
    extract_http_resource,
    extract_sql_resource,
)

rac = RacGuard(graph, agent_id="support-agent", mode="enforce")

@rac.guard(extractor=extract_sql_resource(arg_name="query"))
def query_db(query: str) -> list[dict]:
    # Only executes if support-agent holds active permission for the derived (action, table)
    ...

@rac.guard(extractor=extract_file_resource(arg_name="path", action="read"))
def read_doc(path: str) -> str:
    ...

@rac.guard(extractor=extract_http_resource(arg_name="url", action="execute"))
async def fetch_api(url: str) -> dict:
    # Works identically for async functions!
    ...
```

**Gradual rollout with Shadow Mode:** Set `mode="shadow"` to record `rac.shadow_events` without blocking calls while tuning policies.

**Preventing intent spoofing:** If your agent framework passes declared intent alongside arguments, pass `declared_action` and `declared_resource` kwargs — if the agent claims `table/public_faq` while passing `SELECT * FROM secrets`, `@rac.guard` raises `IntentMismatchError`.

### Step 3 — Delegated User Access (`on_behalf_of`)

When an agent acts on behalf of a signed-in user, pass `on_behalf_of` so access requires **both** the agent's grant and the user's grant (least-privilege intersection):

```python
allowed = graph.can_act(
    "support-agent",
    "read",
    "table/tickets",
    on_behalf_of="user:bob",
)
```

### Step 4 — Narrow or Revoke Grants Without Losing History

```python
# Narrow an existing grant (closes old grant and creates a linked successor)
narrowed = graph.edit_and_supersede_grant(
    approved.grant_id,
    approver_id="human:bob",
    action="read",
    resource="table/tickets_public",
    reasoning="Scoped down to public ticket view",
)

# Inspect the full immutable lineage
chain = graph.get_supersedes_chain(narrowed.grant_id)

# Revoke a grant (sets effectiveUntil = now; historical triples remain intact)
graph.revoke_grant(narrowed.grant_id, revoker_id="human:bob", reason="Agent retired")
```

---

## 4. Tutorial: Protect an Existing MCP Server (Zero Code Changes)

1. **Discover or stage permissions** by running `rac mcp-proxy` in shadow + auto-propose mode:
   ```bash
   rac mcp-proxy \
     --agent coding-bot \
     --server github \
     --store ./my-rac-store \
     --mode shadow \
     --auto-propose \
     -- npx -y @modelcontextprotocol/server-github
   ```
2. **Review & approve** the staged proposals in the Admin Dashboard (`http://localhost:3002` → **Approval Queue**).
3. **Switch to `--mode enforce`**:
   - `tools/list` automatically hides unapproved tools from the LLM.
   - `tools/call` and `resources/read` deterministically block unauthorized calls with JSON-RPC error `-32003`.

---

## 5. Tutorial: GitOps Policy-as-Code (`rac.yaml`)

Define policies declaratively in `rac.yaml`:

```yaml
version: "0.2"
namespace: urn:agent-rac
auto_escalate: true
default_escalation_chain:
  - level: 1
    owners: ["user:alice", "user:bob"]
    sla_minutes: 15
  - level: 2
    owners: ["team:sec-oncall"]
    sla_minutes: 30
  - level: 3
    owners: ["user:vp-eng"]
invariants:
  no-self-escalation: true
  no-audit-tampering: true
  no-lethal-trifecta: true
  separation-of-duties: true
grants:
  - subject: agent:billing-bot
    action: read
    resource: table/orders
    risk_level: medium
    reasoning: "Reads order totals for invoice reconciliation"
  - subject: agent:billing-bot
    action: execute
    resource: mcp/stripe/list_invoices
    risk_level: high
    reasoning: "Lists Stripe invoices via MCP"
```

Sync with Oxigraph via the CLI:

```bash
# Import into Oxigraph as status="proposed" (never auto-approves)
rac import rac.yaml --proposed-by github-actions --store ./my-rac-store

# Export live state back to YAML
rac export --out rac-exported.yaml --store ./my-rac-store
```

---

## 6. Customizing for Your Enterprise

### Register Custom Resource Categories & Action Aliases

```python
from agent_rac import ActionTier, SensitivityLevel, register_action_alias, register_category

register_category(
    "warehouse",
    aliases=("snowflake", "bigquery"),
    default_sensitivity=SensitivityLevel.CONFIDENTIAL,
    description="Enterprise cloud data warehouses",
)
register_action_alias("deploy", ActionTier.EXECUTE)
```

### Register Custom SPARQL Safety Invariants

```python
from agent_rac import INVARIANTS

# Any SPARQL ASK query returning True triggers PermissionInvariantViolation + atomic rollback
INVARIANTS.register(
    "no-prod-delete",
    """
    ASK WHERE {
      GRAPH <urn:agent-rac/permissions> {
        ?g <urn:agent-rac/grant/prop/approvedAt> ?t ;
           <urn:agent-rac/grant/prop/action> "delete" ;
           <urn:agent-rac/grant/prop/resource> ?res .
        FILTER NOT EXISTS { ?g <urn:agent-rac/grant/prop/revokedAt> ?r }
        FILTER(CONTAINS(?res, "prod_"))
      }
    }
    """,
    description="Block delete grants on any prod_* resource",
)
```

### Named Owners & Multi-Level Escalation Chains

Attach multiple human/team owners per level, turn auto-escalation on or off, or escalate manually with a comment:

```python
from agent_rac import EscalationLevel, PermissionGraph

graph = PermissionGraph(store_path="./my-rac-store")

proposal = graph.propose_grant(
    "agent:billing-bot",
    "write",
    "table/refunds",
    proposed_by="scanner",
    auto_escalate=True,
    escalation_chain=[
        EscalationLevel(level=1, owners=["user:alice", "user:bob"], sla_minutes=15),
        EscalationLevel(level=2, owners=["team:sec-oncall"], sla_minutes=30),
        EscalationLevel(level=3, owners=["user:vp-eng"]),
    ],
)

# Manual escalation with a comment (also available in Dashboard & POST /grants/{id}/escalate)
graph.escalate_grant(
    proposal.grant_id,
    "user:alice",
    comment="Refund exceeds $5k — needs security sign-off",
)

# Toggle auto-escalation off (manual escalation only)
graph.update_grant_escalation(proposal.grant_id, auto_escalate=False)
```

### Zero-Code Telemetry & SIEM Streaming

Enable automatic audit streaming for `rac serve` and `rac mcp-proxy` with environment variables (no custom Python glue needed):

```bash
AGENT_RAC_AUDIT_JSONL_PATH=./rac-audit.jsonl \
AGENT_RAC_SIEM_WEBHOOK_URL=https://siem.example.com/ingest \
AGENT_RAC_SIEM_BEARER_TOKEN="$SIEM_TOKEN" \
AGENT_RAC_OTEL_ENABLED=true \
rac serve --port 8000
```

### Production Authentication (JWT Bearer Auth)

By default, `create_app()` accepts `X-User-ID` for local development. In production, configure `JwtBearerAuthAdapter`:

```python
from agent_rac.api.app import create_app
from agent_rac.api.auth import JwtBearerAuthAdapter

app = create_app(
    auth_adapter=JwtBearerAuthAdapter(
        secret="your-hs256-jwt-secret",
        issuer="https://auth.example.com",
        audience="agent-rac-admin",
    )
)
```
