# Getting Started with Agent RAC (Open Source)

This guide walks you through installing **Agent RAC**, discovering an agent's permission boundary, launching the embedded Local UI (`rac ui`), enabling **Ed25519 cryptographically signed approvals**, and enforcing permissions at runtime with `@rac.guard` and `rac mcp-proxy`.

---

## 1. Installation

Requires **Python 3.12+**.

```bash
pip install agent-rac
```

Or install from source for local development:

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Verify the CLI:

```bash
rac --help
```

---

## 2. Quickstart: Embedded Local UI (`rac ui`)

Launch the zero-dependency local console (no Node.js or Docker required):

```bash
rac ui --store ./perm-store --scan-root ./my_agent_repo --approver human:alice
```

1. Copy the **session unlock token** printed in your terminal and paste it into the unlock modal at `http://127.0.0.1:8787`.
2. Click **Load Sample Agent**, or **+ Onboard Agent** for the five-step wizard:
   - **Agent:** an ID (lowercase, e.g. `billing-bot`), a display name, purpose, owner, and how its tools run (MCP servers, Python framework tools, or both). These are saved as the agent's profile.
   - **MCP Connectors:** the servers found in Claude Desktop, Claude Code, Cursor, VS Code and Windsurf config files and in `.mcp.json` files in the workspace. **Connect** starts the server (or calls the HTTP endpoint) and lists its real tools; pick each tool and how it may be used (read, execute, write, delete). The server's read-only and destructive hints set the defaults, but they are only hints. The old fixed tool catalog is still there as "templates".
   - **Files & Folders:** browse the `--scan-root` folder and set no access, read, write or delete per file or folder. **Preview** shows the grants and lists sensitive files (`.env`, keys, unknown types) that a folder grant will not reach.
   - **Codebases:** pick local checkouts to parse. The scan lists each tool (LangChain, CrewAI, OpenAI Agents, PydanticAI, ADK, FastMCP, MCP TypeScript, Vercel AI SDK, Go MCP, Spring AI, LangChain4j, Rust rmcp, C# MCP), whether a guard is visible, and what the tool touches. Only tools and the resources they use can be granted. Python is parsed out of the box; for the other languages install `pip install "agent-rac[polyglot]"`.
   - **Review & Connect:** every request grouped by source, with the toxic-combination warning; filing sends them to the Approval Queue. You then get the MCP config with each server wrapped in `rac mcp-proxy --mode shadow`, and the Python `guard_tools` snippet.

   File grants are named relative to the workspace root. Run the agent and `rac mcp-proxy` with `AGENT_RAC_WORKSPACE_ROOT` set to that folder (the snippets include it), otherwise paths fall back to the current directory and may not match.
3. Open the **Approval Queue** tab to approve proposals with a TTL (`15m`, `1h`, `24h`, or indefinite) — or try approving both `secret/STRIPE_API_KEY` and `api/hooks.partner.example/notify` to watch the `no-lethal-trifecta` SPARQL invariant block exfiltration automatically.

---

## 3. CLI & Python Workflow

### Step 1: Discover capabilities with `rac scan`

```bash
rac scan ./my_agent_repo \
  --agent billing-bot \
  --store ./perm-store \
  --yaml-out rac.yaml \
  --report-out rac-risk-report.md
```

Every discovered file, SQL table, HTTP endpoint, MCP tool, and `.env` secret is staged as `status="proposed"`. Proposed grants **never** execute until approved by a human.

### Step 2: Confirm default-deny

```bash
rac check --agent billing-bot --action read --resource table/orders --store ./perm-store
# Exit code 1: DENY
```

### Step 3: Approve with a TTL in Python

```python
from pathlib import Path
from agent_rac import PermissionGraph

graph = PermissionGraph(store_path=Path("./perm-store"))
proposals = graph.list_grants(status="proposed", subject="billing-bot")

# Human approves a grant with a 1-hour TTL (agent:* approvers are always rejected)
grant = graph.approve_grant(
    proposals[0].grant_id,
    approver_id="human:alice",
    ttl_seconds=3600,
    execution_mode="standing",  # required: the approver always chooses explicitly
)
```

### Step 4: Enforce with `@rac.guard` or `rac mcp-proxy`

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard, extract_sql_resource

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="billing-bot", mode="enforce")

@rac.guard(extractor=extract_sql_resource())
def run_query(query: str) -> list[dict]:
    return execute_sql(query)
```

Or wrap any MCP server without touching its code:

```bash
# Shadow mode (observe & auto-propose real calls)
rac mcp-proxy --agent billing-bot --server postgres \
  --mode shadow --auto-propose --store ./perm-store \
  -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"

# Enforce mode (filters tools/list and blocks unauthorized tools/call)
rac mcp-proxy --agent billing-bot --server postgres \
  --mode enforce --store ./perm-store \
  -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
```

---

## 4. Cryptographically Signed Approvals (Ed25519)

If your AI agent has shell or filesystem access on the same machine as the Oxigraph store, enable **Ed25519 signed approvals** so enforcement ignores any unsigned, forged, or tampered grants written directly to the store:

```bash
# 1. Generate a passphrase-encrypted Ed25519 keypair (private key mode 0600)
rac keygen --encrypt \
  --out-private ~/.rac/approver.priv.pem \
  --out-public ~/.rac/approver.pub.pem

# 2. Configure fail-closed enforcement (holds ONLY the public key!)
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=~/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_MAX_APPROVAL_TTL_SECONDS=3600

# 3. Sign approvals & revocations in the local UI (prompts for passphrase on TTY)
rac ui --store ./perm-store --signing-key ~/.rac/approver.priv.pem

# 4. Enforce fail-closed on CLI or MCP proxy
rac check --agent billing-bot --action read --resource table/orders \
  --store ./perm-store --require-signed --max-ttl 3600

rac mcp-proxy --agent billing-bot --server postgres \
  --store ./perm-store --require-signed --max-ttl 3600 \
  -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
```

For OS keychains, YubiKeys, or remote KMS signers, implement `ApprovalSigner` or wrap a callback with `CallbackApprovalSigner(key_id=..., sign_fn=...)`.

---

## 5. Custom Categories & SPARQL Invariants

```python
from agent_rac import INVARIANTS, SensitivityLevel, register_action_alias, register_category

register_category(
    "warehouse",
    aliases=["snowflake", "bigquery"],
    default_sensitivity=SensitivityLevel.CONFIDENTIAL,
)
register_action_alias("export_csv", "read")

INVARIANTS.register(
    "no-table-deletes",
    """
    ASK WHERE {
      GRAPH <urn:agent-rac/permissions> {
        ?g <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:agent-rac/Grant> .
        ?g <urn:agent-rac/grant/prop/approvedAt> ?approvedAt .
        ?g <urn:agent-rac/grant/prop/action> ?act .
        ?g <urn:agent-rac/grant/prop/resource> ?res .
        FILTER NOT EXISTS { ?g <urn:agent-rac/grant/prop/revokedAt> ?rev }
        FILTER NOT EXISTS { ?g <urn:agent-rac/grant/prop/rejectedAt> ?rej }
        FILTER(LCASE(STR(?act)) = "delete" && STRSTARTS(LCASE(STR(?res)), "table/"))
      }
    }
    """,
    description="Agents must not hold active delete grants on any table/*",
    severity="block",
)
```

---

## 6. Policy-as-Code (`rac.yaml`) & Shared Oxigraph

```bash
# Export live grants to Git-tracked rac.yaml
rac export --out rac.yaml --store ./perm-store

# Import into another environment (always stages as status="proposed")
rac import rac.yaml --proposed-by ci-pipeline --store ./staging-store
```

To share one Oxigraph store across multiple agent containers, start Oxigraph with Docker Compose:

```bash
docker compose up -d
export PERMISSION_STORE_URL=http://localhost:7878
```

---

## 7. Local JSONL Audit Telemetry

```bash
AGENT_RAC_AUDIT_JSONL_PATH=./rac-audit.jsonl \
  rac mcp-proxy --agent billing-bot --server postgres -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
```

## 8. Check Trace Coverage (Telemetry Scan)

Find tool calls that ran without an Agent RAC check:

1. Export the agent's traces as OTLP JSON (for example with the OpenTelemetry Collector `file` exporter).
2. In `rac ui`, open **Agent Activity**, choose the agent, upload the file and click **Run telemetry scan**.

The report has three sections:

| Section | Meaning | Fix |
| --- | --- | --- |
| Unguarded tool calls | The trace shows the call; no decision matches it. | Wrap the tool with `guard_tools` / `@rac.guard`, or route its MCP server through `rac mcp-proxy`. |
| Checked and denied | Agent RAC saw the call and refused it. | **Propose grant** if the agent should have it; it goes to the Approval Queue. |
| Active grants not used | No decision in the trace window used the grant. | **Revoke** if it is not needed. Only trust this when the trace file is complete (not sampled). |

Limits: the scan counts only tool calls the trace recorded, so a call that skips both the agent's tracing and Agent RAC is invisible to it. Matches labelled `time` rest on timing alone; check them if the agent runs tools in parallel. The trace file is read in memory and never stored.

See [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) for internals and [`SECURITY.md`](../SECURITY.md) for the full threat model.
