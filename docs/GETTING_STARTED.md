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
rac ui --store ./perm-store --approver human:alice
```

`rac ui` enables workspace access on the current working directory by default (pass `--scan-root <dir>` to pick another folder, or `--no-scan-root` to start without local file/codebase access).

1. Copy the **session unlock token** printed in your terminal and paste it into the unlock modal at `http://127.0.0.1:8787`.
2. Click **+ Onboard Agent** (or **+ Add Permissions** for an existing agent) to open the five-step permission editor:
   - **1. Agent:** set an Agent ID (lowercase, e.g. `billing-bot`), display name, purpose, and owner.
   - **2. MCP Connectors:** auto-detects installed/active platforms on your machine (**Google Antigravity**, **OpenClaw**, **Grokbot / Grok Build**, **Claude Desktop & Code**, **Cursor**, **Windsurf**, **VS Code**, **OpenAI Codex CLI**, **Gemini CLI**, **OpenCode**, **Cline**, **Roo Code**, **Goose**, **Continue.dev**, **Zed**) and reads cached tool schemas locally when available (no OAuth re-authentication needed). For multiplexed tools (such as Cloudflare `execute` or Supabase `execute_sql`), pick independent **`Read` · `Create` · `Update` · `Delete`** modes and optionally click the sliders icon to attach **parameter conditions** (e.g. `amount <= 20`, `code contains my-worker`).
   - **3. Files & Folders:** click **`+ Add Folder`** (opens your native OS folder picker), expand any folder with **`+` / `−`**, and toggle **`Read` · `Edit` · `Delete`** pills per folder or file. Sensitive files (`.env`, keys) are automatically excluded from folder grants.
   - **4. Codebases:** choose **Local Codebase** (native folder picker) or **Cloud (GitHub)** (auto-connects via `gh` CLI or PAT), toggle granular codebase capabilities (`Read entire codebase`, `Edit existing`, `Create new`, `Delete`, `Open PRs`, `Push to default branch`, `CI/CD workflows`), set per-file **`Read` · `Edit` · `Delete`** overrides, and click **`Discover Tables`** to extract SQL/Prisma/ORM tables and column scopes.
   - **5. Review & Apply:** review all proposed grants (and any revocations when reviewing an existing agent) and file them into the Approval Queue.
3. Use the three top-level tabs:
   - **Approval Queue:** approve proposals with a TTL (`15m`, `1h`, `24h`, or indefinite) — SPARQL invariants (such as `no-lethal-trifecta`) automatically block unsafe combinations.
   - **Agents (`By Agent` | `By Resource`):** inspect every agent, open **`Review Permissions`** (reusing the same 5-step editor), **`+ Add Permissions`**, **`Make Inactive`** (revokes active grants while preserving all audit logs), or **`Delete`** (only allowed when an agent has zero grants and zero audit logs ever).
   - **Activity & History (`Agent Activity` | `Decisions` | `History & Time-Travel`):** inspect per-agent runtime decisions, run OpenTelemetry trace coverage scans, look up decision IDs, and simulate `can_act()` at any historical timestamp.

---

## 3. Embedding & Enforcing Agent RAC by Agent Type

Once permissions are approved on the Oxigraph graph, enforcement depends on **how your agent calls tools**:

| Agent Type | Examples | How to Embed / Enforce | Code Changes Needed |
| --- | --- | --- | --- |
| **MCP-Client Agents** | Antigravity, Claude Desktop / Code, Cursor, OpenClaw, Grokbot, Codex CLI, Windsurf | Wrap each MCP server with **`rac mcp-proxy`** in the client's MCP config | None (config swap only) |
| **Python Framework Agents** | LangChain / LangGraph, OpenAI Agents SDK, CrewAI, PydanticAI, Google ADK | Wrap your tool list with **`agent_rac.adapters`** (`guard_langchain_tools`, etc.) | 2–5 lines at tool registration |
| **Custom Python Tools** | Bespoke Python agents calling files, HTTP APIs, or SQL | Decorate functions with **`@rac.guard`** and deterministic argument extractors | Decorator per tool |
| **Database / SQL Agents** | Postgres or SQLite agents needing table & column enforcement | Wrap the DB connection with **`ScopedSession`** | Connection wrapper |
| **Non-Python / Polyglot** | TypeScript, Go, Rust, Java, C# | Route MCP servers through **`rac mcp-proxy`** or call `rac check` | Config / middleware |

### A. MCP-Client Agents (`rac mcp-proxy`)

Replace the direct MCP server command in your host's MCP config with `rac mcp-proxy` (start in `--mode shadow`, then switch to `--mode enforce`):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "rac",
      "args": [
        "mcp-proxy",
        "--agent", "agent:support-agent",
        "--server", "filesystem",
        "--store", "/path/to/perm-store",
        "--mode", "enforce",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    }
  }
}
```

`rac mcp-proxy` deterministically filters `tools/list` (hiding unauthorized tools) and enforces `tools/call` — including per-operation grants (`mcp/<server>/<tool>/<read|create|update|delete>`), derived file/HTTP/SQL arguments, and parameter constraints (`amount <= 20`, `code contains my-worker`).

### B. Python Framework Agents (`agent_rac.adapters`)

Wrap your framework's tool list once before passing it to the agent:

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard
from agent_rac.adapters import guard_langchain_tools  # also: guard_openai_tools, guard_crewai_tools, guard_pydantic_ai_tools, guard_adk_tools

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="agent:billing-bot", mode="enforce")

safe_tools = guard_langchain_tools(tools, rac)
```

### C. Custom Python Tools (`@rac.guard`) & SQL Column Scope (`ScopedSession`)

Decorate individual Python functions with deterministic argument extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`):

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard, extract_sql_resource

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="agent:billing-bot", mode="enforce")

@rac.guard(extractor=extract_sql_resource())
def run_query(query: str) -> list[dict]:
    return execute_sql(query)
```

For SQL column-level enforcement (`allowed_columns` / `denied_columns`), wrap your Postgres/SQLite connection with `ScopedSession` from `agent_rac.scoped_session`. Every query is parsed with `pglast` and checked against the agent's approved `table/<name>` column scope (while row visibility follows the database login / Postgres RLS).

### D. Running `rac ui` and Live Agents Together (Shared Store)

> **Important:** An embedded Oxigraph store (`--store ./perm-store`) allows **one writer at a time** (so `rac ui` holds a lock while running). To run `rac ui` and live enforced agents simultaneously, start the standalone Oxigraph HTTP server and point both at it:
>
> ```bash
> docker compose up -d
> export PERMISSION_STORE_URL=http://localhost:7878
> ```

---

## 4. CLI & Python Workflow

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

## 5. Cryptographically Signed Approvals (Ed25519)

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

## 6. Custom Categories & SPARQL Invariants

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

## 7. Policy-as-Code (`rac.yaml`) & Shared Oxigraph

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

## 8. Local JSONL Audit Telemetry

```bash
AGENT_RAC_AUDIT_JSONL_PATH=./rac-audit.jsonl \
  rac mcp-proxy --agent billing-bot --server postgres -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
```

## 9. Check Trace Coverage (Telemetry Scan)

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
