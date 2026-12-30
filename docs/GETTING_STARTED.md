# Getting Started with Agent RAC

This guide walks you through installing **Agent RAC**, configuring agent permissions in the embedded Local UI (`rac ui`), enforcing those permissions across MCP clients, Python frameworks, and SQL databases, and hardening production deployments with **Ed25519 signed approvals** and **`rac compile`**.

---

## 1. Installation

Requires **Python 3.12+**.

```bash
# Core library, CLI, embedded Oxigraph store, Local UI, and MCP proxy
pip install agent-rac

# Optional: add Tree-sitter polyglot scanner support (TS/JS, Go, Java, Rust, C#, HCL, Bash)
pip install "agent-rac[polyglot]"
```

Verify the CLI:

```bash
rac --help
```

Or install from source for local development:

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,polyglot]"
```

---

## 2. Quickstart: Embedded Local UI (`rac ui`)

Launch the zero-dependency local console (no Node.js or Docker required):

```bash
rac ui --store ./perm-store --approver human:alice
```

`rac ui` enables workspace access on the current working directory by default. Pass `--scan-root <dir>` to target another directory, or `--no-scan-root` to start without local file/codebase access.

1. Copy the **session unlock token** printed in your terminal and paste it into the unlock modal at `http://127.0.0.1:8787`.
2. Click **`+ Onboard Agent`** (or **`Review Permissions`** for an existing agent) to open the unified 6-step permission editor:
   - **1. Agent:** Set an Agent ID (lowercase, e.g. `billing-bot`), display name, purpose, owner, and per-agent **Data-Leak Protection**.
   - **2. MCP Connectors:** Auto-detects installed agent platforms on your machine (**Google Antigravity**, **OpenClaw**, **Grokbot / Grok Build**, **Claude Desktop & Code**, **Cursor**, **Windsurf**, **VS Code**, **OpenAI Codex CLI**, **Gemini CLI**, **OpenCode**, **Cline**, **Roo Code**, **Goose**, **Continue.dev**, **Zed**) and reads local tool-schema caches when available.
     - For multiplexed tools (e.g. Cloudflare `execute`, Supabase `execute_sql`), toggle independent **`Read` · `Create` · `Update` · `Delete`** modes.
     - Click the **sliders icon** on any selected tool to open the unified **Rules** drawer with **Parameter Limits** (e.g. `amount <= 20`, `code contains my-worker`) and **Workflow & Agent Dependencies** (prior-step requirements, cross-agent dependencies, or agent-status gates).
     - Toggle **`Auto`** (standing permission) vs. **`Review`** (`require_human_approval`) per tool.
   - **3. Files & Folders:** Click **`+ Add Folder`** (opens your native OS folder picker), expand any folder with **`+` / `−`**, and toggle **`Read` · `Edit` · `Delete`** and **`Auto` / `Review`** per folder or file. Sensitive files (`.env`, private keys) are automatically excluded from folder grants.
   - **4. Codebases:** Choose **Local Codebase** (native folder picker) or **Cloud (GitHub)** (auto-connects via `gh` CLI or PAT), toggle granular codebase capabilities, set per-file overrides, and click **`Discover Tables`** for SQL/Prisma/ORM column scopes.
   - **5. Grant Duration:** Assign individual expiry durations (`15m`, `1h`, `24h`, `7d`, `30d`, or `No expiry`) or bulk-apply to all staged permissions.
   - **6. Review & Apply:** Review the grouped summary table, click **`Set Permissions`** to activate directly (or update existing grants immutably via `supersedes`), and copy ready-to-use connection snippets (MCP Proxy, Python Frameworks, Custom Python, SQL/Database, CLI/Polyglot).
3. Manage everything from the five top-level tabs:
   - **Approval Queue:** Live paused runtime requests triggered by `Review` permissions — click **Approve Once**, **Approve & Switch to Auto**, or **Deny** (recorded in both the run activity graph and the decision log).
   - **Agents:** Inspect every agent, open **`Review Permissions`**, **`Make Inactive`** (revokes active grants while preserving audit history), or **`Delete`** (permitted only when an agent has zero grants and zero audit logs).
   - **Permissions (`By Agent` | `By Resource`):** Tabular view of active permissions with inline `Auto` / `Review` toggling, disable/revoke, and **By Resource** inline **`+ Add Agent`**.
   - **Activity & History (`Agent Activity` | `Decisions` | `History & Time-Travel` | `Live Runs`):** Inspect per-agent decisions, run OpenTelemetry trace coverage scans, simulate `can_act()` at any historical timestamp, and monitor active runs.
   - **Errors:** Append-only log of SHACL structural blocks, SPARQL policy invariant blocks, and health-check warnings, with time-range filtering and on-demand **Run Health Check**.

---

## 3. Embedding & Enforcing by Agent Type

Once permissions are approved in the Oxigraph graph, choose the enforcement surface that matches how your agent invokes tools:

| Agent Type | Examples | How to Enforce | Code Changes Needed |
| --- | --- | --- | --- |
| **MCP-Client Agents** | Antigravity, Claude Desktop/Code, Cursor, OpenClaw, Grokbot, Codex CLI, Windsurf | Wrap each MCP server with **`rac mcp-proxy`** in the client's MCP config | None (config swap only) |
| **Python Framework Agents** | LangChain / LangGraph, CrewAI, OpenAI Agents SDK, PydanticAI, Google ADK | Wrap your tool list with **`agent_rac.integrations`** (`guard_tools`, callbacks, guardrails) | 2–5 lines at tool registration |
| **Custom Python Tools** | Bespoke Python agents calling files, HTTP APIs, or SQL | Decorate functions with **`@rac.guard`** and deterministic argument extractors | Decorator per tool |
| **Database / SQL Agents** | PostgreSQL or SQLite agents needing table & column enforcement | Wrap the DB connection with **`ScopedSession`** (`agent_rac.column_scope`) | Connection wrapper |
| **Non-Python / Polyglot** | TypeScript, Go, Rust, Java, C# | Route MCP servers through **`rac mcp-proxy`**, call `rac check`, or apply `rac compile` | Config / middleware |

### A. MCP-Client Agents (`rac mcp-proxy`)

Replace the direct MCP server command in your host's MCP config with `rac mcp-proxy` (start with `--mode shadow` to observe traffic, then switch to `--mode enforce`):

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

**What the proxy does with arguments.** Without a contract, it finds files, URLs and SQL by argument name and by the shape of the value, and it assumes a tool can write unless its name or its arguments say it only reads. Guessing cannot be complete, so declare a contract for each tool that matters:

```yaml
# .agent_rac/tool_contracts.yaml (agents cannot write to .agent_rac)
tools:
  copy_report:
    action: write                       # default for the arguments below
    arguments:
      source: {kind: file, action: read}
      output: file                      # file | url | sql | ignore
      channel: {kind: resource, prefix: mcp/slack}
      title: ignore
```

Pass it with `--tool-contracts .agent_rac/tool_contracts.yaml`. A call with an undeclared argument is refused. Add `--require-tool-contracts` to refuse every tool that has no contract.

**Acting for a user.** Set `--on-behalf-of user:<name>` when the user is known: the agent can then neither change nor omit it. `--require-on-behalf-of` only refuses calls that name no user; the client still chooses the name.

`rac mcp-proxy` filters `tools/list` (hiding unauthorized tools) and enforces `tools/call` — including per-operation grants (`mcp/<server>/<tool>/<read|create|update|delete>`), derived file/HTTP/SQL arguments, parameter ABAC constraints (`amount <= 20`, `code contains my-worker`), and `Review` mode (JSON-RPC error `-32004`).

### B. Python Framework Agents (`agent_rac.integrations`)

Wrap your framework's tool list once before passing it to the agent:

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard
from agent_rac.integrations import (
    guard_tools,
    make_adk_before_tool_callback,
    make_openai_tool_guardrail,
)

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="agent:billing-bot", mode="enforce")

# LangChain / LangGraph, CrewAI, OpenAI, or PydanticAI tools
safe_tools = guard_tools(tools, graph, agent_id="agent:billing-bot")

# Google ADK
adk_callback = make_adk_before_tool_callback(rac)

# OpenAI Agents SDK
openai_guardrail = make_openai_tool_guardrail(rac)
```

### C. Custom Python Tools (`@rac.guard`) & SQL Column Scope (`ScopedSession`)

Decorate sync or async Python functions with deterministic argument extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`):

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard, extract_sql_resource

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="agent:billing-bot", mode="enforce")

@rac.guard(extractor=extract_sql_resource())
def run_query(query: str) -> list[dict]:
    return execute_sql(query)
```

- Pass `mode="shadow"` to log would-be denials without blocking during rollout.
- Pass `declared_action` / `declared_resource` to raise `IntentMismatchError` if runtime arguments diverge from declared intent.
- Grants in `Review` mode (`ExecutionMode.REQUIRE_HUMAN_APPROVAL`) raise `ApprovalRequiredError`.

For SQL column-level enforcement, wrap your DB-API / PostgreSQL connection with `ScopedSession`:

```python
from agent_rac.column_scope import ScopedSession

session = ScopedSession(conn, graph=graph, agent_id="agent:billing-bot")
rows = session.run("SELECT id, status FROM orders WHERE id = %s", (42,))
```

`ScopedSession` runs the table permission check first, parses the SQL with PostgreSQL's `pglast` parser, enforces the approved column allowlist (`COLUMN_NOT_ALLOWED`), and rejects privileged/admin database logins (`PRIVILEGED_CONNECTION`).

### D. Running `rac ui` and Live Agents Together (Shared Store)

> **Note:** An embedded Oxigraph store (`--store ./perm-store`) allows **one writer at a time**, so `rac ui` holds a lock while open. To run `rac ui` alongside live enforced agents, start the standalone Oxigraph HTTP server and point both processes at it:
>
> ```bash
> docker compose up -d
> export PERMISSION_STORE_URL=http://localhost:7878
> ```

**Approving Review calls live.** `rac mcp-proxy` opens a run for its session. When the agent makes a call that is under Review:

1. The proxy blocks it and adds the exact call to the Approval Queue. Retries of the same call are not added again.
2. You approve or deny it in `rac ui`.
3. The agent sends the same call again and it goes through once. A different amount, or a second use, needs a new approval.

When the proxy stops, its run ends and requests still waiting are dropped. With an embedded store the call is blocked too, but `rac ui` cannot open the store until the proxy stops. For `@rac.guard` and `guard_tools`, wrap the agent's work in `with graph.run("agent:<id>"):` to get the same queue.

**Tool and resource are both checked.** A call needs permission for the tool (`mcp/<server>/<tool>`) and for every file, table or host its arguments name. This holds in the proxy and in `guard_tools`, where `<server>` is the framework name by default (`mcp/langchain/sql_query`). If a tool's permission has a limit such as `amount <= 100`, a call that breaks it is refused, even if a broader permission without a limit also covers the tool. Two limits on one tool work as tiers: Auto up to 100 and Review up to 1000. A wildcard such as `mcp/*` or `mcp/<server>/*` with `execute` does not cover delete and admin tools; name those tools.

**Parameters that name a table or file.** A plain word such as `payroll` does not look like a table. In the wizard, open a tool's rules, choose **Tables & Files**, and say what each parameter names. In Python:

```python
graph.set_tool_parameters(
    "mcp/crm/crm_lookup",
    {"dataset": "read table", "doc": "read code", "note": "ignore"},
    approver_id="human:alice",
)
```

This is stored in the permission graph as links from the tool to its parameters and from each parameter to the kind of resource it names:

```turtle
<urn:agent-rac/resource/mcp/crm/crm_lookup> perm:hasParameter <urn:agent-rac/resource/mcp/crm/crm_lookup#dataset> .
<urn:agent-rac/resource/mcp/crm/crm_lookup#dataset>
    perm:parameterName "dataset" ; perm:needsAction "read" ; perm:namesResourceIn <urn:agent-rac/resource/table> .
```

Every decision about the tool follows these links, for every agent and however broad its tool permission is. `dataset: payroll` then also needs `read` on `table/payroll`. A table under Review makes the call ask. A table with only some columns granted is refused, because the call does not say which columns it reads. A parameter that is not listed is refused. Links are not part of `rac.yaml`; set them again on another store.

**Functions in SQL.** A query may use columns and a fixed list of calculations such as `count`, `sum`, `max`, `lower` and `date_trunc`. Any other function is refused, because it is a program stored in the database: `SELECT refund_all() FROM orders` looks like a read but can change data. The same holds for custom operators. If an agent needs such a function, offer it as a tool with its own permission. Agent RAC cannot see a function that a database view calls, so also remove `EXECUTE` on such functions from the agent's database user (in PostgreSQL, from `PUBLIC` too).

**Folders and columns.** Permission on `code/src`, `code/src/*` or `code/src/**` covers the folder and everything below it, except files that look like secrets and files you put under Review. A search pattern such as `src/**/*.py` counts as a request for the folder it searches. If a table permission lists columns, a query that uses any other column, or `*`, is refused in the proxy, `@rac.guard(extractor=...)` and `guard_tools`.

---

## 4. CLI & Python Workflow (Headless / CI)

### Step 1: Discover capabilities with `rac scan`

```bash
rac scan ./my_agent_repo \
  --agent billing-bot \
  --store ./perm-store \
  --yaml-out rac.yaml \
  --report-out rac-risk-report.md
```

Every discovered file, SQL table, HTTP endpoint, MCP tool, and `.env` secret is staged as `status="proposed"`. Proposed grants never authorize execution until approved by a human.

### Step 2: Confirm default-deny

```bash
rac check --agent billing-bot --action read --resource table/orders --store ./perm-store
# Exit code 1: DENY
```

### Step 3: Approve with a TTL & Execution Mode in Python

```python
from pathlib import Path
from agent_rac import PermissionGraph

graph = PermissionGraph(store_path=Path("./perm-store"))
proposals = graph.list_grants(status="proposed", subject="billing-bot")

# Human approves a grant with a 1-hour TTL (agent:* approvers are rejected)
grant = graph.approve_grant(
    proposals[0].grant_id,
    approver_id="human:alice",
    ttl_seconds=3600,
    execution_mode="standing",  # or "require_human_approval"
)
```

---

## 5. Production Hardening

### A. Cryptographically Signed Approvals (Ed25519)

When an agent runs on the same machine as the Oxigraph store, enable **Ed25519 signed approvals** so enforcement rejects any unsigned, forged, or tampered grants:

```bash
# 1. Generate a passphrase-encrypted Ed25519 keypair (private key mode 0600)
rac keygen --encrypt \
  --out-private ~/.rac/approver.priv.pem \
  --out-public ~/.rac/approver.pub.pem

# 2. Configure fail-closed enforcement (holds ONLY the public key)
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=~/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_MAX_APPROVAL_TTL_SECONDS=3600

# 3. Sign approvals & revocations in the local UI (the page asks for the passphrase on every approval)
rac ui --store ./perm-store --signing-key ~/.rac/approver.priv.pem

# 4. Enforce fail-closed on CLI or MCP proxy
rac check --agent billing-bot --action read --resource table/orders \
  --store ./perm-store --require-signed --max-ttl 3600
```

The [safe setup](SAFE_SETUP.md) covers this step by step, including how to keep a bot on the same machine away from the key.

From Python, a key held elsewhere works through `CallbackApprovalSigner(key_id=..., sign_fn=...)`, if it returns a plain Ed25519 or ML-DSA signature. Passkeys (WebAuthn) use another format and don't work. `rac ui` only accepts a key file.

### B. Compile Grants to Native Executor Controls (`rac compile`)

Compile active verified grants into native infrastructure controls with zero argument-parser mismatch:

```bash
# Least-privilege PostgreSQL role & column DDL (run with psql)
rac compile --agent billing-bot --target postgres --store ./perm-store --require-signed --out billing.sql

# Outbound HTTP proxy allowlist JSON (Envoy, Squid, Cilium, egress proxies)
rac compile --agent billing-bot --target egress --store ./perm-store --require-signed

# Read-only / read-write Docker bind mounts from approved code/* grants
rac compile --agent billing-bot --target docker-mounts --workspace-root . --store ./perm-store
```

---

## 6. Policy-as-Code (`rac.yaml`)

Version permissions in Git and promote across environments (imports always stage as `status="proposed"`):

```bash
# Export live grants to Git-tracked rac.yaml
rac export --out rac.yaml --store ./perm-store

# Import into another environment for human sign-off
rac import rac.yaml --proposed-by ci-pipeline --store ./staging-store
```

---

## 7. Observability: Decision Log & Trace Coverage

### Hash-Chained Decision Log

Every access evaluation is recorded in an append-only, hash-chained JSONL log (`~/.agent_rac/decisions.jsonl`, configurable via `AGENT_RAC_DECISION_LOG_PATH`):

```bash
# List recent decisions for an agent
rac decisions --agent billing-bot

# Inspect exact reason codes and verify log integrity for a decision ID
rac decision <decision-id>
```

### Trace Coverage (Telemetry Scan)

Find tool calls that ran without an Agent RAC check:

1. Export your agent's traces as OTLP JSON (for example with the OpenTelemetry Collector `file` exporter).
2. In `rac ui`, open **Activity & History → Agent Activity**, choose the agent, upload the trace file, and click **Run telemetry scan**.

| Section | Meaning | Action |
| --- | --- | --- |
| **Unguarded tool calls** | The trace recorded a tool call with no matching Agent RAC decision. | Wrap the tool with `guard_tools` / `@rac.guard`, or route its MCP server through `rac mcp-proxy`. |
| **Checked and denied** | Agent RAC intercepted and denied the call. | Click **Propose grant** if the agent should be allowed to perform it. |
| **Active grants not used** | No decision in the trace window used this grant. | Click **Revoke** if the permission is no longer needed (for complete, unsampled traces). |

The trace file is processed in memory and never stored.

### Debugging, Health Checks & Read-Only Graph Inspector

```bash
# Run SHACL-aligned structural & referential health checks and inspect recent errors
rac doctor --store ./perm-store

# Open the read-only local RDF Graph Inspector alongside a running rac ui or agent
rac inspect --store ./perm-store --port 8799
```

---

## 8. Extending: Custom Categories & SPARQL Invariants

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

See [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) for system internals and [`SECURITY.md`](../SECURITY.md) for the full threat model.
