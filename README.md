# Agent RAC

**Default-deny, auditable access control for AI agents.**

Agent RAC gives platform engineers and AI developers a deterministic permission layer for autonomous agents — backed by a temporal RDF/SPARQL graph ([Oxigraph](https://github.com/oxigraph/oxigraph)), non-bypassable SPARQL safety invariants, declarative `rac.yaml` Policy-as-Code, a Python `@rac.guard` SDK, HMAC-SHA256 Scoped Capability Tokens, a drop-in MCP Policy Proxy, and a Next.js Admin Dashboard.

> **Core rule:** Everything is **deny-by-default**. Agents can *propose* permissions (or have them discovered via `rac scan`), but **only humans can approve** them — with optional expiration TTLs, immutable history, and automatic safety invariant checks.

- **License:** [Apache 2.0](LICENSE)
- **Full Walkthrough & Installation Guide:** [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)
- **Architecture & Internals:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---

## Why Agent RAC? (Common Use Cases)

| Use Case | How Agent RAC Solves It |
| --- | --- |
| **Lock down MCP servers without changing server code** | Wrap any stdio or HTTP/SSE MCP server with `rac mcp-proxy`. Unauthorized tools are hidden from `tools/list`, and unauthorized `tools/call` or `resources/read` calls are blocked deterministically. |
| **Stop prompt injection & intent spoofing in Python tools** | Decorate tools with `@rac.guard`. Agent RAC derives `(action, resource)` from the *real* runtime arguments (file path, SQL table, HTTP host) and raises `IntentMismatchError` if an agent's declared intent diverges. |
| **Just-In-Time (JIT) temporary agent access** | Approve sensitive permissions (e.g., prod DB write or infra script execution) with a 15m / 1h / 24h TTL or custom end-date. Grants auto-expire without manual cleanup. |
| **Prevent the "Lethal Trifecta" & self-escalation** | Built-in SPARQL invariants automatically block any approval that lets an agent approve its own grants, tamper with `audit_log`, or combine `restricted`/secret reads with unconstrained external HTTP/queue egress. |
| **Compliance & incident forensics ("time-travel")** | Every grant lifecycle event (`proposed` → `approved` → `revoked` / `superseded`) is append-only. Query `can_act(..., at=timestamp)` or use the Dashboard Simulator to prove exactly what an agent could access at any historical timestamp. |
| **Zero-to-policy onboarding in under 60 seconds** | Run `rac scan ./my-agent --agent billing-bot` (or install the `rac-scope-discovery` coding-agent skill) to scan Python AST, SQL/ORM, MCP configs, and `.env` secrets, score risk, and stage proposals into the Approval Queue. |
| **GitOps Policy-as-Code across environments** | Version policies in `rac.yaml`, diff against live graphs, and import into staging/prod as `proposed` grants for human sign-off. |

---

## How It Works

```mermaid
flowchart LR
    A["1. Discover<br/>rac scan / mcp-proxy --auto-propose"] -->|status = proposed| B["2. Human Review<br/>Admin Dashboard Approval Queue"]
    B -->|SPARQL Invariants Pass| C["3. Temporal Grant Node<br/>Oxigraph RDF Store"]
    C -->|can_act / @rac.guard / mcp-proxy| D["4. Deterministic Enforcement<br/>Allow / Deny / Shadow"]
    C -->|Append-Only History| E["5. Audit & Time-Travel<br/>rac history / Simulator"]
```

1. **10-Category Enterprise Vocabulary:** Every resource maps to a canonical IRI under `urn:agent-rac/resource/<category>/<id>`: `code`, `table`, `doc`, `mcp`, `api`, `queue`, `secret`, `infra`, `user`, `agent` (plus custom enterprise categories).
2. **6-Tier Action Lattice:** `read < propose < execute < write < delete < admin` with automatic alias normalization (`select` → `read`, `call` → `execute`, `insert`/`update` → `write`, `drop` → `delete`, etc.).
3. **Immutable Temporal Grants:** Grants are stored as RDF nodes (`urn:agent-rac/grant/{uuid}`) with `effectiveFrom` and optional `effectiveUntil`. Revoking or editing closes the old window and appends a new node linked via `supersedes` — triples are never deleted.

---

## Installation

### Prerequisites

- **Python 3.12+** (required for the library, CLI, MCP proxy, and Admin API)
- **Node.js 20+** (only needed if running the Next.js Admin Dashboard locally)
- **Docker & Docker Compose** (optional — for the one-command full stack)

### 1. Install the Python Library & `rac` CLI

```bash
# From PyPI (core library + CLI + embedded Oxigraph + MCP proxy)
pip install agent-rac

# With FastAPI Admin API (`rac serve`)
pip install "agent-rac[api]"

# With Polyglot Tree-sitter AST scanning (TypeScript/JS, Go, Java, Bash, C#, Rust, HCL/Terraform, SQL)
pip install "agent-rac[polyglot]"

# With all optional extras (API, Polyglot Tree-sitter, OpenTelemetry, OIDC ES256 cryptography, SQLAlchemy)
pip install "agent-rac[all]"

# Or directly from GitHub main
pip install "agent-rac[all] @ git+https://github.com/purvapande/agent-rac.git"
```

Using [`uv`](https://docs.astral.sh/uv/):

```bash
uv pip install "agent-rac[api]"
```

Verify installation:

```bash
rac --help
```

### 2. Install from Source (Local Development)

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,api]"
```

### 3. One-Command Full Stack (Docker Compose)

Spin up **Oxigraph** (`:7878`), the **FastAPI Admin API** (`:8000`), and the **Next.js Admin Dashboard** (`:3002`) together:

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
docker compose up --build
```

- **Admin Dashboard:** `http://localhost:3002` (Approval Queue, Resource Groups, History & Time-Travel Simulator)
- **Admin API & OpenAPI Docs:** `http://localhost:8000/docs` (healthcheck at `http://localhost:8000/health`)
- **Oxigraph SPARQL Store:** `http://localhost:7878` (persisted in Docker volume `oxigraph_data`)

### 4. Run the Admin API + Dashboard Locally (Without Docker)

```bash
# Terminal 1: Start the FastAPI Admin API (uses embedded Oxigraph by default)
AGENT_RAC_DEFAULT_CALLER_ID=admin OXIGRAPH_STORE_PATH=./perm-store rac serve --port 8000

# Terminal 2: Start the Next.js Admin Dashboard
cd dashboard
npm ci
npm run dev
```

Open `http://localhost:3002`.

---

## 5-Minute Getting Started Walkthrough

Here is a complete end-to-end flow you can run locally in 5 minutes (see [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) for deeper examples).

### Step 1: Scan an agent repository to discover touched resources

```bash
rac scan ./my_agent_repo \
  --agent billing-bot \
  --store ./perm-store \
  --yaml-out rac.yaml \
  --report-out rac-risk-report.md
```

This scans Python AST (files, subprocesses, HTTP clients), SQL/ORM tables, MCP configs, and `.env`/secret lookups, scores contextual risk (`low` → `critical`), flags lethal-trifecta combinations, and stages every finding as `status="proposed"` in `./perm-store`.

### Step 2: Verify default-deny before approval

```bash
rac check --agent billing-bot --action read --resource table/orders --store ./perm-store
# Exits with code 1 (DENY) because proposed grants can never execute
```

### Step 3: Approve a grant (via Dashboard, REST API, or Python)

```python
from pathlib import Path
from agent_rac import PermissionGraph

graph = PermissionGraph(store_path=Path("./perm-store"))

# List pending proposals staged by `rac scan`
proposals = graph.list_grants(status="proposed", subject="billing-bot")

# Human approves a grant with a 1-hour TTL (agents cannot approve!)
grant = graph.approve_grant(
    proposals[0].grant_id,
    approver_id="human:alice",
    ttl_seconds=3600,
)
```

Or launch `rac serve --store ./perm-store` + the Dashboard and click **Approve** (Indefinite, `15m`, `1h`, `24h`, or custom end-date) or **Edit & Approve** in the **Approval Queue** tab.

### Step 4: Enforce at runtime

Now `rac check` exits `0` (`ALLOW`), and your Python tools or MCP servers enforce the policy deterministically.

---

## Usage Guides

### 1. Python SDK: `@rac.guard` & Scoped Capability Tokens

Guard both sync (`def`) and async (`async def`) Python functions with static resources or dynamic argument extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`):

```python
from pathlib import Path
from agent_rac import (
    PermissionGraph,
    RacGuard,
    extract_sql_resource,
    issue_capability_token,
    verify_capability_token,
)

# 1. Initialize PermissionGraph (embedded Oxigraph or remote PERMISSION_STORE_URL)
graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="billing-bot", mode="enforce")


# 2. Guard a tool with a deterministic resource extractor
#    (extracts action + table name directly from the SQL string)
@rac.guard(extractor=extract_sql_resource())
def run_query(query: str) -> list[dict]:
    return execute_sql(query)


# 3. Issue and verify a short-lived HMAC-SHA256 Scoped Capability Token
#    for distributed / cross-service tool verification
token = issue_capability_token(
    agent_id="billing-bot",
    action="read",
    resource="table/orders",
    args=("SELECT id, total FROM orders LIMIT 10",),
    secret="super-secret-signing-key",
    ttl_seconds=60,
)

payload = verify_capability_token(
    token,
    secret="super-secret-signing-key",
    expected_agent_id="billing-bot",
    expected_action="read",
    expected_resource="table/orders",
    args=("SELECT id, total FROM orders LIMIT 10",),
)
```

- Pass `mode="shadow"` to `RacGuard(...)` to log would-be denials without blocking execution during rollout.
- Pass `declared_action` / `declared_resource` to cross-check agent intent — if declared intent diverges from the derived runtime resource, `@rac.guard` raises `IntentMismatchError` even if the spoofed resource would have been allowed.

### 2. Drop-In MCP Policy Proxy (`rac mcp-proxy`)

Protect any MCP-compatible agent (**Claude Desktop, Cursor, Antigravity, LangGraph, CrewAI, ADK**) with zero changes to the upstream MCP server:

- **Enforce mode (default):** Hides unauthorized tools from `tools/list` and blocks unauthorized `tools/call` / `resources/read` requests with JSON-RPC error `-32003`.
  ```bash
  rac mcp-proxy --agent billing-bot --server postgres --mode enforce -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
  ```
- **Shadow mode:** Passes calls through while recording observed calls and would-be denials.
  ```bash
  rac mcp-proxy --agent billing-bot --server postgres --mode shadow -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
  ```
- **Auto-propose mode (`--auto-propose`):** Automatically stages denied calls as `status="proposed"` Grant Nodes in Oxigraph so admins can approve them in one click.
  ```bash
  rac mcp-proxy --agent billing-bot --server github --mode enforce --auto-propose -- npx -y @modelcontextprotocol/server-github
  ```

#### MCP Client Configuration Example

Point your MCP client at `rac mcp-proxy` instead of the raw server:

```json
{
  "mcpServers": {
    "github": {
      "command": "rac",
      "args": [
        "mcp-proxy",
        "--agent", "dev-assistant",
        "--server", "github",
        "--mode", "enforce",
        "--auto-propose",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

### 3. CLI Reference (`rac`)

| Command | Purpose |
| --- | --- |
| `rac scan <scope> --agent <id>` | Scan Python, SQL, MCP configs, and secrets; stage `proposed` grants; optionally write `rac.yaml` and `rac-risk-report.md`. |
| `rac check --agent <id> --action <act> --resource <res>` | Evaluate access (exits `0` on allow, `1` on deny). Supports `--on-behalf-of` and `--at <ISO-8601>`. |
| `rac history [--subject <id>] [--as-of <ISO-8601>] [--grant-id <id>]` | Inspect point-in-time grant state or trace a grant's full `supersedes` lineage. |
| `rac export --out rac.yaml [--include-history]` | Export grants from Oxigraph to declarative `rac.yaml`. |
| `rac import rac.yaml [--proposed-by <id>]` | Import `rac.yaml` declarations as `status="proposed"` grants (never auto-approves). |
| `rac mcp-proxy --agent <id> --server <name> -- <cmd...>` | Run the drop-in stdio MCP Policy Proxy. |
| `rac serve [--host 0.0.0.0] [--port 8000]` | Start the FastAPI Admin API server. |

```bash
# Examples
rac check --agent billing-bot --action read --resource table/orders --on-behalf-of user:alice --at 2026-06-01T12:00:00Z
rac history --subject agent:billing-bot --as-of 2026-06-01T12:00:00Z
rac export --out rac.yaml
rac import rac.yaml --proposed-by ci-pipeline
```

### 4. Installing the `rac-scope-discovery` Agent Skill

Ship the bundled [`skills/rac-scope-discovery`](skills/rac-scope-discovery/SKILL.md) skill to your coding agent so it can automatically scan repos, flag lethal-trifecta risks, stage `proposed` grants, and wire `@rac.guard` / `rac mcp-proxy`:

- **Antigravity:**
  ```bash
  mkdir -p ~/.gemini/antigravity/skills/rac-scope-discovery
  cp -r skills/rac-scope-discovery/* ~/.gemini/antigravity/skills/rac-scope-discovery/
  ```
- **Claude Code:**
  ```bash
  mkdir -p ~/.claude/skills/rac-scope-discovery
  cp -r skills/rac-scope-discovery/* ~/.claude/skills/rac-scope-discovery/
  ```
- **Cursor:**
  ```bash
  mkdir -p .cursor/skills/rac-scope-discovery
  cp -r skills/rac-scope-discovery/* .cursor/skills/rac-scope-discovery/
  ```
- **GitHub Copilot:**
  ```bash
  mkdir -p .github/skills/rac-scope-discovery
  cp -r skills/rac-scope-discovery/* .github/skills/rac-scope-discovery/
  ```

Then prompt your agent: *"Run `rac-scope-discovery` on this repository for `agent:billing-bot`."*

---

## First-Party Integrations (`agent_rac.integrations`)

All Tier 1 integrations ship with zero heavyweight mandatory dependencies:

### Agent Frameworks (LangChain / LangGraph, Google ADK, OpenAI Agents SDK, CrewAI, PydanticAI)

```python
from agent_rac import PermissionGraph, RacGuard
from agent_rac.integrations import (
    LangGraphToolGuard,
    guard_tools,
    make_adk_before_tool_callback,
    make_openai_tool_guardrail,
)

graph = PermissionGraph(store_path="./perm-store")
rac = RacGuard(graph, agent_id="support-agent")

# Auto-wrap LangChain, CrewAI, OpenAI, or PydanticAI tools in one line
safe_tools = guard_tools(my_tools, graph, agent_id="support-agent")

# Google ADK before_tool_callback
adk_callback = make_adk_before_tool_callback(rac)

# OpenAI Agents SDK tool guardrail
openai_guardrail = make_openai_tool_guardrail(rac)
```

### Slack & Microsoft Teams ChatOps Approvals

```python
from agent_rac.integrations import (
    NotificationDispatcher,
    SlackApprovalNotifier,
    TeamsApprovalNotifier,
    handle_slack_interaction,
)

dispatcher = NotificationDispatcher([
    SlackApprovalNotifier(webhook_url="https://hooks.slack.com/services/...", dashboard_url="http://localhost:3002"),
    TeamsApprovalNotifier(webhook_url="https://outlook.office.com/webhook/...", dashboard_url="http://localhost:3002"),
])
dispatcher.notify_proposal(proposal)
```

### Enterprise OIDC / JWKS SSO (Okta, Entra ID, Auth0, Google)

```python
from agent_rac.api.app import create_app
from agent_rac.integrations import OidcJwksAuthAdapter

app = create_app(
    auth_adapter=OidcJwksAuthAdapter(
        issuer="https://your-org.okta.com/oauth2/default",
        audience="agent-rac-admin",
        role_claim="groups",
    )
)
```

### OpenTelemetry & SIEM Audit Exporters

```python
from agent_rac import RacGuard
from agent_rac.integrations import (
    JsonlAuditSink,
    MultiAuditSink,
    OpenTelemetryAuditSink,
    WebhookSiemSink,
    make_guard_audit_hook,
)

sink = MultiAuditSink([
    OpenTelemetryAuditSink(),
    JsonlAuditSink("./rac-audit.jsonl"),
    WebhookSiemSink("https://siem.example.com/ingest", bearer_token="..."),
])
rac = RacGuard(graph, agent_id="billing-bot", audit_hook=make_guard_audit_hook(sink))
```

### GitHub Action (`rac-scan`)

Run automated permission discovery and PR risk comments on every pull request:

```yaml
- uses: purvapande/agent-rac/.github/actions/rac-scan@main
  with:
    scope: ./src
    agent-id: billing-bot
    fail-on-critical: "true"
    post-pr-comment: "true"
```

---

## Configuration

| Environment Variable | Description | Default |
| --- | --- | --- |
| `PERMISSION_STORE_URL` | Remote Oxigraph HTTP SPARQL endpoint (takes precedence over `OXIGRAPH_STORE_PATH`). | *(unset)* |
| `OXIGRAPH_STORE_PATH` | Local directory for embedded Oxigraph store. | `/data/oxigraph` |
| `IRI_BASE_URL` | Base IRI namespace for RDF permission graph nodes. | `urn:agent-rac` |
| `AGENT_RAC_DEFAULT_CALLER_ID` | Optional default caller ID for local dev when `X-User-ID` header is omitted. | *(unset)* |
| `AGENT_RAC_CORS_ORIGINS` | Comma-separated allowed CORS origins for the Admin API. | `http://localhost:3000,http://localhost:3002` |
| `NEXT_PUBLIC_API_URL` | Browser-accessible Admin API URL for the Next.js Dashboard. | `http://localhost:8000` |
| `API_BASE_URL` / `AGENT_RAC_API_URL` | Server-side Admin API base URL for Next.js `/api/*` rewrites. | `http://localhost:8000` |

---

## Development & Testing

```bash
# Python test suite (165 tests)
pip install -e ".[dev,api]"
pytest -v

# Dashboard type-check & Vitest suite (27 tests)
cd dashboard
npm ci
npm run type-check
npm test
```

## Documentation

- [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Detailed installation guide, step-by-step tutorials, custom categories/invariants, JWT auth, and production deployment.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Deep dive into Temporal RDF Grant Nodes, the 10-category vocabulary, 6-tier action lattice, SPARQL invariants, and enforcement internals.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
