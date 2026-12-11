# Agent RAC (Open Source)

**Default-deny, auditable access control for AI agents.**

Agent RAC gives platform engineers and AI developers a deterministic permission layer for autonomous agents — backed by a temporal RDF/SPARQL graph ([Oxigraph](https://github.com/oxigraph/oxigraph)), non-bypassable SPARQL safety invariants, declarative `rac.yaml` Policy-as-Code, a Python `@rac.guard` SDK, HMAC-SHA256 Scoped Capability Tokens, and a drop-in MCP Policy Proxy.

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
| **Just-In-Time (JIT) temporary agent access** | Approve sensitive permissions (e.g., prod DB write or infra script execution) with a TTL or explicit end-date. Grants auto-expire without manual cleanup. |
| **Prevent the "Lethal Trifecta" & self-escalation** | Built-in SPARQL invariants automatically block any approval that lets an agent approve its own grants, tamper with `audit_log`, or combine `restricted`/secret reads with unconstrained external HTTP/queue egress. |
| **Compliance & incident forensics ("time-travel")** | Every grant lifecycle event (`proposed` → `approved` → `revoked` / `superseded`) is append-only. Query `can_act(..., at=timestamp)` or `rac history --as-of` to prove exactly what an agent could access at any historical timestamp. |
| **Zero-to-policy initialization** | Run `rac init ./my-agent --agent billing-bot` or `rac scan ./my-agent --agent billing-bot` to discover Python, SQL, MCP, and secret surfaces and export `rac.yaml`. |
| **GitOps Policy-as-Code across environments** | Version policies in `rac.yaml`, diff against live graphs, and import into staging/prod as `proposed` grants for human sign-off. |

---

## How It Works

```mermaid
flowchart LR
    A["1. Discover<br/>rac scan / mcp-proxy --auto-propose"] -->|status = proposed| B["2. Human Review<br/>PermissionGraph.approve_grant"]
    B -->|SPARQL Invariants Pass| C["3. Temporal Grant Node<br/>Oxigraph RDF Store"]
    C -->|can_act / @rac.guard / mcp-proxy| D["4. Deterministic Enforcement<br/>Allow / Deny / Shadow"]
    C -->|Append-Only History| E["5. Audit & Time-Travel<br/>rac history / JSONL Audit"]
```

1. **10-Category Resource Vocabulary:** Every resource maps to a canonical IRI under `urn:agent-rac/resource/<category>/<id>`: `code`, `table`, `doc`, `mcp`, `api`, `queue`, `secret`, `infra`, `user`, `agent` (plus custom categories).
2. **6-Tier Action Lattice:** `read < propose < execute < write < delete < admin` with automatic alias normalization (`select` → `read`, `call` → `execute`, `insert`/`update` → `write`, `drop` → `delete`, etc.).
3. **Immutable Temporal Grants:** Grants are stored as RDF nodes (`urn:agent-rac/grant/{uuid}`) with `effectiveFrom` and optional `effectiveUntil`. Revoking or editing closes the old window and appends a new node linked via `supersedes` — triples are never deleted.

---

## Installation

### Prerequisites

- **Python 3.12+** (required for the library, CLI, and MCP proxy)
- **Docker & Docker Compose** (optional — to run a standalone Oxigraph SPARQL server)

### 1. Install the Python Library & `rac` CLI

```bash
# From PyPI (core library + CLI + embedded Oxigraph + MCP proxy)
pip install agent-rac

# Or directly from GitHub main
pip install "agent-rac @ git+https://github.com/purvapande/agent-rac.git"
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
pip install -e ".[dev]"
```

### 3. Optional Standalone Oxigraph Server (Docker Compose)

Agent RAC uses an embedded Oxigraph store by default (`OXIGRAPH_STORE_PATH`), or you can run a shared Oxigraph HTTP SPARQL server via Docker Compose:

```bash
docker compose up -d
# Point Agent RAC at the shared store:
export PERMISSION_STORE_URL=http://localhost:7878
```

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

### Step 3: Approve a grant in Python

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
    execution_mode="standing",  # required: the approver always chooses explicitly
)
```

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
- **Auto-propose mode (`--auto-propose`):** Automatically stages denied calls as `status="proposed"` Grant Nodes in Oxigraph so humans can review and approve them.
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
| `rac ui [--port 8787] [--scan-root <dir>] [--signing-key <pem>]` | Launch the zero-dependency embedded Local UI (**Onboarding Wizard** with MCP tool discovery, file access and codebase parsing, Approval Queue, Active Grants, History & Time-Travel Simulator, and **Agent Activity** with a telemetry scan that finds tool calls Agent RAC never checked). |
| `rac keygen [--encrypt] [--out-private <pem>] [--out-public <pem>]` | Generate an Ed25519 approver keypair (mode `0600`) for cryptographically signed approvals and signed revocation lists. |
| `rac init [scope] [--agent <id>]` | Zero-to-policy initialization: scans a mapped directory, stages `proposed` grants, exports `rac.yaml`, and prints Shadow Mode proxy commands. |
| `rac scan <scope> --agent <id>` | Scan Python, SQL, MCP configs, and secrets; stage `proposed` grants; optionally write `rac.yaml` and `rac-risk-report.md`. |
| `rac check --agent <id> --action <act> --resource <res>` | Evaluate access (exits `0` on allow, `1` on deny). Supports `--on-behalf-of`, `--at`, `--require-signed`, `--trusted-pubkeys`, and `--max-ttl`. |
| `rac history [--subject <id>] [--as-of <ISO-8601>] [--grant-id <id>]` | Inspect point-in-time grant state or trace a grant's full `supersedes` lineage. |
| `rac export --out rac.yaml [--include-history]` | Export grants from Oxigraph to declarative `rac.yaml`. |
| `rac import rac.yaml [--proposed-by <id>]` | Import `rac.yaml` declarations as `status="proposed"` grants (never auto-approves). |
| `rac mcp-proxy --agent <id> --server <name> -- <cmd...>` | Run the drop-in stdio MCP Policy Proxy with optional `--require-signed`, `--max-ttl`, and `--audit-jsonl`. |

```bash
# Examples
rac ui --scan-root ./my_agent_repo
rac keygen --encrypt --out-private ~/.rac/approver.priv.pem --out-public ~/.rac/approver.pub.pem
rac check --agent billing-bot --action read --resource table/orders --require-signed --trusted-pubkeys ~/.rac/approver.pub.pem
rac history --subject agent:billing-bot --as-of 2026-06-01T12:00:00Z
rac export --out rac.yaml
rac import rac.yaml --proposed-by ci-pipeline
```

### 4. Cryptographically Signed Approvals (Ed25519)

When an agent runs on the same machine as the permission store, enable **Ed25519 signed approvals** so enforcement (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`) verifies every approval and revocation against trusted **public keys** only:

```bash
# 1. Generate a passphrase-encrypted Ed25519 approver keypair
rac keygen --encrypt \
  --out-private ~/.rac/approver.priv.pem \
  --out-public ~/.rac/approver.pub.pem

# 2. Enforce fail-closed (enforcement holds ONLY the public key!)
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=~/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_MAX_APPROVAL_TTL_SECONDS=3600

# 3. Sign approvals & revocations in the local UI
rac ui --store ./perm-store --signing-key ~/.rac/approver.priv.pem
```

Any unsigned grant, rogue approval, stripped expiry date, duplicate injected triple, or deleted/rolled-back revocation is automatically denied. See [`SECURITY.md`](SECURITY.md) for the complete threat model.

### 4b. Compile Grants to Native Executor Controls (`rac compile`)

Instead of relying solely on argument parsing for free-form SQL or shell tools, compile active approved (and Ed25519-verified) grants directly into native executor controls with zero parser mismatch:

```bash
# Least-privilege PostgreSQL role DDL (GRANT SELECT/INSERT/UPDATE/DELETE + REVOKE on audit_log)
rac compile --agent billing-bot --target postgres --store ./perm-store --require-signed --out billing.sql

# Outbound HTTP proxy allowlist JSON (for Envoy, Squid, Cilium, or egress proxies)
rac compile --agent billing-bot --target egress --store ./perm-store --require-signed

# Read-only / read-write Docker bind mounts from approved code/* grants
rac compile --agent billing-bot --target docker-mounts --workspace-root . --store ./perm-store
```

**Docker mount limitations.** A bind mount exposes everything inside the mounted directory, so `docker-mounts` refuses (exit code 2) to mount any directory that contains a sensitive file (for example `.env` or `.ssh/id_rsa`) and any sensitive file itself. Mount the safe files individually (`code/src/main.py`) or hide the sensitive paths with an overlay/tmpfs. Only resources of the form `code/<path>` (lowercase, no `.`/`..`/empty segments, no trailing slash) are compiled; everything else is ignored. PostgreSQL table grants accept only `table` or `schema.table`; names with three or more parts or any system schema (`pg_*`, `information_schema`) are never compiled, and the generated DDL starts with `\set ON_ERROR_STOP on` so run it with `psql`.

### 5. Installing the `rac-scope-discovery` Agent Skill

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

### Local JSONL Audit Telemetry

```python
from agent_rac import RacGuard
from agent_rac.integrations import (
    JsonlAuditSink,
    MultiAuditSink,
    make_guard_audit_hook,
)

sink = MultiAuditSink([JsonlAuditSink("./rac-audit.jsonl")])
rac = RacGuard(graph, agent_id="billing-bot", audit_hook=make_guard_audit_hook(sink))
```

`rac mcp-proxy` automatically enables JSONL audit logging via `AGENT_RAC_AUDIT_JSONL_PATH` or `--audit-jsonl`.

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
| `AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` | Comma-separated paths/PEMs of trusted Ed25519 approver public keys for signature & revocation-list verification. | *(unset)* |
| `AGENT_RAC_REQUIRE_SIGNED_APPROVALS` | Fail closed (`true`) if no trusted approver public keys are configured or any approval is unsigned. | `false` (auto `true` if keys set) |
| `AGENT_RAC_MAX_APPROVAL_TTL_SECONDS` | Optional maximum allowed TTL in seconds for signed approvals; grants without a bounded TTL or exceeding this cap are denied. | *(unset)* |
| `AGENT_RAC_SCAN_ROOT` | Optional sandbox root directory enabling the Directory Explorer in `rac ui`. | *(unset — disabled)* |
| `AGENT_RAC_AUDIT_JSONL_PATH` | Optional JSONL file path for automatic `rac mcp-proxy` audit telemetry. | *(unset)* |

---

## Open Source vs. Enterprise Edition

This repository (`agent-rac`) is the **Apache 2.0 Open Source** core engine + embedded local UI (`rac ui`). **Agent RAC Enterprise** builds on top of this engine with multi-user organizational governance, SSO, ChatOps, and compliance integrations:

| Capability | Open Source (Apache 2.0) | Enterprise Edition |
| --- | --- | --- |
| Temporal RDF Permission Graph & Time-Travel (`can_act`, `rac history`) | Included | Included |
| Ed25519 Cryptographically Signed Approvals & Signed Monotonic Revocation List | Included | Included |
| Embedded Local UI (`rac ui`): Approval Queue, Active Grants, Time-Travel Simulator | Included (single-user) | Included (multi-user) |
| 5-Step Onboarding Wizard (agent profile, live MCP tool lists, file and folder access, codebase tool tree, Sample Agent) | Included | Included |
| Python `@rac.guard` SDK & HMAC-SHA256 Capability Tokens | Included | Included |
| Drop-in `rac mcp-proxy` (`enforce`, `shadow`, `--auto-propose`) | Included | Included |
| Core Safety Invariants (`no-self-escalation`, `no-audit-tampering`, `no-lethal-trifecta`) | Included | Included |
| Agent Framework Adapters (LangGraph, CrewAI, ADK, OpenAI, PydanticAI) | Included | Included |
| `rac.yaml` Policy-as-Code & Python/SQL/MCP Scanner | Included | Included |
| Local JSONL Audit Sink | Included | Included |
| Multi-User Next.js Control Plane & FastAPI Admin API (`rac serve`) | — | Enterprise |
| Multi-Team RBAC (`Teams`, `Users`, `User Types`, `Resource Groups`) | — | Enterprise |
| Named Owners, Multi-Level Escalation Chains (`L1 → L2 → L3`) & SLA Timers | — | Enterprise |
| Separation-of-Duties Invariant & Strict Owner Approval | — | Enterprise |
| Enterprise SSO (OIDC / JWKS) | — | Enterprise |
| Slack & Microsoft Teams Interactive ChatOps Approvals | — | Enterprise |
| OpenTelemetry & Signed SIEM Webhook Exporters | — | Enterprise |
| Polyglot Tree-sitter AST Scanner (TS/JS, Go, Java, Rust, C#, HCL, Bash) | — | Enterprise |

---

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

## Documentation

- [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Detailed installation guide, step-by-step tutorials, custom categories/invariants, and deployment.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Deep dive into Temporal RDF Grant Nodes, Ed25519 signed approvals, the 10-category vocabulary, 6-tier action lattice, SPARQL invariants, and enforcement internals.
- [`SECURITY.md`](SECURITY.md) — Security policy, vulnerability reporting, and explicit threat model.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Development setup, code style, and pull request guidelines.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
