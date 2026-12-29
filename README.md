# Agent RAC

**Default-deny, auditable access control for AI agents.**

Agent RAC gives AI developers and platform engineers a deterministic permission layer for autonomous agents — backed by a temporal RDF/SPARQL graph ([Oxigraph](https://github.com/oxigraph/oxigraph)), SPARQL safety invariants, declarative `rac.yaml` Policy-as-Code, an embedded Local UI (`rac ui`), a Python `@rac.guard` SDK, Ed25519 cryptographically signed approvals, and a drop-in MCP Policy Proxy (`rac mcp-proxy`).

> **Core rule:** Everything is **deny-by-default**. Agents can *propose* permissions (or have them discovered via `rac scan` or `rac ui`), but **only humans can approve** them — with optional expiration TTLs, `Auto` vs. `Review` execution modes, immutable history, and automatic safety invariant checks.

- **License:** [Apache 2.0](LICENSE)
- **Getting Started & Integration Guide:** [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)
- **Architecture & Internals:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Security & Threat Model:** [`SECURITY.md`](SECURITY.md)

---

## Why Agent RAC?

| Problem | How Agent RAC Solves It |
| --- | --- |
| **Lock down MCP servers without changing server code** | Wrap any stdio or HTTP/SSE MCP server with `rac mcp-proxy`. Unauthorized tools are hidden from `tools/list`, and `tools/call` is enforced down to per-operation modes (`Read` · `Create` · `Update` · `Delete`) and parameter limits (e.g. `amount <= 20`, `code contains my-worker`). |
| **Gate local files and codebases** | Grant directory/file `Read` · `Edit` · `Delete` (automatically excluding `.env` and keys), control local/GitHub codebase capabilities, and compile read-only / read-write container bind mounts via `rac compile --target docker-mounts`. |
| **Enforce workflow & cross-agent dependencies (not self-reported)** | Require that a prior step succeeded in the current run (optionally binding returned fields like `order_id`), or gate an action on another agent's recorded activity or status (`active`, `inactive`, `has_active_run`). Outcomes are recorded by the trusted enforcement layer, never self-reported by the agent. |
| **Control `Auto` vs. `Review` with a live Approval Queue** | Set each permission to **`Auto`** (standing grant) or **`Review`** (`require_human_approval`). Paused runtime calls appear in the live **Approval Queue** (`Approve Once`, `Approve & Switch to Auto`, or `Deny`) and log immutably to both the run activity graph and the decision log. |
| **Scope SQL databases & compile native executor controls** | Discover SQL/Prisma/ORM schemas from your codebase, enforce column allowlists at query time with `ScopedSession` (`pglast`), or compile verified grants directly into native PostgreSQL roles, egress allowlists, and Docker bind mounts. |
| **Block unsafe combinations & prevent malformed graph state** | Per-agent **Data-Leak Protection** and built-in SPARQL invariants block self-escalation, audit tampering, and sensitive-read + egress combinations. Pre-commit **SHACL-aligned shape validation** (`rac doctor`) and an immutable **Errors** log catch structural issues before they land, alongside a read-only **Graph Inspector** (`rac inspect`). |
| **Audit every decision, time-travel, & verify OTel coverage** | Every allow, deny, and human approval is written to a hash-chained JSONL Decision Log (`rac decisions`, `rac decision <id>`). Grants are append-only (`can_act(..., at=timestamp)`), and **Telemetry Scan** compares OpenTelemetry traces against decisions to catch unguarded calls that bypassed Agent RAC. |

---

## How It Works

```mermaid
flowchart LR
    A["1. Discover & Configure<br/>rac ui (6-step) / rac scan / rac.yaml"] -->|Set Permissions| B["2. Validate & Commit<br/>SHACL Shapes + SPARQL Invariants + Ed25519"]
    B --> C["3. Temporal Grant Graph<br/>Oxigraph RDF Store"]
    C -->|@rac.guard / rac mcp-proxy / rac compile| D["4. Deterministic Enforcement<br/>Allow / Review / Deny / Shadow"]
    D -->|Review mode| E["5. Live Approval Queue<br/>Approve Once / Switch to Auto / Deny"]
    D -->|Trusted Activity + Hash-Chained Log| F["6. Audit & Debug<br/>Decisions / Time-Travel / OTel Scan / rac inspect"]
```

1. **10-Category Resource Vocabulary:** Every resource maps to a canonical key under `<category>/<id>`: `code`, `table`, `doc`, `mcp`, `api`, `queue`, `secret`, `infra`, `user`, `agent` (plus custom categories).
2. **6-Tier Action Lattice:** `read < propose < execute < write < delete < admin` with automatic verb normalization (`select` → `read`, `call` → `execute`, `insert`/`update` → `write`, `drop` → `delete`).
3. **Immutable Temporal Grants:** Grants are stored as RDF nodes (`urn:agent-rac/grant/{uuid}`) with `effectiveFrom` and optional `effectiveUntil`. Revoking or editing a grant closes the old window and appends a new node linked via `supersedes` — history is never overwritten.

---

## Installation

Requires **Python 3.12+**.

```bash
# Core library, CLI, embedded Oxigraph store, Local UI, and MCP proxy
pip install agent-rac

# Optional: add Tree-sitter polyglot scanner support (TS/JS, Go, Java, Rust, C#, HCL, Bash)
pip install "agent-rac[polyglot]"
```

Verify installation:

```bash
rac --help
```

To install from source for local development:

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,polyglot]"
```

---

## 2-Minute Quickstart: Embedded Local UI (`rac ui`)

Launch the zero-dependency local console (no Node.js or Docker required):

```bash
rac ui --store ./perm-store --approver human:alice
```

Open **`http://127.0.0.1:8787`** and paste the session unlock token printed in your terminal. From the UI you can:

1. **Onboard or Edit an Agent (`+ Onboard Agent`):** Unified 6-step flow (**Agent** → **MCP Connectors** → **Files & Folders** → **Codebases** → **Grant Duration** → **Review & Apply**):
   - **Agent:** Configure profile details and per-agent **Data-Leak Protection**.
   - **MCP Connectors:** Auto-detects installed agent platforms (Antigravity, Claude Desktop/Code, Cursor, OpenClaw, Grokbot, Codex CLI, Windsurf, VS Code, Gemini CLI, OpenCode, Cline, Roo Code, Goose, Continue.dev, Zed), loads tool schemas, and lets you configure per-operation `Read` · `Create` · `Update` · `Delete` modes, `Auto` / `Review` execution mode, and a unified **Rules** drawer (`Parameter Limits` + `Workflow & Agent Dependencies`).
   - **Files & Folders:** Pick folders with the native OS picker (`+ Add Folder`), expand the tree, and toggle `Read` · `Edit` · `Delete` and `Auto` / `Review` per folder or file (sensitive files like `.env` and keys are excluded from folder grants).
   - **Codebases:** Connect a **Local Codebase** or **Cloud (GitHub)** repository, toggle granular codebase capabilities, and discover SQL/Prisma/ORM tables and column scopes.
   - **Grant Duration & Review:** Set expiry windows per permission (or bulk-apply), review the grouped summary, click **Set Permissions**, and copy ready-to-use connection snippets (MCP Proxy, Python Frameworks, Custom Python, SQL/Database, CLI/Polyglot).
2. **Manage & Monitor:** Use the **Approval Queue** (live paused `Review` runtime requests with **Approve Once**, **Approve & Switch to Auto**, and **Deny**), **Agents**, **Permissions** (`By Agent` | `By Resource` with inline `+ Add Agent`), **Activity & History** (`Agent Activity` + Telemetry Scan, `Decisions`, `History & Time-Travel`, `Live Runs`), and **Errors** (append-only SHACL shape, SPARQL invariant, and health-check log).

---

## Enforcing Permissions at Runtime

Choose the enforcement surface that matches your agent stack (see [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) for complete examples):

### 1. Drop-In MCP Policy Proxy (`rac mcp-proxy`)

Gate any MCP client (**Antigravity, Claude Desktop/Code, Cursor, OpenClaw, Grokbot, Codex CLI, LangGraph, CrewAI, ADK**) with zero changes to the upstream MCP server by wrapping its command in your MCP config:

```json
{
  "mcpServers": {
    "github": {
      "command": "rac",
      "args": [
        "mcp-proxy",
        "--agent", "dev-assistant",
        "--server", "github",
        "--store", "./perm-store",
        "--mode", "enforce",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

- Use `--mode shadow` first to observe live traffic and log would-be denials without blocking. Add `--auto-propose` to stage `proposed` grants for the denied calls.
- Enforces `tools/list` filtering, `tools/call` per-operation scopes, parameter ABAC constraints, derived file/HTTP/SQL arguments, and `Review` (`require_human_approval`, JSON-RPC `-32004`).

### 2. Python Framework Adapters (`agent_rac.integrations`)

Wrap tool lists for **LangChain / LangGraph**, **CrewAI**, **OpenAI Agents SDK**, **PydanticAI**, or **Google ADK** in a few lines:

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard
from agent_rac.integrations import (
    guard_tools,
    make_adk_before_tool_callback,
    make_openai_tool_guardrail,
)

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="support-agent", mode="enforce")

# Wrap LangChain, CrewAI, OpenAI, or PydanticAI tools
safe_tools = guard_tools(my_tools, graph, agent_id="support-agent")

# Google ADK before_tool_callback
adk_callback = make_adk_before_tool_callback(rac)

# OpenAI Agents SDK tool guardrail
openai_guardrail = make_openai_tool_guardrail(rac)
```

### 3. Custom Python Tools (`@rac.guard`) & SQL Column Scope (`ScopedSession`)

Decorate sync or async functions with deterministic argument extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`):

```python
from pathlib import Path
from agent_rac import PermissionGraph, RacGuard, extract_sql_resource

graph = PermissionGraph(store_path=Path("./perm-store"))
rac = RacGuard(graph, agent_id="billing-bot", mode="enforce")

@rac.guard(extractor=extract_sql_resource())
def run_query(query: str) -> list[dict]:
    return execute_sql(query)
```

To hand one approved call to another process, mint a short-lived, single-use HMAC token with `issue_capability_token` and check it with `verify_capability_token`.

For SQL column-level enforcement, wrap your Postgres/DB-API connection with `ScopedSession` from `agent_rac.column_scope` (parses queries with PostgreSQL's own `pglast` parser and refuses unlisted columns and admin logins).

### 4. Compile Grants to Native Executor Controls (`rac compile`)

Compile verified grants directly into native infrastructure controls with zero argument-parser mismatch:

```bash
# Least-privilege PostgreSQL role & column DDL (run with psql)
rac compile --agent billing-bot --target postgres --store ./perm-store --out billing.sql

# Outbound HTTP proxy allowlist JSON (Envoy, Squid, Cilium, egress proxies)
rac compile --agent billing-bot --target egress --store ./perm-store

# Read-only / read-write Docker bind mounts from approved code/* grants
rac compile --agent billing-bot --target docker-mounts --workspace-root . --store ./perm-store
```

### Out of Scope: Raw Terminal & Shell Execution

Agent RAC intentionally treats **free-form terminal / shell execution** as **out of scope**. Arbitrary CLI binaries (`sh`, `git`, `find`, `pytest`, `npm`, etc.) have complex flag parsers, environment hooks, and workspace config files that cannot be safely constrained by command-line string parsing alone.

- For sensitive or external actions (databases, APIs, GitHub, cloud, files), expose **structured MCP tools** or **`@rac.guard`-wrapped functions** so Agent RAC enforces deterministic grants and parameter limits.
- When an agent needs a local shell to run builds or tests, isolate it in an **OS/container sandbox** (e.g., `rac compile --target docker-mounts`, `--network=none`, and zero credentials in the container environment).

---

## Cryptographically Signed Approvals (Ed25519)

When an agent runs on the same machine as the permission store, enable **Ed25519 signed approvals** so enforcement verifies every approval and revocation against trusted **public keys** only:

```bash
# 1. Generate a passphrase-encrypted Ed25519 keypair (private key mode 0600)
rac keygen --encrypt \
  --out-private ~/.rac/approver.priv.pem \
  --out-public ~/.rac/approver.pub.pem

# 2. Enforce fail-closed (enforcement holds ONLY the public key)
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=~/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_MAX_APPROVAL_TTL_SECONDS=3600

# 3. Sign approvals & revocations in the local UI
rac ui --store ./perm-store --signing-key ~/.rac/approver.priv.pem
```

Any unsigned grant, forged approval, stripped expiry date, duplicate injected triple, or deleted/rolled-back revocation is automatically denied. See [`SECURITY.md`](SECURITY.md) for the full threat model.

---

## CLI Reference (`rac`)

| Command | Purpose |
| --- | --- |
| `rac ui [--port 8787] [--store <dir>] [--scan-root <dir> \| --no-scan-root] [--signing-key <pem>]` | Launch the embedded Local UI (workspace access is enabled on the current directory by default; pass `--no-scan-root` to disable). |
| `rac scan <scope> --agent <id> [--yaml-out rac.yaml] [--report-out report.md]` | Scan Python/polyglot code, SQL, MCP configs, and secrets; score risk and stage `proposed` grants. |
| `rac init [scope] [--agent <id>]` | Zero-to-policy initialization: scans a directory, stages proposals, exports `rac.yaml`, and prints shadow proxy commands. |
| `rac check --agent <id> --action <act> --resource <res>` | Evaluate access (`0` = allow, `1` = deny). Supports `--on-behalf-of`, `--at`, `--require-signed`, `--trusted-pubkeys`, and `--max-ttl`. |
| `rac mcp-proxy --agent <id> --server <name> -- <cmd...>` | Run the drop-in stdio MCP Policy Proxy (`--mode enforce\|shadow`, `--require-signed`, `--max-ttl`, `--audit-jsonl`). |
| `rac compile --agent <id> --target <postgres\|egress\|docker-mounts>` | Compile verified grants into native PostgreSQL DDL, egress allowlist JSON, or safe Docker bind mounts. |
| `rac doctor [--store <dir>] [--json]` | Run SHACL-aligned structural & referential health checks on the permission graph and show recent validation errors. |
| `rac inspect [--store <dir>] [--port 8799]` | Launch the read-only local RDF Graph Inspector (`Store.read_only`) to visually debug nodes, edges, and quads alongside live processes. |
| `rac history [--subject <id>] [--as-of <ISO-8601>] [--grant-id <id>]` | Inspect point-in-time grant state or trace a grant's `supersedes` lineage. |
| `rac decisions [--agent <id>]` / `rac decision <id>` | List recent access decisions or inspect the exact reason codes and integrity of a decision ID. |
| `rac export --out rac.yaml [--include-history]` | Export grants from Oxigraph to declarative `rac.yaml`. |
| `rac import rac.yaml [--proposed-by <id>]` | Import `rac.yaml` declarations as `status="proposed"` grants (never auto-approves). |
| `rac keygen [--encrypt] [--out-private <pem>] [--out-public <pem>]` | Generate an Ed25519 approver keypair for cryptographically signed approvals and revocation lists. |

---

## Configuration

| Environment Variable | Description | Default |
| --- | --- | --- |
| `PERMISSION_STORE_URL` | Remote Oxigraph HTTP SPARQL endpoint (use `docker compose up -d` to share one store across `rac ui` and live agents). | *(unset)* |
| `OXIGRAPH_STORE_PATH` | Local directory for the embedded Oxigraph store. | `/data/oxigraph` |
| `IRI_BASE_URL` | Base IRI namespace for RDF permission graph nodes. | `urn:agent-rac` |
| `AGENT_RAC_SCAN_ROOT` | Workspace root directory for `rac ui` file & codebase browsing. | Current working directory |
| `AGENT_RAC_WORKSPACE_ROOT` | Workspace root used to normalize relative vs. external `code/@abs/...` file paths. | Process startup directory |
| `AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` | Comma-separated paths/PEMs of trusted Ed25519 approver public keys. | *(unset)* |
| `AGENT_RAC_REQUIRE_SIGNED_APPROVALS` | Fail closed (`true`) unless all active approvals and revocations are signed by a trusted key. | `false` (auto `true` if keys set) |
| `AGENT_RAC_MAX_APPROVAL_TTL_SECONDS` | Maximum allowed TTL in seconds for signed approvals. | *(unset)* |
| `AGENT_RAC_DECISION_LOG_PATH` | Path to the hash-chained JSONL decision log. | `~/.agent_rac/decisions.jsonl` |
| `AGENT_RAC_AUDIT_JSONL_PATH` | Optional JSONL sink path for `rac mcp-proxy` audit telemetry. | *(unset)* |

---

## Try the 5-Minute Billing Agent Demo

Run the self-contained, zero-API-key demo in [`examples/billing-agent-poc/`](examples/billing-agent-poc/README.md):

```bash
python examples/billing-agent-poc/run_demo.py
```

---

## Bundled Agent Skill (`rac-scope-discovery`)

Install [`skills/rac-scope-discovery`](skills/rac-scope-discovery/SKILL.md) into your coding agent (**Antigravity**, **Claude Code**, **Cursor**, or **GitHub Copilot**) to scan repositories, flag unsafe findings, stage `proposed` grants, and wire `@rac.guard` / `rac mcp-proxy`:

```bash
# Example for Antigravity
mkdir -p ~/.gemini/antigravity/skills/rac-scope-discovery
cp -r skills/rac-scope-discovery/* ~/.gemini/antigravity/skills/rac-scope-discovery/
```

---

## GitHub Action (`rac-scan`)

Run automated permission discovery and PR risk reports on every pull request:

```yaml
- uses: purvapande/agent-rac/.github/actions/rac-scan@main
  with:
    scope: ./src
    agent-id: billing-bot
    fail-on-critical: "true"
    post-pr-comment: "true"
```

---

## Development & Testing

```bash
pip install -e ".[dev,polyglot]"
ruff check src tests
pytest -v
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
