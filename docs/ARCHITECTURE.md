# Agent RAC v0.2 Architecture

Agent RAC is an Apache 2.0, **default-deny**, auditable authorization and governance engine for AI agents, backed by an RDF/SPARQL permission graph ([Oxigraph](https://github.com/oxigraph/oxigraph)).

Every permission grant is modeled as an immutable, reified **Temporal RDF Grant Node** with full human-approval attribution, lifecycle transitions, and SPARQL-enforced safety invariants.

---

## High-Level System Overview

```mermaid
flowchart LR
    subgraph Discovery["1. Discovery & Policy-as-Code"]
        SCAN["rac scan\n(Python / SQL / MCP / Secrets)"]
        YAML["rac.yaml\n(Policy-as-Code)"]
        SKILL["rac-scope-discovery\nAgent Skill"]
    end

    subgraph ControlPlane["2. Temporal Permission Graph & Governance"]
        OXI[("Oxigraph RDF/SPARQL\nTemporal Grant Nodes")]
        INV["Pluggable SPARQL\nSafety Invariants"]
        API["FastAPI Admin API\n(:8000)"]
        UI["Next.js Dashboard\nApproval Queue & Time-Travel (:3002)"]
    end

    subgraph Enforcement["3. Runtime Enforcement Surfaces"]
        GUARD["Python @rac.guard\n(Static & Dynamic Extractors)"]
        TOK["HMAC-SHA256 Scoped\nCapability Tokens"]
        PROXY["Drop-in rac mcp-proxy\n(stdio / HTTP JSON-RPC)"]
    end

    SCAN -->|"stage status=proposed"| OXI
    YAML -->|"rac import (proposed)"| OXI
    SKILL --> SCAN
    OXI <--> INV
    API <--> OXI
    UI <--> API
    OXI -->|"can_act(agent, action, resource, at)"| GUARD
    OXI -->|"can_act()"| PROXY
    GUARD <--> TOK
```

---

## 1. Reified Temporal RDF Grant Nodes & Append-Only History

Rather than mutating bare `(subject, action, resource)` triples in place, Agent RAC v0.2 represents every authorization decision as a reified RDF **Grant Node** (`agent_rac.grants.GrantNode`) stored in named graph `<urn:agent-rac/permissions>`:

- **Node IRI**: `urn:agent-rac/grant/{uuid}` (respecting `IRI_BASE_URL`, defaulting to `urn:agent-rac`).
- **Core Properties**:
  - `subject` (e.g. `agent:billing-bot`, `user:alice`)
  - `action` (normalized via the 6-tier action lattice)
  - `resource` (canonical `<category>/<identifier>` key)
  - `sensitivity` and `risk_level` (`low`, `medium`, `high`, `critical`)
  - `evidence` (source file/line, SQL query, MCP tool, or policy file provenance)
  - `on_behalf_of` (optional human delegator for least-privilege delegation intersection)
- **Append-Only Lifecycle**:
  - `proposed` -> staged by `rac scan`, `rac import`, `rac mcp-proxy --auto-propose`, or `GrantStore.propose_grant()`. Never grants access on its own.
  - `approved` -> stamped with human `approved_by` and `approved_at` (plus optional `effective_from` / `effective_until` time bounds). Every approval runs the full SPARQL safety invariant suite; any blocking violation rolls back the mutation.
  - `rejected` -> stamped with `rejected_by`, `rejected_at`, and `reason`.
  - `revoked` -> stamped with `revoked_by`, `revoked_at`, and `reason`. Prior triples are **never deleted**; history remains append-only and auditable.
- **Lineage & Time-Travel**:
  - Replacing or modifying an active grant creates a new Grant Node linked via `supersedes` (`get_supersedes_chain(grant_id)`).
  - Point-in-time queries (`graph.can_act(..., at=timestamp)` and `graph.list_grants(as_of=timestamp)`) reconstruct exact historical permissions as of any ISO-8601 timestamp.
- **Named Owners & Multi-Level Escalation Chains**:
  - Each grant can define ordered `EscalationLevel` RDF nodes (`urn:agent-rac/grant/{uuid}/escalation/{level}`) with one or more human/team `owners` (`user:*` / `team:*`), optional `slaSeconds`, and an `autoEscalate` on/off toggle.
  - Manual escalations (with comments) and swept auto-escalations append immutable `EscalationEvent` RDF nodes (`urn:agent-rac/grant/{uuid}/escalation-event/{uuid}`). `GrantNode.active_escalation(at=...)` deterministically computes the active tier, owners, and SLA status without waiting on a background worker.

---

## 2. 10-Category Enterprise Vocabulary & 6-Tier Action Lattice

Defined in `agent_rac.vocabulary`, Agent RAC standardizes heterogeneous agent touchpoints into a canonical, extensible taxonomy (`VocabularyRegistry` / `VOCABULARY`):

### 10 Enterprise Resource Categories

| Category | Aliases | Default Sensitivity | Examples |
| --- | --- | --- | --- |
| `code` | `file`, `src`, `module` | `internal` | `code/src/payments/ledger.py` |
| `table` | `db`, `database` | `confidential` | `table/public.orders` |
| `doc` | `corpus`, `vector`, `extraction`, `dictionary` | `internal` | `doc/runbooks/oncall.md` |
| `mcp` | `tool` | `internal` | `mcp/github/create_issue` |
| `api` | `http`, `endpoint` | `internal` | `api/api.stripe.com/v1/charges` |
| `queue` | `channel`, `topic` | `internal` | `queue/events.billing` |
| `secret` | `cred`, `credential` | `restricted` | `secret/STRIPE_API_KEY` |
| `infra` | `script`, `shell`, `command` | `restricted` | `infra/deploy/prod-cluster` |
| `user` | `team`, `org`, `role`, `feature`, `group` | `control_plane` | `user/team:platform` |
| `agent` | — | `control_plane` | `agent/billing-bot` |

Enterprises can register custom categories (`register_category(...)`) and custom action aliases (`register_action_alias(...)`) at startup.

### 5 Sensitivity Levels

`public` (1) < `internal` (2) < `confidential` (3) < `restricted` (4) < `control_plane` (5)

### 6-Tier Action Lattice

Actions are ordered from weakest to strongest, so a stronger grant automatically satisfies weaker requirements (`action_satisfies(granted, required)`):

```text
read (1) < propose (2) < execute (3) < write (4) < delete (5) < admin (6)
```

Common domain verbs automatically normalize into the lattice (for example: `select`/`get`/`list` -> `read`; `draft`/`submit` -> `propose`; `call`/`invoke`/`run` -> `execute`; `insert`/`update`/`post`/`send` -> `write`; `drop`/`remove`/`purge` -> `delete`; `approve`/`grant`/`revoke`/`manage` -> `admin`).

---

## 3. Pluggable SPARQL Safety Invariants

Defined in `agent_rac.invariants`, `InvariantRegistry` (global singleton `INVARIANTS`) executes SPARQL `ASK` queries and Python validators over the Oxigraph store on every grant approval and mutation. Any failing invariant with `severity="block"` raises `PermissionInvariantViolation` and prevents the unsafe state from committing.

### Built-in Invariant Packs

1. **`no-self-escalation`**: Blocks any agent from holding `write`, `delete`, or `admin` access to permission-graph resources (`permissions/*`), approving feature grants, appearing as `approved_by` on any Grant Node, or appearing as an `escalation/prop/owner` at any escalation level. Only human/team principals may own or approve grants.
2. **`no-audit-tampering`**: Blocks any agent from holding `write`, `delete`, or `admin` access to audit logs or audit trails (`audit/*`, `table/audit*`, etc.).
3. **`no-lethal-trifecta`**: Detects and blocks the classic exfiltration combination where a single agent simultaneously holds active access to **sensitive/secret data** (`secret/*` or `confidential`/`restricted` tables) **and** **external egress** (`api/*`, `queue/*`, or external messaging MCP tools).
4. **`separation-of-duties`**: Prevents the same principal from both proposing (`proposed_by`) and approving (`approved_by`) the same Grant Node, enforcing dual-control governance.

Custom enterprise invariants can be registered via `INVARIANTS.register(InvariantSpec(name=..., check=sparql_or_callable, severity="block" | "warn"))`.

---

## 4. Declarative `rac.yaml` Policy-as-Code

Implemented in `agent_rac.policy_yaml`, Agent RAC bridges GitOps workflows and the live Oxigraph permission graph:

- **`rac export --out rac.yaml`** (`export_graph_to_yaml`): Serializes active grants (and optionally historical revoked/rejected grants with `--include-history`) into a clean, version-controllable `rac.yaml` specification.
- **`rac import rac.yaml`** (`import_yaml_as_proposals`): Validates the YAML schema via Pydantic (`PolicySpec`) and stages every grant strictly as `status="proposed"`. Importing a file **never** auto-approves permissions — human sign-off and SPARQL invariant checks remain mandatory.
- **`diff_yaml_against_graph`**: Computes added, removed, and modified grants between a Git-tracked `rac.yaml` and the live Oxigraph store for CI drift checks.

---

## 5. Runtime Enforcement Surfaces

Agent RAC provides three complementary enforcement mechanisms sharing the same `PermissionGraph.can_act()` decision engine:

### A. Python `@rac.guard` SDK (`agent_rac.guard`)
- `RacGuard(graph, agent_id, mode="enforce" | "shadow")` decorates both `def` and `async def` tool functions.
- Supports static `(action, resource)` pairs and deterministic dynamic extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`) that derive canonical resources directly from runtime arguments.
- **Declared-Intent Cross-Checking**: If an agent declares an intent that diverges from the deterministically extracted `(action, resource)`, `RacGuard` raises `IntentMismatchError`.
- **Shadow Mode**: Records would-be denials in `GuardEvent` audit streams without blocking execution during rollout.
- **Delegation**: Supports `on_behalf_of` (static or callable) to enforce intersection of agent and delegating user permissions.

### B. HMAC-SHA256 Scoped Capability Tokens (`agent_rac.tokens`)
- `issue_capability_token(...)` and `verify_capability_token(...)` mint and validate short-lived, tamper-evident tokens (`<base64url(payload)>.<base64url(signature)>`).
- Each token cryptographically binds `(agent_id, action, resource, args_hash, exp)` (plus optional `on_behalf_of`, `iat`, and `jti`).
- Downstream tool executors verify the token before executing privileged operations, deterministically rejecting expired tokens (`ExpiredTokenError`), invalid signatures, or argument tampering (`InvalidTokenError`).

### C. Drop-in MCP Policy Proxy (`agent_rac.mcp_proxy` & `rac mcp-proxy`)
- Sits transparently between any MCP host/client (Antigravity, Claude Desktop, Cursor, custom orchestrators) and an upstream MCP server over `stdio` (`StdioMcpTransport`) or HTTP (`HttpMcpTransport`).
- **`tools/list` Filtering**: Strips unauthorized tools from the catalog returned to the agent so it only sees tools it is allowed to invoke.
- **`tools/call` Interception**: Maps each tool call to `mcp/<server>/<tool>` (and inspects arguments for SQL/file/URL targets where applicable) and checks `graph.can_act()`.
- **Modes**:
  - `--mode enforce`: Returns a JSON-RPC authorization error (`-32003`) on denial.
  - `--mode shadow`: Logs the denial and forwards the call for safe observation.
  - `--auto-propose`: Automatically stages a `proposed` Grant Node in Oxigraph whenever an unauthorized tool call is observed, routing it directly to the Admin Dashboard Approval Queue.

---

## 6. Admin API & Next.js Dashboard

### FastAPI Admin API (`agent_rac.api`)
- Standalone ASGI app (`agent_rac.api.app:create_app`) or mountable FastAPI router (`create_permissions_router`).
- Exposes REST endpoints under `/api/permissions/*` for managing grants, proposals, approvals/rejections, revocations, manual escalations (`POST /grants/{id}/escalate`), escalation policy updates (`PATCH /grants/{id}/escalation`), auto-escalation sweeps (`POST /grants/escalations/sweep`), point-in-time history, `can_act` simulation, invariants, user types, resource groups, and teams, plus `/health` for container orchestration.
- Automatically streams grant lifecycle events (`grant.proposed`, `grant.approved`, `grant.superseded`, `grant.rejected`, `grant.revoked`, `grant.escalated`) to OpenTelemetry, JSONL, or SIEM webhooks when configured via `AGENT_RAC_AUDIT_JSONL_PATH`, `AGENT_RAC_SIEM_WEBHOOK_URL`, or `AGENT_RAC_OTEL_ENABLED`.
- Connects either to an embedded `pyoxigraph.Store` (`OXIGRAPH_STORE_PATH`) or a remote Oxigraph HTTP SPARQL server (`PERMISSION_STORE_URL`).

### Next.js Admin Dashboard (`dashboard/`)
- Runs on port `3002` and proxies `/api/*` requests to the FastAPI Admin API.
- **Approval Queue**: Displays pending `proposed` grants with risk badges, evidence snippets, multi-level owner escalation ladders (`L1 → L2 → L3`), SLA/escalated badges, escalation comment trails, one-click human Approve / Edit & Approve / Escalate (with comment) / Reject actions, an Escalation Settings modal (auto-escalate on/off + SLA minutes), and owner/escalated filters.
- **History & Time-Travel Simulator**: Lets security reviewers inspect append-only grant history, traverse `supersedes` lineage chains, view point-in-time snapshots (`as_of`), and simulate `can_act(agent, action, resource, at)` decisions before rolling out policy changes.

---

## 7. Deployment Topology

The included `docker-compose.yml` packages the full enterprise control plane into three services:

| Service | Image / Build | Port | Purpose |
| --- | --- | --- | --- |
| `oxigraph` | `ghcr.io/oxigraph/oxigraph:latest` | `7878` | Persistent RDF/SPARQL store (`oxigraph_data:/data`) |
| `api` | `./Dockerfile` (`python:3.12-slim`) | `8000` | FastAPI Admin API (`PERMISSION_STORE_URL=http://oxigraph:7878`) |
| `dashboard` | `./dashboard/Dockerfile` (`node:22-alpine`) | `3002` | Next.js Admin UI (`API_BASE_URL=http://api:8000`) |
