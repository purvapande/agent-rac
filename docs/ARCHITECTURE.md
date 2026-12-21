# Agent RAC Architecture

Agent RAC is an Apache 2.0, **default-deny**, auditable authorization engine for AI agents, backed by an RDF/SPARQL permission graph ([Oxigraph](https://github.com/oxigraph/oxigraph)) and optional **Ed25519 cryptographically signed approvals**.

Every permission grant is modeled as an immutable, reified **Temporal RDF Grant Node** with human-approval attribution, execution mode (`standing` / `Auto` vs. `require_human_approval` / `Review`), SPARQL safety invariants, optional SQL column scopes and parameter ABAC constraints, and tamper-evident signature verification at enforcement time.

---

## System Overview

```mermaid
flowchart LR
    subgraph Discovery["1. Discovery & Configuration"]
        SCAN["rac scan / rac init\n(Python, Polyglot AST, SQL, MCP, Secrets)"]
        MCPD["Multi-Platform MCP Discovery &\nCodebase Schema Discovery"]
        YAML["rac.yaml\n(Policy-as-Code)"]
    end

    subgraph ControlPlane["2. Temporal Permission Graph & Local UI"]
        OXI[("Oxigraph RDF/SPARQL\nTemporal Grant Nodes")]
        SCR["Onboarding Screening &\nSPARQL Safety Invariants"]
        SIGN["Ed25519 Signed Approvals &\nSigned Revocation List"]
        UI["Embedded Local UI (rac ui)\n5-Step Editor, Queue, Agents & History"]
    end

    subgraph Enforcement["3. Runtime Enforcement & Compilation"]
        GF["Single Grant Filter\n(grant_filter)"]
        GUARD["@rac.guard & Framework Adapters\n+ HMAC Capability Tokens"]
        PROXY["Drop-in rac mcp-proxy\n(Per-Op + Param ABAC + Review Mode)"]
        SQL["SQL Column Scope\n(ScopedSession / pglast)"]
        COMP["Policy Compiler (rac compile)\nPostgres DDL / Egress / Docker Mounts"]
    end

    subgraph Audit["4. Observability & Forensics"]
        DLOG["Hash-Chained Decision Log\n(rac decisions / rac decision)"]
        TEL["OTLP Trace Coverage\n(Telemetry Scan)"]
    end

    SCAN -->|"stage status=proposed"| OXI
    MCPD --> UI
    YAML -->|"rac import (proposed)"| OXI
    UI <--> OXI
    OXI <--> SCR
    SIGN -->|"sign on approve / revoke"| OXI
    OXI --> GF
    GF --> GUARD
    GF --> PROXY
    GF --> SQL
    GF --> COMP
    GUARD --> DLOG
    PROXY --> DLOG
    SQL --> DLOG
    DLOG --> TEL
```

---

## 1. Reified Temporal RDF Grant Nodes & Append-Only History

Agent RAC represents every authorization grant as an immutable, reified RDF **Grant Node** (`agent_rac.grants.GrantNode`) stored in named graph `<urn:agent-rac/permissions>`:

- **Node IRI:** `urn:agent-rac/grant/{uuid}` (respecting `IRI_BASE_URL`, defaulting to `urn:agent-rac`).
- **Core Properties:**
  - `subject` (e.g. `agent:billing-bot`, `user:alice`)
  - `action` (normalized via the 6-tier action lattice)
  - `resource` (canonical `<category>/<identifier>` key)
  - `execution_mode`: `standing` (**Auto** — executes automatically) or `require_human_approval` (**Review** — pauses for human sign-off)
  - `data_scope`: optional SQL column allowlist (`DataScope`) for `table/*` grants
  - `param_constraints`: optional parameter-level ABAC rules (`ParamConstraint`) for MCP tool calls
  - `sensitivity`, `risk_level` (`low`, `medium`, `high`, `critical`), `evidence`, and optional `on_behalf_of` delegator
- **Append-Only Lifecycle:**
  - `proposed` → staged by `rac ui`, `rac scan`, `rac import`, or `PermissionGraph.propose_grant()`. Never grants access on its own.
  - `approved` → stamped with human `approved_by`, `approved_at`, explicit `execution_mode`, optional `effective_from` / `effective_until` time bounds, and optional Ed25519 signature. Runs the full SPARQL safety invariant suite atomically.
  - `rejected` → stamped with `rejected_by`, `rejected_at`, and `reason`.
  - `revoked` → stamped with `revoked_by`, `revoked_at`, and `reason` (and appended to the Signed Monotonic Revocation List when signing is enabled).
- **Lineage, Superseding & Time-Travel:**
  - Modifying an active grant (such as changing its `execution_mode` between `Auto` and `Review`, narrowing scope, or updating TTL) closes the prior grant and appends a new Grant Node linked via `rac:supersedes` (`PermissionGraph.edit_and_supersede_grant`). Triples are never mutated in place or deleted.
  - Point-in-time queries (`graph.can_act(..., at=timestamp)`, `graph.list_grants(as_of=timestamp)`, `rac history --as-of`) reconstruct exact historical permissions at any ISO-8601 timestamp.
- **Agent Lifecycle:**
  - `deactivate_agent` revokes all active grants for an agent while preserving its full grant and audit history.
  - `delete_agent` is permitted only when an agent has zero grants and zero audit log records (`can_delete_agent`).

---

## 2. Resource Vocabulary, Action Lattice & Hierarchy

Defined in `agent_rac.vocabulary` and `agent_rac.hierarchy`, Agent RAC normalizes heterogeneous agent surfaces into an extensible taxonomy:

### 10 Resource Categories

| Category | Aliases | Default Sensitivity | Examples |
| --- | --- | --- | --- |
| `code` | `file`, `src`, `module` | `internal` | `code/src/payments/ledger.py` |
| `table` | `db`, `database` | `confidential` | `table/public.orders` |
| `doc` | `corpus`, `vector`, `extraction`, `dictionary` | `internal` | `doc/runbooks/oncall.md` |
| `mcp` | `tool` | `internal` | `mcp/cloudflare/execute/read` |
| `api` | `http`, `endpoint` | `internal` | `api/api.stripe.com/v1/charges` |
| `queue` | `channel`, `topic` | `internal` | `queue/events.billing` |
| `secret` | `cred`, `credential` | `restricted` | `secret/STRIPE_API_KEY` |
| `infra` | `script`, `shell`, `command` | `restricted` | `infra/deploy/prod-cluster` |
| `user` | `team`, `org`, `role`, `feature`, `group` | `control_plane` | `user/team:platform` |
| `agent` | — | `control_plane` | `agent/billing-bot` |

### Sensitivity Levels & Action Lattice

- **5 Sensitivity Levels:** `public` (1) < `internal` (2) < `confidential` (3) < `restricted` (4) < `control_plane` (5).
- **6-Tier Action Lattice:** `read (1) < propose (2) < execute (3) < write (4) < delete (5) < admin (6)`. Common verbs normalize automatically (`select`/`get`/`list` → `read`; `draft`/`submit` → `propose`; `call`/`invoke`/`run` → `execute`; `insert`/`update`/`post` → `write`; `drop`/`remove`/`purge` → `delete`; `approve`/`grant`/`revoke` → `admin`).
- **Sensitivity-Guarded Hierarchy:** `perm:parent` containment edges allow directory/parent grants to inherit to children while automatically blocking inheritance into higher-sensitivity resources (such as `.env` or private keys inside a granted folder).

---

## 3. Onboarding Screening & Pluggable SPARQL Safety Invariants

- **Onboarding Screening (`agent_rac.screening`):** Every incoming proposal is automatically classified as `review`, `reject` (*not recommended*, requiring explicit human override acknowledgment logged to the decision log), or `blocked` (*cannot be approved* — such as any agent access to permission-system resources, key stores, logs, or the local UI host).
- **SPARQL Safety Invariants (`agent_rac.invariants`):** `InvariantRegistry` (`INVARIANTS`) runs SPARQL `ASK` queries and Python validators on every approval and supersede mutation; any blocking failure rolls back atomically (`PermissionInvariantViolation`):
  1. **`no-self-escalation`**: Prevents non-human subjects from approving grants or accessing permission-graph / control-plane resources.
  2. **`no-audit-tampering`**: Blocks non-human `write`, `delete`, or `admin` access to audit logs.
  3. **`no-lethal-trifecta`**: Blocks any single agent from simultaneously holding active access to sensitive/secret data (`secret/*`, `restricted`) and outbound egress (`api/*`, `queue/*`).

---

## 4. Cryptographic Approval Integrity (`agent_rac.signing`)

To defend against local same-user tampering on the embedded Oxigraph store:

- **Asymmetric Separation:** Human approvers sign with an Ed25519 private key (`rac keygen --encrypt` or external KMS/keychain/hardware signer via `CallbackApprovalSigner`). Enforcement runtimes hold only trusted **public keys** (`AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` / `--trusted-pubkeys`).
- **Signed Approval Payload:** Covers `{grant_id, subject, action, resource, execution_mode, data_scope, param_constraints, approved_by, approved_at, effective_from, approved_effective_until, risk_level, sensitivity, status}` bound to the store's persistent `store_id`.
- **Signed Monotonic Revocation List (`SignedRevocationList`):** Every `revoke_grant` and `edit_and_supersede_grant` increments a strictly monotonic `sequence` and signs `{grant_id: revoked_at}` under `<urn:agent-rac/revocation-list>`. Deleting revocation triples or rolling back below the enforcer's `revocation_watermark_path` fails closed (`DENY`).
- **Single Grant Filter (`agent_rac.grant_filter`):** Centralizes revocation, active window, Ed25519 signature, and `--max-ttl` checks across `can_act()`, SQL column checks, and `rac compile`.

---

## 5. Runtime Enforcement, Parameter ABAC & Native Compilation

### A. Drop-In MCP Policy Proxy (`agent_rac.mcp_proxy`, `mcp_operations`, `param_constraints`)
- Wraps stdio and HTTP/SSE MCP servers transparently, filtering `tools/list`, `resources/list`, and `prompts/list`, and enforcing `tools/call`, `resources/read`, and `prompts/get`.
- **Per-Operation Scoping (`mcp_operations`):** Generically detects multiplexed tools from JSON Schema (structured `method`/`operation` enums, SQL query parameters via `pglast`, or JS code-mode parameters via fail-closed `tree-sitter` AST) and enforces independent `mcp/<server>/<tool>/<read|create|update|delete>` grants.
- **Parameter ABAC Constraints (`param_constraints`):** Evaluates 10 deterministic operators (`eq`, `neq`, `lt`, `lte`, `gt`, `gte`, `contains`, `not_contains`, `starts_with`, `ends_with`) using `Decimal` numeric comparison and fail-closed handling on missing/non-numeric fields.
- **Execution Mode:** Returns JSON-RPC `-32003` on deny and `-32004` (`APPROVAL_REQUIRED_ERROR_CODE`) on `require_human_approval`.

### B. Python SDK (`agent_rac.guard`), Framework Integrations (`agent_rac.integrations`) & Capability Tokens (`agent_rac.tokens`)
- `RacGuard` decorates sync/async Python functions with deterministic argument extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`), declared-intent mismatch detection (`IntentMismatchError`), and `on_behalf_of` delegation.
- `agent_rac.integrations` provides wrappers and callbacks for LangChain/LangGraph, CrewAI, OpenAI Agents SDK, PydanticAI, and Google ADK.
- `issue_capability_token` / `verify_capability_token` mint and verify short-lived, argument-bound HMAC-SHA256 capability tokens with single-use replay protection.

### C. SQL Column Scope (`agent_rac.column_scope`)
- `ScopedSession` wraps DB-API / PostgreSQL connections, runs the table check via `explain_access()`, parses SQL with `pglast`, enforces explicit column allowlists (`COLUMN_NOT_ALLOWED`), and rejects privileged/admin logins (`PRIVILEGED_CONNECTION`).

### D. Policy-to-Executor Compiler (`agent_rac.compiler` / `rac compile`)
- Compiles verified standing grants into native PostgreSQL role & column DDL (`--target postgres`), outbound HTTP proxy allowlist JSON (`--target egress`), safe container bind mounts (`--target docker-mounts`), and local Git hooks (`--target git-hooks`).

### E. Fail-Closed Local Terminal & Git Command Guard (`agent_rac.shell_guard` / `rac exec`)
- Parses command pipelines fail-closed, refusing shell indirection (`eval`, `bash -c`, `sh -c`, `$(...)`, backticks, and I/O redirections), normalizes each command to `infra/cmd/<binary>[/<subcommand>]` with structured argument extraction (`branch`, `force`, `no_verify`, `host`, `package`), and evaluates every segment against the permission graph.

### F. Ephemeral Run Activity Graphs & Trusted Workflow Dependencies (`agent_rac.activity`)
- Active agent runs are tracked in isolated named graphs (`GRAPH <urn:agent-rac/run/{run_id}>`, indexed in `GRAPH <urn:agent-rac/runs-index>`).
- **Trusted step recording:** Prior-step outcomes (`success`, `error`, `denied`, `approval_required`, `approved`) and extracted result fields are written by the enforcement layer itself — never self-reported by the agent.
- **Conditional dependencies (`StepCondition`):** Supports prior-step checks, result-field binding, cross-agent dependencies (`source_agent`), and agent-status gates (`kind="agent_status"`: `active`, `inactive`, `has_active_run`, `no_active_run`), evaluated deterministically via SPARQL and included in Ed25519 approval signatures.
- **Live runtime approvals:** Paused `approval_required` steps appear in the **Approval Queue** (`Approve Once` consumes a non-replayable single approval; `Approve & Switch to Auto` also supersedes the matching grant immutably).

---

## 6. Discovery, Policy-as-Code, Structural Validation & Observability

- **Canonical RDF IRI Topology:** Grants, onboarding sessions, cross-agent step conditions, runs, and activity steps emit canonical IRI links (`subjectNode`, `resourceNode`, `agentNode`, `sourceAgentNode`) alongside string literals for 100% SPARQL/signature compatibility. Wildcard folder grants (`/*`, `/**`) resolve `resourceNode` to their owning directory resource node.
- **SHACL-Aligned Structural Validation & Immutable Error Log (`agent_rac.shapes`, `shapes.ttl`, `rac doctor`):** Pre-commit validators reject malformed quads (`GraphShapeViolationError`) before they touch Oxigraph; `audit_store()` runs native SPARQL shape & referential-integrity checks. Blocked writes, SPARQL policy invariant violations, and health-check warnings are appended to `graph_errors.jsonl` (strictly append-only, surfaced in `rac doctor` and the UI **Errors** tab).
- **Read-Only Local Graph Inspector (`agent_rac.debug`, `rac inspect`):** Localhost-only (`127.0.0.1`) visual RDF graph & raw-quads debugger opening the store via `pyoxigraph.Store.read_only()` so it runs safely alongside `rac ui` or live agents.
- **Multi-Platform MCP Discovery (`agent_rac.mcp_discovery`):** Auto-detects active/installed agent platforms across JSON, TOML, and YAML configs, reads host tool-schema caches locally when available, and flattens JSON Schema parameters for ABAC rules.
- **Codebase & Schema Discovery (`agent_rac.scanner`, `polyglot_scanner`, `code_tree`, `schema_discovery`):** Scans Python and Tree-sitter polyglot repositories (`agent-rac[polyglot]`) and extracts SQL (`pglast`), Prisma, Python ORM, and `rac-schema.json` tables and columns.
- **Policy-as-Code (`agent_rac.policy_yaml`):** Pydantic-validated `rac.yaml` export, proposal-only import, and live graph diffing.
- **Always-On Hash-Chained Decision Log (`agent_rac.decision_log`) & Trace Coverage (`agent_rac.trace_coverage`):** Every evaluation emits a `DecisionRecord` with a `decision_id` and reason codes to a hash-chained JSONL log (with automatic backup spooling on write failure). `scan_traces()` correlates OTLP JSON traces with decision records to surface unguarded calls, denials, and unused grants.

---

## 7. Embedded Local UI (`rac ui`) & Deployment Topology

- **Embedded Local UI (`agent_rac.ui_server`, `ui_static/index.html`):** Zero-dependency, mobile-responsive Python stdlib server bound to `127.0.0.1:8787` with per-session CSPRNG token unlock, `HttpOnly; SameSite=Strict` cookies (8h TTL), `X-RAC-CSRF` validation, strict nonce CSP, and loopback `Host`/`Origin` enforcement. Provides the unified 6-step onboarding/editing wizard and 5-tab dashboard (**Approval Queue**, **Agents**, **Permissions**, **Activity & History**, and **Errors**).
- **Standalone Oxigraph (`docker-compose.yml`):** Runs `ghcr.io/oxigraph/oxigraph:latest` on port `7878` (`PERMISSION_STORE_URL=http://localhost:7878`) for concurrent access across `rac ui` and live agent processes.
