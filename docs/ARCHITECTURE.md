# Agent RAC Architecture (Open Source — v0.3)

Agent RAC is an Apache 2.0, **default-deny**, auditable authorization and governance engine for AI agents, backed by an RDF/SPARQL permission graph ([Oxigraph](https://github.com/oxigraph/oxigraph)) and optional **Ed25519 cryptographically signed approvals**.

Every permission grant is modeled as an immutable, reified **Temporal RDF Grant Node** with human-approval attribution, lifecycle transitions, SPARQL-enforced safety invariants, and tamper-evident signature verification at enforcement time.

---

## High-Level System Overview

```mermaid
flowchart LR
    subgraph Discovery["1. Discovery & Policy-as-Code"]
        SCAN["rac scan / rac init\n(Python / SQL / MCP / Secrets)"]
        YAML["rac.yaml\n(Policy-as-Code)"]
        SKILL["rac-scope-discovery\nAgent Skill"]
    end

    subgraph ControlPlane["2. Temporal Permission Graph & Local UI"]
        OXI[("Oxigraph RDF/SPARQL\nTemporal Grant Nodes")]
        INV["Pluggable SPARQL\nSafety Invariants"]
        SIGN["Ed25519 Signed Approvals &\nSigned Revocation List"]
        UI["Embedded Local UI (rac ui)\nOnboarding, Approval Queue & Time-Travel"]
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
    UI <--> OXI
    SIGN -->|"sign on approve / revoke"| OXI
    OXI -->|"can_act + Ed25519 verify"| GUARD
    OXI -->|"can_act + Ed25519 verify"| PROXY
    GUARD <--> TOK
```

---

## 1. Reified Temporal RDF Grant Nodes & Append-Only History

Rather than mutating bare `(subject, action, resource)` triples in place, Agent RAC represents every authorization decision as a reified RDF **Grant Node** (`agent_rac.grants.GrantNode`) stored in named graph `<urn:agent-rac/permissions>`:

- **Node IRI**: `urn:agent-rac/grant/{uuid}` (respecting `IRI_BASE_URL`, defaulting to `urn:agent-rac`).
- **Core Properties**:
  - `subject` (e.g. `agent:billing-bot`, `user:alice`)
  - `action` (normalized via the 6-tier action lattice)
  - `resource` (canonical `<category>/<identifier>` key)
  - `sensitivity` and `risk_level` (`low`, `medium`, `high`, `critical`)
  - `evidence` (source file/line, SQL query, MCP tool, or policy file provenance)
  - `on_behalf_of` (optional human delegator for least-privilege delegation intersection)
- **Append-Only Lifecycle**:
  - `proposed` → staged by `rac scan`, `rac import`, `rac mcp-proxy --auto-propose`, `rac ui` Guided Onboarding, or `GrantStore.propose_grant()`. Never grants access on its own.
  - `approved` → stamped with human `approved_by` and `approved_at` (plus optional `effective_from` / `effective_until` / `approved_effective_until` time bounds and optional Ed25519 `approvalSignature` + `approvalKeyId`). Every approval runs the full SPARQL safety invariant suite; any blocking violation rolls back the mutation atomically.
  - `rejected` → stamped with `rejected_by`, `rejected_at`, and `reason`.
  - `revoked` → stamped with `revoked_by`, `revoked_at`, and `reason` (and recorded in the Signed Monotonic Revocation List when a signer is configured). Prior triples are **never deleted**; history remains append-only and auditable.
- **Lineage & Time-Travel**:
  - Replacing or modifying an active grant creates a new Grant Node linked via `supersedes` (`get_supersedes_chain(grant_id)`).
  - Point-in-time queries (`graph.can_act(..., at=timestamp)` and `graph.list_grants(as_of=timestamp)`) reconstruct exact historical permissions as of any ISO-8601 timestamp.

---

## 2. Cryptographic Approval Integrity (`agent_rac.signing`)

When an agent runs on the same machine as the embedded Oxigraph store, store write permissions alone are not enough to stop a rogue process from approving its own grants or deleting revocations. Agent RAC closes this with **asymmetric Ed25519 verification at enforcement time**:

- **Asymmetric Separation**: The human approver holds an Ed25519 private key (passphrase-encrypted PKCS8 PEM via `rac keygen --encrypt`, or an external OS keychain / hardware key / KMS via `CallbackApprovalSigner`). Enforcement runtimes (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`) only hold the corresponding **public key(s)** (`AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` or `--trusted-pubkeys`).
- **Canonical Signed Payload**: Signs `agent-rac:approval:v1\n` + canonical JSON over `{grant_id, subject, action, resource, approved_by, approved_at, effective_from, approved_effective_until}`.
- **Tamper & Expiry Protection**:
  - `GrantNode.is_active_at()` enforces `min(effective_until, approved_effective_until)`.
  - `GrantNode.verify_signature()` rejects grants whose `effectiveUntil` triple was stripped or whose single-valued signed fields have duplicate injected RDF triples (`tampered=True`).
- **Signed Monotonic Revocation List (`SignedRevocationList`)**:
  - `revoke_grant()` and `edit_and_supersede_grant()` increment a strictly monotonic `sequence`, record `{grant_id: iso_revoked_at}`, sign the list with Ed25519, and persist it under `<urn:agent-rac/revocation-list>`.
  - Deleting revocation triples from a grant node cannot restore access; deleting or rolling back the revocation list below the enforcer's high-water mark (`revocation_watermark_path`) causes enforcement to **fail closed (`DENY`)**.
- **Fail-Closed & Max TTL**: `--require-signed` (`AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true`) refuses to start without trusted public keys, and `--max-ttl` (`AGENT_RAC_MAX_APPROVAL_TTL_SECONDS`) rejects indefinite or over-long grants.

---

## 3. 10-Category Resource Vocabulary & 6-Tier Action Lattice

Defined in `agent_rac.vocabulary`, Agent RAC standardizes heterogeneous agent touchpoints into a canonical, extensible taxonomy (`VocabularyRegistry` / `VOCABULARY`):

### 10 Resource Categories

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

Custom categories and action aliases can be registered at startup via `register_category(...)` and `register_action_alias(...)`.

### 5 Sensitivity Levels

`public` (1) < `internal` (2) < `confidential` (3) < `restricted` (4) < `control_plane` (5)

### 6-Tier Action Lattice

Actions are ordered from weakest to strongest, so a stronger grant automatically satisfies weaker requirements (`action_satisfies(granted, required)`):

```text
read (1) < propose (2) < execute (3) < write (4) < delete (5) < admin (6)
```

Common domain verbs automatically normalize into the lattice (`select`/`get`/`list` → `read`; `draft`/`submit` → `propose`; `call`/`invoke`/`run` → `execute`; `insert`/`update`/`post`/`send` → `write`; `drop`/`remove`/`purge` → `delete`; `approve`/`grant`/`revoke`/`manage` → `admin`).

---

## 4. Pluggable SPARQL Safety Invariants

Defined in `agent_rac.invariants`, `InvariantRegistry` (global singleton `INVARIANTS`) executes SPARQL `ASK` queries and Python validators over the Oxigraph store on every grant approval and mutation. Any failing invariant with `severity="block"` raises `PermissionInvariantViolation` and rolls back the mutation atomically.

### Built-in Core Invariant Packs

1. **`no-self-escalation`**: Blocks any agent from holding `write`, `delete`, or `admin` access to permission-graph resources (`permissions/*`), approving feature grants, or appearing as `approved_by` on any Grant Node.
2. **`no-audit-tampering`**: Blocks any agent or role from holding `write`, `delete`, or `admin` access to audit logs (`table/audit_log` or `control_plane` audit resources).
3. **`no-lethal-trifecta`**: Detects and blocks the exfiltration combination where a single agent simultaneously holds active access to **sensitive/secret data** (`secret/*` or `restricted`) **and** **external egress** (`http/*`, `api/*`, `queue/*`, `channel/*`).

Custom invariants can be registered via `INVARIANTS.register(name, sparql_or_callable, severity="block" | "warn")`.

---

## 5. Declarative `rac.yaml` Policy-as-Code

Implemented in `agent_rac.policy_yaml`, Agent RAC bridges GitOps workflows and the live Oxigraph permission graph:

- **`rac export --out rac.yaml`** (`export_graph_to_yaml`): Serializes active grants (and optionally historical revoked/rejected grants with `--include-history`) into a version-controllable `rac.yaml`.
- **`rac import rac.yaml`** (`import_yaml_as_proposals`): Validates the YAML schema via Pydantic (`PolicySpec`) and stages every grant strictly as `status="proposed"`. Importing a file **never** auto-approves permissions.
- **`diff_yaml_against_graph`**: Computes added, removed, and modified grants between a Git-tracked `rac.yaml` and the live Oxigraph store for CI drift checks.

---

## 6. Runtime Enforcement Surfaces

All three enforcement surfaces share `PermissionGraph.can_act()` (including Ed25519 signature and revocation-list verification):

### A. Python `@rac.guard` SDK (`agent_rac.guard`)
- `RacGuard(graph, agent_id, mode="enforce" | "shadow")` decorates both `def` and `async def` tool functions.
- Deterministic argument extractors (`extract_file_resource`, `extract_http_resource`, `extract_sql_resource`) derive canonical resources from real runtime arguments.
- **Declared-Intent Cross-Checking**: Raises `IntentMismatchError` if an agent's declared intent diverges from the extracted `(action, resource)`.
- **Delegation**: Supports `on_behalf_of` (static or callable) for least-privilege agent ∩ user intersection.

### B. HMAC-SHA256 Scoped Capability Tokens (`agent_rac.tokens`)
- `issue_capability_token(...)` and `verify_capability_token(...)` mint and validate short-lived, argument-bound tokens (`<base64url(payload)>.<base64url(signature)>`) binding `(agent_id, action, resource, args_hash, exp)`.

### C. Drop-in MCP Policy Proxy (`agent_rac.mcp_proxy` & `rac mcp-proxy`)
- Wraps any stdio or HTTP MCP server transparently (`tools/list` filtering, `tools/call` and `resources/read` interception).
- Supports `--mode enforce` (JSON-RPC `-32003`), `--mode shadow`, `--auto-propose`, `--require-signed`, `--trusted-pubkeys`, `--max-ttl`, and `--audit-jsonl`.

---

## 7. Embedded Local UI (`rac ui`) & Deployment Topology

- **Embedded Local UI (`agent_rac.ui_server`, `ui_static/index.html`)**: Zero-dependency Python stdlib server bound to `127.0.0.1:8787` with per-session CSPRNG token unlock, `HttpOnly; SameSite=Strict` cookies with 8h TTL + bounded eviction, `X-RAC-CSRF` header checks, and strict loopback `Host`/`Origin` validation. Includes the **4-Step Guided Onboarding Wizard**, **Approval Queue**, **Active Grants**, and **History & Time-Travel Simulator**.
- **Standalone Oxigraph (`docker-compose.yml`)**: Runs `ghcr.io/oxigraph/oxigraph:latest` on port `7878` with persistent volume `oxigraph_data:/data` when sharing a permission graph across multiple agent processes (`PERMISSION_STORE_URL=http://localhost:7878`).
