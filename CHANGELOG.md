# Changelog

All notable changes to **Agent RAC** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Tool parameters linked to tables and files in the graph**: onboarding records what each parameter names (`perm:hasParameter`, `perm:namesResourceIn`, `perm:needsAction`), and every decision about the tool also checks that table or file. See `PermissionGraph.set_tool_parameters` and the **Tables & Files** tab in `rac ui`.

### Changed & Fixed
- **Tools under Review are now listed**: `tools/list` hid them, so an MCP client never called them and nothing reached the Approval Queue. Each call still waits for a person.
- **SQL may only call listed calculations**: `count`, `lower`, `date_trunc` and similar still work; every other function and custom operators are refused. This replaces the list of forbidden functions.
- **Tool permission is always checked**: `guard_tools` and the framework adapters now require permission for the tool as well as for the files, tables and hosts its arguments name. Setups that granted only the resource must also grant the tool.
- **A broken parameter limit is final**: a broader permission without a limit no longer allows the call.
- **`mcp/*` no longer covers delete and admin tools**, matching `mcp/<server>/*`.

## [0.6.2] - 2026-12-20

### Added
- **Local Terminal & Git Command Controls (`agent_rac.shell_guard`, `rac exec`, `rac compile --target git-hooks`)**: Fail-closed shell command parser normalizing commands to `infra/cmd/<binary>[/<subcommand>]` with structured argument extraction (`branch`, `force`, `no_verify`, `host`, `package`), blocking shell indirection (`eval`, `bash -c`, `$(...)`, redirections), plus a Terminal & Git Commands picker in the Local UI.
- **Cross-Agent & Agent-Status Conditional Permissions**: `StepCondition` now supports `source_agent` and `kind="agent_status"` (`active`, `inactive`, `has_active_run`, `no_active_run`), configured in a unified 2-tab **Rules** drawer (`Parameter Limits` | `Workflow & Agent Dependencies`) in `rac ui` and preserved/signed across `edit_and_supersede_grant`.
- **Live Runtime Approval Queue**: Approval Queue in `rac ui` now displays live paused `Review` (`require_human_approval`) runtime requests with **Approve Once** (non-replayable single call), **Approve & Switch to Auto** (immutable supersede), and **Deny** — logged directly to both the run activity graph and the hash-chained decision log.
- **Per-Agent Data-Leak Protection**: Moved `dynamic-no-lethal-trifecta` enforcement into each agent's configuration (`data_leak_protection`), evaluated per-agent during `explain_access()`.
- **SHACL-Aligned Structural Validation & Immutable Error Log (`agent_rac.shapes`, `shapes.ttl`, `rac doctor`)**: Pre-commit structural validation prevents malformed quads from landing on Oxigraph; persistent append-only `graph_errors.jsonl` captures SHACL shape blocks, SPARQL policy invariant blocks, and health-check warnings, surfaced in `rac doctor` and the new **Errors** tab in `rac ui` with time-range filtering.
- **Read-Only Local RDF Graph Inspector (`agent_rac.debug`, `rac inspect`)**: Built-in localhost read-only (`pyoxigraph.Store.read_only`) interactive graph & raw-quads debugger for inspecting live permission stores without taking a write lock.

### Changed & Fixed
- **Unified 6-Step Local UI Flow & Navigation**: Added dedicated **Grant Duration** and **Review & Apply** steps (`Set Permissions` activates directly, with collapsed 5-mode connection snippets), separated **Agents** and **Permissions** (`By Agent` | `By Resource` with inline `+ Add Agent`), added clickable KPI cards, removed the `Why?` column in favor of clickable decision rows, and made all views and tables responsive for mobile viewports.
- **Canonical RDF IRI Topology**: Grants, onboarding sessions, cross-agent step conditions, runs, and activity steps now emit canonical IRI links (`subjectNode`, `resourceNode`, `agentNode`, `sourceAgentNode`), resolving wildcard folder grants (`/*`, `/**`) to their owning directory node and removing unused legacy RBAC seed triples from `initial_graph.ttl`.
- **Live Waiting-Age Ticker**: Pending runtime approvals in the Approval Queue now update their waiting age automatically every 15 seconds.

## [0.6.1] - 2026-12-16

Initial developer preview release of **Agent RAC** — default-deny, auditable access control for AI agents.

### Highlights
- **Temporal RDF Permission Graph (`agent_rac.graph`, `agent_rac.grants`)**: Immutable, reified RDF Grant Nodes stored in embedded or HTTP Oxigraph (`urn:agent-rac`), with a 10-category resource vocabulary, 6-tier normalized action lattice (`read < propose < execute < write < delete < admin`), TTL expiration, `supersedes` lineage, `on_behalf_of` delegation, point-in-time `can_act(..., at=...)` queries, and agent lifecycle management (`deactivate_agent`, `reactivate_agent`, and audit-guarded `delete_agent`).
- **Embedded Local UI (`rac ui`)**: Zero-dependency web console with a 5-step unified permission editor (`+ Onboard Agent`, `+ Add Permissions`, `Review Permissions`) and 3 tabs (**Approval Queue**, **Agents**, and **Activity & History**):
  - **Multi-platform MCP auto-discovery** across Antigravity, OpenClaw, Grokbot, Claude Desktop/Code, Cursor, Windsurf, VS Code, Codex CLI, Gemini CLI, OpenCode, Cline, Roo Code, Goose, Continue.dev, and Zed (reading local tool-schema caches when available).
  - **Per-operation MCP tool scoping** (`Read` · `Create` · `Update` · `Delete`) and **parameter-level ABAC constraints** (`==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `not_contains`, `starts_with`, `ends_with`).
  - **`Auto` vs. `Review` execution mode** (`standing` vs. `require_human_approval`) across MCP tools, files/folders, codebases, and database tables, with immutable RDF superseding on mode updates.
  - **Files & Folders** with native OS folder picker, expandable tree, and automatic exclusion of sensitive files (`.env`, keys).
  - **Local & Cloud (GitHub) Codebases** with granular repo capabilities, per-file permission overrides, and static **Discover Tables** schema extraction (SQL via `pglast`, Prisma, Python ORMs, `rac-schema.json`).
- **Deterministic Runtime Enforcement**:
  - **Drop-in MCP Policy Proxy (`rac mcp-proxy`)** for stdio and HTTP/SSE MCP servers (`enforce` and `shadow` modes, `tools/list` filtering, per-operation & parameter constraint enforcement, and `Review` mode JSON-RPC `-32004`).
  - **Python SDK (`@rac.guard`)** with sync/async support, deterministic file/HTTP/SQL argument extractors, declared-intent mismatch protection (`IntentMismatchError`), and HMAC-SHA256 Scoped Capability Tokens.
  - **Agent Framework Integrations (`agent_rac.integrations`)** for LangChain/LangGraph, CrewAI, OpenAI Agents SDK, PydanticAI, and Google ADK.
  - **SQL Column Scope (`agent_rac.column_scope.ScopedSession`)** parsed via `pglast`, refusing unlisted columns and privileged/admin database logins.
  - **Policy-to-Executor Compiler (`rac compile`)** generating least-privilege PostgreSQL role & column DDL, outbound egress allowlist JSON, and safe Docker bind mounts.
- **Security & Cryptographic Integrity**:
  - **Pluggable SPARQL Safety Invariants** (`no-self-escalation`, `no-audit-tampering`, `no-lethal-trifecta`) with atomic rollback and custom SPARQL `ASK` registration.
  - **Ed25519 Cryptographically Signed Approvals & Signed Monotonic Revocation List (`rac keygen`)** with fail-closed enforcement (`--require-signed`, `--max-ttl`) and pluggable external signers (`CallbackApprovalSigner`).
  - **Onboarding Screening & Hard Permission-System Protection** blocking non-human access to permission-system resources, key stores, logs, and the local UI host.
- **Observability, Policy-as-Code & Discovery**:
  - **Always-on Hash-Chained Decision Log (`rac decisions`, `rac decision <id>`)** with automatic fail-safe backup spooling and integrity verification.
  - **Trace Coverage / Telemetry Scan** in `rac ui` matching OTLP JSON traces against Agent RAC decisions to detect unguarded tool calls, denials, and unused grants.
  - **Multi-Surface & Polyglot Code Scanner (`rac scan`, `rac init`, `agent-rac[polyglot]`)**, declarative **`rac.yaml`** (`rac export` / `rac import`), GitHub Action (`rac-scan`), and the `rac-scope-discovery` agent skill.
