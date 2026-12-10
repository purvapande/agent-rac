# Changelog

All notable changes to **Agent RAC (Open Source)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] - 2026-12-10

### Security
- **Hardened Embedded Local UI (`agent_rac.ui_server`, `ui_static/index.html`)**:
  - Removed `approver_id` acceptance from request bodies (`approve`, `reject`, `revoke`, `supersede`); all mutations are strictly attributed to the server-side human `approver_id` validated at startup (never `agent:*`).
  - Added mandatory 256-bit CSPRNG per-session bootstrap token (printed only to the human operator's terminal, never exposed in unauthenticated `GET /` HTML) exchanged via `GET /?token=...` or `POST /api/auth/unlock` for an `HttpOnly; SameSite=Strict` session cookie plus a session-bound `X-RAC-CSRF` header required on all browser `POST` mutations.
  - Added strict loopback `Host` allow-list and same-origin `Origin` validation to block DNS rebinding and cross-site request forgery.

## [0.2.2] - 2026-12-10

### Added
- **Embedded Local Open Source UI (`rac ui`)**: Zero-dependency local web console (no Node.js or FastAPI required) featuring the **Approval Queue** (Approve with TTL / Reject + live SPARQL invariant feedback), **Active Grants** (search & Revoke), and **History & Time-Travel Simulator** (`can_act` at any timestamp + `supersedes` lineage viewer).
- **4-Step Guided Onboarding Wizard (`agent_rac.onboarding`, `rac ui`)**: Includes the 9-category Tool Catalog (Email, Supabase/DB, Slack, Calendar, Docs, CRM, GitHub, Stripe, Web/HTTP) with Read-Only / Draft-Only presets and toxic-combo warnings, sandboxed allow-list Directory Explorer (`--scan-root` / `AGENT_RAC_SCAN_ROOT`), 1-click Sample Agent (`billing-bot`), and copy-paste MCP / Python SDK snippets.

## [0.2.1] - 2026-12-10

### Changed
- **Open Source / Enterprise Split**: Extracted commercial Enterprise control-plane and organizational governance features (Next.js Admin Dashboard, FastAPI Admin API / `rac serve`, Guided Onboarding Wizard, Named Owners & Multi-Level Escalation Chains, `separation-of-duties`, OIDC/JWKS SSO, Slack/Teams ChatOps, OpenTelemetry/SIEM Webhook exporters, Team Registry/RBAC, and Polyglot Tree-sitter scanner) into the private `agent-rac-enterprise` repository.
- Kept the full Apache-2.0 core engine in `agent-rac`: Temporal RDF/Oxigraph permission graph, `@rac.guard` SDK, HMAC-SHA256 Scoped Capability Tokens, `rac mcp-proxy` (`enforce`, `shadow`, `--auto-propose`), core safety invariants (`no-self-escalation`, `no-audit-tampering`, `no-lethal-trifecta`), agent framework adapters, `rac.yaml` Policy-as-Code, Python/SQL/MCP discovery scanner, `rac` CLI, and local JSONL audit telemetry.

## [0.2.0] - 2026-12-01

### Added
- **Resource Vocabulary (`agent_rac.vocabulary`)**: 10 canonical resource categories (`code`, `table`, `doc`, `mcp`, `api`, `queue`, `secret`, `infra`, `user`, `agent`), 6-tier normalized action lattice (`read < propose < execute < write < delete < admin`), 5 sensitivity levels, and custom registration API under `urn:agent-rac`.
- **Reified Temporal Grant Store (`agent_rac.grants`)**: Append-only RDF Grant Nodes (`urn:agent-rac/grant/{uuid}`) with `proposed` / `approved` / `rejected` / `revoked` lifecycle, TTL expiration, immutable `supersedes` chains, `on_behalf_of` delegation, and point-in-time `can_act(..., at=...)` evaluation.
- **Pluggable SPARQL Safety Invariants (`agent_rac.invariants`)**: Built-in `no-self-escalation`, `no-audit-tampering`, and `no-lethal-trifecta` packs with atomic rollback and custom SPARQL `ASK` registration.
- **Policy-as-Code (`agent_rac.policy_yaml`)**: Pydantic v2 `rac.yaml` schema, fail-fast validator, `export_graph_to_yaml`, `import_yaml_as_proposals`, and `diff_yaml_against_graph`.
- **Python SDK & Capability Tokens (`agent_rac.guard`, `agent_rac.tokens`)**: Sync/async `@rac.guard` decorator with deterministic file/HTTP/SQL extractors, intent-mismatch protection, shadow mode, and HMAC-SHA256 Scoped Capability Tokens.
- **Drop-in MCP Policy Proxy (`agent_rac.mcp_proxy`)**: Transparent stdio & HTTP/SSE MCP proxy filtering `tools/list`, enforcing `tools/call` & `resources/read`, with shadow mode and `--auto-propose`.
- **Multi-Surface Discovery Scanner & CLI (`agent_rac.scanner`, `agent_rac.cli`)**: `rac init`, `rac scan`, `rac check`, `rac history`, `rac export`, `rac import`, and `rac mcp-proxy`.
- **Agent Framework Integrations (`agent_rac.integrations`)**:
  - Adapters for **LangChain / LangGraph**, **Google ADK**, **OpenAI Agents SDK**, **CrewAI**, and **PydanticAI**.
  - Local **JSONL** audit telemetry (`JsonlAuditSink`, `MultiAuditSink`, `build_audit_sink_from_env`).
  - **GitHub Action** (`.github/actions/rac-scan/action.yml`) and CI workflow.
- **Agent Skill Bundle (`skills/rac-scope-discovery`)** and **Docker Compose** Oxigraph setup.
