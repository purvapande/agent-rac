# Changelog

All notable changes to **Agent RAC (Open Source)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-10

### Security
- **Tamper-Proof Expiry Enforcement (`agent_rac.grants`)**: `GrantNode.is_active_at()` now enforces the earliest of `effective_until` and the signed `approved_effective_until`, and `GrantNode.verify_signature()` rejects grants whose `effectiveUntil` triple was stripped or whose single-valued signed fields have duplicate injected triples (`tampered=True`).
- **Signed Monotonic Revocation List (`agent_rac.signing`, `agent_rac.grants`, `agent_rac.graph`)**: `revoke_grant()` and `edit_and_supersede_grant()` now update an Ed25519-signed `SignedRevocationList` with a strictly increasing `sequence` number and signed per-grant `revoked_at` timestamps. Deleting revocation triples from a grant node cannot restore access, and deleting or rolling back the revocation list below the enforcer's high-water mark (`revocation_watermark_path`) fails closed (`DENY`).
- **Fail-Closed Enforcement & Max Signed TTL (`agent_rac.graph`, `agent_rac.cli`)**: Added `--require-signed`, `--trusted-pubkeys`, `--max-ttl` to `rac check` and `rac mcp-proxy` (plus `AGENT_RAC_REQUIRE_SIGNED_APPROVALS` and `AGENT_RAC_MAX_APPROVAL_TTL_SECONDS`). Refuses to start (exit 2) when `--require-signed` is enabled without trusted public keys.
- **Passphrase-Encrypted Keys & Pluggable External Signers (`agent_rac.signing`, `agent_rac.cli`)**: Added `--encrypt` passphrase protection for `rac keygen` (with automatic `getpass` prompt in `rac ui --signing-key`) and `CallbackApprovalSigner` for OS keychain / hardware key / KMS signers.

## [0.3.0] - 2026-12-10

### Added & Security
- **Ed25519 Cryptographically Signed Approvals (`agent_rac.signing`, `agent_rac.grants`, `agent_rac.graph`, `agent_rac.cli`)**:
  - Added asymmetric Ed25519 approval signing (`Ed25519Signer`, pluggable `ApprovalSigner` protocol, `generate_approver_keypair`, `rac keygen`) so the human approver holds a private key outside the agent's reach while enforcement (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`) verifies approvals using only the trusted public key(s) (`trusted_approver_keys` or `AGENT_RAC_TRUSTED_APPROVER_PUBKEYS`).
  - Persists `approvalSignature`, `approvalKeyId`, and `approvedEffectiveUntil` on RDF Grant Nodes; when trusted public keys are configured, any unsigned approval, approval signed by an untrusted key, or grant tampered with directly in Oxigraph is ignored (`DENY`) by enforcement.
  - Added `--signing-key <pem-path>` to `rac ui`.
- **Local UI Session & Token Hygiene (`agent_rac.ui_server`, `ui_static/index.html`)**:
  - Added session TTL expiration (8h default) and bounded session table eviction (`max_sessions=64`).
  - Rejected requests with a missing `Host` header (`403 Forbidden`).
  - Stopped passing `?token=` in `webbrowser.open()` process arguments (opens the bare local URL and prompts in the unlock modal).
  - Clarified UI lock-screen copy to accurately describe browser/cross-origin protection vs. Ed25519 signed approvals for local-agent isolation.

## [0.2.3] - 2026-12-10

### Security
- **Hardened Embedded Local UI against Browsers & Cross-Origin Requests (`agent_rac.ui_server`, `ui_static/index.html`)**:
  - Removed `approver_id` acceptance from request bodies (`approve`, `reject`, `revoke`, `supersede`); all mutations are attributed to the server-side human `approver_id` validated at startup (never `agent:*`).
  - Added 256-bit CSPRNG per-session token exchanged for an `HttpOnly; SameSite=Strict` session cookie plus a session-bound `X-RAC-CSRF` header required on browser `POST` mutations.
  - Added loopback `Host` allow-list and same-origin `Origin` validation to block DNS rebinding and CSRF.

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
