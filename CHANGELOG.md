# Changelog

All notable changes to **Agent RAC** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-01

### Added
- **Enterprise Vocabulary (`agent_rac.vocabulary`)**: 10 canonical resource categories (`code`, `table`, `doc`, `mcp`, `api`, `queue`, `secret`, `infra`, `user`, `agent`), 6-tier normalized action lattice (`read < propose < execute < write < delete < admin`), 5 sensitivity levels, and custom registration API under `urn:agent-rac`.
- **Reified Temporal Grant Store (`agent_rac.grants`)**: Append-only RDF Grant Nodes (`urn:agent-rac/grant/{uuid}`) with `proposed` / `approved` / `rejected` / `revoked` lifecycle, TTL expiration, immutable `supersedes` chains, `on_behalf_of` delegation, and point-in-time `can_act(..., at=...)` evaluation.
- **Pluggable SPARQL Safety Invariants (`agent_rac.invariants`)**: Built-in `no-self-escalation`, `no-audit-tampering`, `no-lethal-trifecta`, and `separation-of-duties` packs with atomic rollback and custom SPARQL `ASK` registration.
- **Policy-as-Code (`agent_rac.policy_yaml`)**: Pydantic v2 `rac.yaml` schema, fail-fast validator, `export_graph_to_yaml`, `import_yaml_as_proposals`, and `diff_yaml_against_graph`.
- **Python SDK & Capability Tokens (`agent_rac.guard`, `agent_rac.tokens`)**: Sync/async `@rac.guard` decorator with deterministic file/HTTP/SQL extractors, intent-mismatch protection, shadow mode, and HMAC-SHA256 Scoped Capability Tokens.
- **Drop-in MCP Policy Proxy (`agent_rac.mcp_proxy`)**: Transparent stdio & HTTP/SSE MCP proxy filtering `tools/list`, enforcing `tools/call` & `resources/read`, with shadow mode and `--auto-propose`.
- **Multi-Surface Discovery Scanner & CLI (`agent_rac.scanner`, `agent_rac.cli`)**: `rac scan`, `rac check`, `rac history`, `rac export`, `rac import`, `rac mcp-proxy`, and `rac serve`.
- **Admin API & Next.js Dashboard**: Grant approval queue (TTL presets, edit-and-approve, reject), temporal history ledger, supersedes lineage viewer, and point-in-time simulator.
- **Tier 1 Integrations (`agent_rac.integrations`)**:
  - Agent framework adapters for **LangChain / LangGraph**, **Google ADK**, **OpenAI Agents SDK**, **CrewAI**, and **PydanticAI**.
  - **Slack** Block Kit & **Microsoft Teams** Adaptive Card approval webhooks with signed interactive callbacks.
  - **OIDC / JWKS** enterprise SSO auth adapter (`OidcJwksAuthAdapter`) with RS256/ES256/HS256 and seamless key rotation.
  - **OpenTelemetry**, **JSONL**, and **SIEM Webhook** audit exporters.
  - **GitHub Action** (`.github/actions/rac-scan/action.yml`), CI workflow, and **PyPI Trusted Publishing** workflow.
- **Agent Skill Bundle (`skills/rac-scope-discovery`)** and **Docker Compose** full-stack packaging.
