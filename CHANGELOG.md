# Changelog

All notable changes to **Agent RAC (Open Source)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Onboarding wizard rebuilt (`rac ui`)**: five steps: Agent (ID, name, purpose, owner, runtime, stored as the agent profile via `PermissionGraph.set_agent_profile` / `get_agent_profile`), MCP Connectors (servers found in local client config files; Connect lists live tools by `tools/list` and offers per-tool actions), Files & Folders (browse the scan root and choose access per path; folder grants list the sensitive files they will not reach), Codebases (parse local checkouts into files, tools and the resources each tool uses), and Review & Connect (grouped requests, then proxy-wrapped MCP config and Python snippets). The browser names an MCP server only by an ID the server discovered; it can never send a command to run. Routes: `GET/POST /api/onboarding/agent`, `GET /api/onboarding/mcp/servers`, `POST /api/onboarding/mcp/tools`, `GET /api/onboarding/files`, `POST /api/onboarding/files/plan`, `POST /api/onboarding/code-tree`, `POST /api/onboarding/snippets`. Modules: `mcp_discovery`, `file_access`, `code_tree`.
- **Polyglot code parsing in open source**: `polyglot_scanner` (tree-sitter) moves from Enterprise. Install with `pip install "agent-rac[polyglot]"`; without it, only Python is parsed and other files are reported as `parser_missing`.
- **`AGENT_RAC_WORKSPACE_ROOT`**: file resources inside this folder are named relative to it (`code/src/app.py`); paths outside it get a separate `code/@abs/<absolute path>` name, so a grant on the workspace folder `tmp/` never covers `/tmp`. When the variable is unset, the root is the directory the process started in, so an agent that calls `chdir` cannot move it. Grants written in the old absolute form (`code/etc/...`) no longer match; re-propose them as `code/@abs/...`.
- **MCP servers from project config files need confirmation**: servers found in `.mcp.json`, `.cursor/mcp.json` or `.vscode/mcp.json` inside the workspace are marked as project config; Connect shows the full command, folder and environment names and runs it only after the person confirms (`confirm_untrusted_required` otherwise). Such configs may not set loader variables (`LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `PATH` and similar). No started server inherits `AGENT_RAC_*` or `OXIGRAPH_*` variables. Arguments and URLs that look like secrets are redacted in the API, error messages and generated config.
- **MCP tool grants are always `execute`**: the proxy checks every tool call as `execute`, so the wizard no longer offers read/write/delete for MCP tools; the server's read-only and destructive hints set only the risk.
- **Code tree keeps file names honest**: dotfiles keep their dot (`.env`), relative paths resolve against the repo folder, and paths outside the workspace or built at runtime are shown but cannot be granted from the code step.

### Fixed
- **File resource names**: an existing file was named by its absolute path while a new file was named relative to the current directory, so a folder grant could not cover both, and scanner grants never matched existing files. Both the guard and the MCP proxy now use `paths.canonical_code_path`.

- **Agent Activity tab and telemetry scan (`rac ui`)**: a new tab shows one agent's decisions and has a "Run telemetry scan" upload. Upload the agent's OpenTelemetry trace export (OTLP JSON, one object or one per line); each tool call (GenAI `execute_tool`, MCP `tools/call`, OpenInference `TOOL` spans) is matched to the agent's decision records. The report lists tool calls with no Agent RAC check, requests that were checked and denied (with a Propose grant button that opens the normal proposal form), and approved grants unused in the trace window (with Revoke). Matches carry a confidence: `trace` (decision carries the trace ID), `resource` (decision names the tool or an argument resource) or `time` (time window only; one decision backs at most one call). The file is parsed in memory and never stored. Routes: `GET /api/agents`, `POST /api/telemetry/scan?agent=<id>&skew=<s>` (32 MiB limit). Library: `agent_rac.trace_coverage.scan_traces()`.
- **Request body limit in `rac ui`**: JSON request bodies over 4 MiB are refused.
- **Row and column scope on table permissions**: a table permission can now limit rows (all rows, only the rows of the person the agent works for, or a fixed filter such as `region = EU`) and columns (only the listed columns; every other column stays hidden, including ones added later). The approver picks or confirms the scope; approval is refused until a person scope says how a row links to a person (`ROW_LINK_REQUIRED`). The scope is part of the signed approval. "All columns" must be chosen on purpose; an empty column list never means all. Permissions without a scope keep working as whole-table permissions, and new whole-table proposals are flagged for review so someone narrows them. Set it from the dashboard, `propose_grant`/`approve_grant(data_scope=...)` or `data_scope:` in `rac.yaml`.
- **Who the agent works for comes from a verified company login**: `identity.OidcVerifier` checks standard OpenID Connect logins (Okta, Microsoft Entra, Google, Auth0, Supabase) against the issuer's published keys; anything else is refused. `PersonMapper` turns the login into the value the database uses. The MCP proxy reads the login from `_meta.rac_login`.
- **Request check for row and column scope**: refusals `ON_BEHALF_OF_REQUIRED`, `ON_BEHALF_OF_MISMATCH`, `COLUMN_NOT_ALLOWED`, `ROW_SCOPE_NOT_ENFORCED` and `PRIVILEGED_CONNECTION`, each logged with a decision ID. `row_scope.ScopedSession` runs one agent query on a Postgres connection with both locks: it refuses admin roles and missing row rules, then sets the person for that transaction only.
- **`rac compile --target postgres` writes row rules**: column-level privileges for listed columns, row security and one `rac_*` policy per scoped permission, and drops stale `rac_*` policies for the role. Output only; a person applies it. Checked against a real Postgres 16 in tests.
- **Onboarding warnings**: master database keys in `.env` files (Supabase `service_role`, superuser logins), row protection off on a table that needs it, all rows of a sensitive table, and a person scope with no row link.

- **A new onboarding agent for each onboarding run**: the dashboard's Onboard Agent button (and the sample loader) creates a fresh onboarding agent for each run. It records who started it, may propose only for the agent being onboarded (`ONBOARDING_SCOPE`), and closes when the run finishes or expires after 1 hour (`ONBOARDING_SESSION_CLOSED`). `rac onboard-agent --for <agent>` does the same for onboarding through Claude; pass the printed ID to `rac import --proposed-by`. Start and close are logged. Onboarding agents can never receive grants. The skill is at 0.4.0.
- **One onboarding flow**: startup (`rac` CLI commands, `rac ui`) switches on one rule: only an open onboarding run may file grant proposals (`PROPOSER_NOT_ALLOWED` otherwise). It creates no standing identity. The Onboard Agent button, the Propose Grant form, `rac import` (one run per agent in the file), `rac scan`/`rac init` and `rac onboard-agent` all open a run, started by a named person, and close it. The proxy no longer files requests once the rule is on; the refusal is logged with its decision ID (`ONBOARDING_RUN_REQUIRED`). A store-wide onboarding agent from an earlier build is retired with a log entry; what it filed stays in the queue. A graph that never runs startup keeps the old behaviour.
- **Permission-system requests refused outright**: a proposal that screening marks `blocked` (an agent on the permission system, or an agent writing a protected system table) raises `ProposalRefusedError` (`PERMISSION_SYSTEM_REFUSED`), is written to the decision log, and never reaches the review queue. The scanner skips such findings and keeps them in the risk report.
- **Dashboard times**: the Approval Queue shows when each request came in and how long it has waited; Active Grants shows requested, approved and approved-by. All times show in the viewer's local zone. The selected row in Decisions is highlighted.
- **Decision records (`explain_access()`)**: every access evaluation builds a `DecisionRecord` with a whole-request stop code in `rule` (`INVALID_RESOURCE`, `INVALID_SUBJECT_CHARS`, `INVALID_SUBJECT`, `CONTROL_PLANE_PROTECTED`, `NO_TRUSTED_KEYS`, `REVOCATION_LIST_UNVERIFIED`, `GRANT_TAMPERED`, `INPUT_REJECTED`) or one entry per candidate grant in `candidates` (`SUBJECT_MISMATCH`, `REVOKED`, `OUTSIDE_WINDOW`, `SIGNATURE_INVALID`, `TTL_EXCEEDED`, `RESOURCE_NO_MATCH`, `INHERIT_REFUSED`, `ACTION_TOO_LOW`, `NO_GRANTS`), plus which subject decided. `evaluate_access()` and `can_act()` return the same values as before.
- **Always-on decision log (`agent_rac.decision_log`)**: every evaluation and every auto-proposal outcome is written to a hash-chained JSONL log (default `~/.agent_rac/decisions.jsonl`, or `AGENT_RAC_DECISION_LOG_PATH`). It cannot be switched off and is never written into the permission graph. If the log cannot be written, records go to a hash-chained backup spool in the temp directory (`AGENT_RAC_DECISION_SPOOL_PATH`), an alert fires on first use, and the spool is verified and replayed automatically once the log works again. If the spool also fails, `DecisionLogUnavailableError` is raised and the log halts until `DecisionLog.resume()`.
- **`decision_id` in responses**: `McpPolicyProxy` deny and approval-required errors carry `data.decision_id`; `AccessDeniedError.decision_id`, `GuardEvent.decision_id` and `McpProxyEvent.decision_id` are set. Reasons stay in the log and are never sent to the agent. Auto-proposed grants list the causing `decision_id` in `evidence`.

- **`rac decision <id>` and `rac decisions`**: people look up why a decision was made (plain text or `--json`), including records still in the backup spool, and list recent decisions by agent or outcome. The log's integrity is checked on every lookup.
- **Decisions tab in `rac ui`**: list and filter decisions, open any one to see each reason with a plain-language meaning, and see log integrity, backup-spool use and halt status. `GET /api/decisions` and `GET /api/decisions/<id>` (login required). The access simulator now shows the reason codes and decision ID.

- **Onboarding screening (`agent_rac.screening`)**: every proposal is marked `review`, `reject` (✗ not recommended) or `blocked` (✗ cannot be approved), with reasons: permission-system access, protected-table writes, wildcards, admin/delete, raw secrets, restricted data, infra execution, sensitive data plus egress. A proposer (`rac scan`, `rac.yaml` `recommendation`/`recommendation_reasons`, or Claude via the `rac-scope-discovery` skill) can only make a mark stricter; marks on pending proposals are re-checked against live rules on read. Marks are advisory and never change runtime decisions. The Approval Queue shows each mark and its reasons; approving a `reject` item needs an explicit "Approve anyway" (`acknowledge_recommendation`), which is written to the decision log as `approval_override`; `blocked` items cannot be approved. The risk report gains a Recommendation column and a "Flagged" section. Skill bumped to 0.3.0 with classification guidance.

### Changed
- **Permanent rule: agents cannot touch the permission system (`PERMISSION_SYSTEM_PROTECTED`)**: no non-human subject may take any action, including read, on `permissions/*`, `rac_*` tables, key stores, the revocation list, the decision log, files under `.agent_rac`/`agent_rac`, this graph's store, log, spool and watermark files, or the dashboard's web host (registered when `rac ui` starts, or listed in `AGENT_RAC_UI_HOSTS`). This covers browser automation: a browser tool call that targets the dashboard is refused even when the agent may reach internal hosts. No grant can open these, and approving such a grant fails the `no-self-escalation` invariant. Agent read on `permissions/*` and `table/rac_grants`, previously allowed, is now refused. Business tables with generic names (`audit_log`, `approvals`) keep the older rule: agents may read, never write.
- **`RacGuard` returns approval-required distinctly**: it raises `ApprovalRequiredError` (a subclass of `AccessDeniedError`) with event outcome `approval_required`, instead of a plain denial.

## [0.4.0] - 2026-12-11

### Added
- **Policy-to-Executor Compiler (`rac compile`)**: compile verified standing grants into native least-privilege PostgreSQL role DDL (`--target postgres`), outbound egress allowlist JSON (`--target egress`), and safe Docker bind mounts (`--target docker-mounts`).
- **Resource Hierarchy & Sensitivity-Guarded Inheritance (`agent_rac.hierarchy`)**: `perm:parent` containment edges across all 10 resource categories, SPARQL `perm:parent*` inheritance with sensitivity guards, MCP `perm:toolMode` scoping, and collapsible **Resource Tree** view in `rac ui` (`GET /api/resources/tree`).
- **Per-Grant Human Approval Mode (`ExecutionMode.REQUIRE_HUMAN_APPROVAL`)**: Stop List mode persisted and Ed25519-signed on grants, failing closed in `can_act()` and `rac compile`, returning JSON-RPC `-32004` (`APPROVAL_REQUIRED_ERROR_CODE`) in `McpPolicyProxy`, and configurable directly in `rac ui`.

### Security (Rounds 1–4: fail closed on unrecognised input)
- **SQL (`guard`)**: SQL is parsed with PostgreSQL's own parser (`pglast`, new dependency). Unparseable input, unknown statement types, dollar-quoted strings, MySQL executable comments, and dangerous functions (`pg_*`, `lo_*`, `dblink*`, `EXEC`, `OPENQUERY`, ...) are denied. CTE shadowing, multi-table `TRUNCATE`, and `DELETE ... USING ... RETURNING` report every table (F1, F3, B1, B2, B3).
- **MCP proxy (`mcp_proxy`)**: candidate resources combine most-restrictive, so `approval_required` is never overridden by a broader grant (E1). One bad message yields a JSON-RPC error instead of killing `run_stdio` (E4). Deep JSON, transport timeouts, and non-ASCII tokens fail closed (B21).
- **Tool modes (`hierarchy`, `grants`)**: only an exact read-verb allowlist with no compound names classifies as read, and tool modes come only from approved (signed, when required) grants (E3).
- **Resource keys and sensitivity**: control characters, surrogates, encoded traversal, empty segments, and non-canonical categories are denied instead of raising or normalising (E4, E12). Sensitive-name matching is normalised and extended; the UI now describes exclusion as best-effort (E8, C8). Built-in categories cannot be redefined (B27).
- **Network (`netsafety`, new)**: inet_aton-style IPv4 forms, IPv6-mapped addresses, wildcard DNS services, and internal suffixes are rejected in egress compilation and URL derivation (E9, F2, C12). URLs with backslashes or userinfo, remote `file://` hosts, and UNC paths are rejected (E13, F4). Internal hosts are denied by default in the guard and proxy; `extract_http_resource(..., allow_internal_hosts=True)` opts back in.
- **Compiler**: three-part and system-schema table names are rejected, DDL starts with `\set ON_ERROR_STOP on`, the revoke loop no longer skips `pg`-prefixed user schemas and also revokes schema, sequence, routine, and column privileges, Docker mounts refuse directories that contain sensitive files, only canonical `code/` resources mount, and role digests are 64 bits (E2, E5, E6, E7, E10).
- **Grants integrity**: approvers must pass `execution_mode` explicitly and never inherit the proposer's mode or risk; the UI defaults to `require_human_approval` for write and above and for MCP/API execute (E14). Invalid or duplicate stored fields deny (C13). Watermark deletion, zeroing, rollback, and directory paths fail closed (B12, cold start). Proposals per subject are capped and evaluation no longer scans proposals (E11). Invariants match broader protected names and count only active grants (B14, B26). A locked store returns 503 (B17). The replay cache never evicts live entries (B25). Strict human approver ids, no self-approval, and store-assigned provenance.
- **LangChain (`integrations.frameworks`)**: `batch`, `stream`, `transform`, and direct `func`/`coroutine` calls are checked (B20).

### Changed (breaking)
- `approve_grant()` and `edit_and_supersede_grant()` require `execution_mode`.
- Approver ids must match `human:[a-z0-9][a-z0-9._-]{0,63}` and must not name bots or agents. Proposers cannot claim a `human:` identity.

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
