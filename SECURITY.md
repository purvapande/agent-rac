# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.7.x` | Yes |
| `0.6.x` and older | No, please upgrade |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use **GitHub Private Vulnerability Reporting** on this repository (`Security → Advisories → Report a vulnerability`) with:
- A clear description of the issue and affected component(s)
- Minimal reproduction steps or proof-of-concept script
- Impact assessment and any suggested remediation

We aim to acknowledge reports within 48 hours and publish a fix promptly once verified.

---

## Threat Model & Reference Monitor Architecture

Agent RAC is designed around the three properties of a **reference monitor**:

1. **Always invoked (runtime enforcement + native executors):**
   - **Typed tools & MCP tool names (`@rac.guard`, `rac mcp-proxy`):** Static tool/resource bindings and MCP `mcp/<server>/<tool>` checks have zero parser mismatch.
   - **Native executor compilation (`rac compile`):** For free-form SQL, HTTP, or filesystem access, compile verified grants into native PostgreSQL roles (`--target postgres`), outbound egress allowlists (`--target egress`), and container bind mounts (`--target docker-mounts`) so the underlying executor enforces the boundary directly. Argument-level SQL/URL/file extractors provide defense-in-depth and shadow-mode discovery alongside native OS/DB isolation.
   - **MCP Proxy hardening:** Validates canonical JSON-RPC method names, matches stdio response IDs, locks `on_behalf_of` against untrusted client overrides, handles JSON-RPC batches, filters `tools/list`, `resources/list`, and `prompts/list`, enforces `tools/call`, `resources/read`, and `prompts/get`, denies unknown methods by default, and enforces single-use capability tokens (`TokenReplayCache`).
2. **Verifiable (SPARQL invariants & single grant filter):**
   - Built-in SPARQL invariants (`no-self-escalation`, `no-audit-tampering`, `no-lethal-trifecta`) evaluate across all non-human subjects, resolve canonical vocabulary categories, expand wildcards, block secret/restricted data combined with outbound egress, skip expired grants, enforce server-derived sensitivity floors, and roll back violations atomically.
   - `grant_filter` is the single evaluation path shared by `can_act()`, SQL column checks, and `rac compile` for revocation lists, active windows, approval signatures, and signed TTL caps.
3. **Tamperproof (identity separation + Ed25519 cryptography):**
   - Code running under the same OS user as an untrusted agent cannot rely on filesystem permissions alone to stop same-user tampering. Production deployments should separate **three identities**:
     - **The agent:** runs in its own OS user, container, VM, or sandbox without write access to the permission store, signing key, or enforcer configuration.
     - **The human approver:** authenticates approvals with a key the agent cannot read or forge (a passphrase-encrypted key, which `rac ui` unlocks for one request at a time, or from Python any key service that returns plain Ed25519 or ML-DSA signatures via `CallbackApprovalSigner`; passkeys/WebAuthn are not supported). Signatures and revocation lists are bound to a persistent `store_id` to prevent cross-environment replay.
     - **The enforcer & store:** runs in a separate trust domain (remote Oxigraph HTTP via `PERMISSION_STORE_URL` or dedicated service) with hash-chained JSONL decision logs and `--revocation-watermark`.

---

### 1. Local UI (`rac ui`) Session Auth, CSP & CSRF

- Binds to `127.0.0.1` by default and serves a strict per-response nonce `Content-Security-Policy` with zero inline event handlers.
- Requires a 256-bit CSPRNG per-session unlock token exchanged via `POST /api/auth/unlock` or `X-RAC-Token`, issues `HttpOnly; SameSite=Strict` cookies (8h TTL, bounded session table), requires `X-RAC-CSRF` on browser `POST` mutations, derives `approver_id` strictly from server startup configuration, and validates loopback `Host` and same-origin `Origin` headers.
- **Permission-system isolation:** The host serving `rac ui` (including any loopback/unspecified address spelling) and `.agent_rac` directories are permanently protected (`PERMISSION_SYSTEM_PROTECTED`); no agent grant can target them.
- **Boundary:** Protects local approvals against malicious browser tabs, CSRF, and DNS rebinding. With a passphrase-protected `--signing-key`, the token alone can't approve, change or revoke a permission, or loosen a rule: each request needs the passphrase. An unencrypted key gives no such protection. The [safe setup](docs/SAFE_SETUP.md) keeps bots under another OS account.

### 2. Local Agent with Shell / Filesystem Access (Ed25519 Signed Approvals)

To prevent a same-user local agent from forging approvals, stripping expiry dates, or deleting revocations in Oxigraph:

1. Generate a passphrase-encrypted keypair (`rac keygen --encrypt`) or connect an OS keychain / hardware key / KMS via `CallbackApprovalSigner`.
2. Configure enforcement with **only the public key** (`AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` or `--trusted-pubkeys`) and fail-closed mode (`AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true` or `--require-signed`).
3. Set a maximum signed grant duration (`AGENT_RAC_MAX_APPROVAL_TTL_SECONDS` or `--max-ttl`) to bound any cold-start rollback window.

Enforcement (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`) verifies:
- The Ed25519 signature over the canonical approval payload (including subject, action, resource, execution mode, column scope, parameter constraints, approver, timestamps, and expiry).
- Earliest expiry `min(effective_until, approved_effective_until)` and absence of stripped or duplicate injected triples.
- The Ed25519-signed monotonic `SignedRevocationList` (failing closed if deleted, tampered with, or rolled back below the enforcer's high-water mark).

**One-time approvals** of a single Review call are signed as well. The signature covers the run, agent, action, resource and exact arguments, so an approval written into the store by hand, or reused for a different call, is refused. The approver's tool also sends back a fingerprint of the request it displayed (`request_digest`), and nothing is signed if the stored request has changed since. A signed one-time approval is valid for 15 minutes and is used once. The record of used approvals is held in memory: after an enforcer restart, an agent that can delete marks from the store could reuse an approval until those 15 minutes end.

### 3. Cold-Start Full-Disk Rollback Boundary

- If an agent has full write access to the host filesystem and rolls back the embedded Oxigraph directory before a fresh enforcer starts, `--max-ttl` caps the maximum exposure window.
- For complete rollback immunity across cold restarts, run Oxigraph under a separate OS user or container where the agent has no write access, and store `revocation_watermark_path` outside the agent's writable paths.

### 4. SQL Column Scope & Database Logins

- **Explicit column allowlists:** A scoped `table/*` grant lists the exact columns an agent may access; unlisted columns (including columns added later) are refused. All-columns access requires an explicit approver choice.
- **Query enforcement (`ScopedSession`):** Runs the table permission check first (`ACCESS_DENIED` / `APPROVAL_REQUIRED`), parses the SQL with PostgreSQL's `pglast` parser, and refuses unlisted columns (`COLUMN_NOT_ALLOWED`) including `*`, whole-row references, `NATURAL JOIN`, `JOIN ... USING`, `ON CONFLICT` columns, and unqualified `INSERT`s.
- **Privileged login rejection:** `ScopedSession` refuses database logins that bypass row-level security (`PRIVILEGED_CONNECTION`: superusers, `BYPASSRLS` roles, or table owners without `FORCE ROW LEVEL SECURITY`).
- **Compiled PostgreSQL roles (`rac compile --target postgres`):** Emits explicit column-level `GRANT` statements after revoking all prior table/column privileges for the role.

### 5. Read-Only Graph Inspector (`rac inspect`)

- **Read-only Graph Inspector (`rac inspect`):** Binds strictly to `127.0.0.1`, opens the Oxigraph store via `Store.read_only()`, exposes no write endpoints, and never mutates the store.

### 6. Explicitly Out of Scope: Raw Terminal & Shell Execution

- **Arbitrary shell / terminal command execution is out of scope** for Agent RAC policy enforcement. Free-form CLI tools (`sh`, `bash`, `git`, `find`, `rg`, `pytest`, `npm`, etc.) are arbitrary code-execution surfaces with complex flag parsers, environment hooks, and workspace configuration files (`.git/config`, `conftest.py`, `package.json`) that cannot be reliably constrained by command-line string parsing.
- **Recommended architecture:**
  - Expose sensitive or external capabilities (databases, APIs, GitHub, cloud, files) as **structured MCP tools** or **`@rac.guard`-wrapped functions**, where Agent RAC enforces deterministic grants and parameter limits.
  - When an agent requires a local shell to run builds or tests, enforce containment at the **OS/container sandbox boundary** (read-only mounts via `rac compile --target docker-mounts`, `--network=none` or an egress proxy, and zero credentials in the container environment).
