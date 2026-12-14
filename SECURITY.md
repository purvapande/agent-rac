# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes (`>= 0.3.2` recommended) |
| `< 0.3.0` | No — upgrade to `>= 0.3.2` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use **GitHub Private Vulnerability Reporting** on this repository (`Security → Advisories → Report a vulnerability`) with:
- A clear description of the issue and affected component(s)
- Minimal reproduction steps or proof-of-concept script
- Impact assessment and any suggested remediation

We aim to acknowledge reports within 48 hours and publish a fix promptly once verified.

---

## Threat Model & Reference Monitor Architecture

Any access control system is only as strong as its **reference monitor**, which requires three properties:

1. **Always invoked (code + native executors):**
   - **Typed tools & MCP tool names (`@rac.guard(action, resource)`, `rac mcp-proxy`):** Tool names (`mcp/server/tool`) and typed static resource bindings have zero parser mismatch.
   - **Native executor compilation (`rac compile`):** For free-form SQL, HTTP, or filesystem tools, compile approved grants into native PostgreSQL roles (`--target postgres`), outbound egress allowlists (`--target egress`), and container bind mounts (`--target docker-mounts`) so the executor itself enforces the boundary. Argument-level SQL/URL/file extractors are provided as **defense-in-depth and shadow-mode discovery**, not a standalone replacement for database roles or OS sandboxes.
   - **MCP Proxy hardening:** Rejects non-canonical method names (while allowing standard `logging/setLevel`), matches stdio JSON-RPC response `id`s, locks `on_behalf_of` against untrusted client overrides, handles JSON-RPC batches, filters `tools/list`, `resources/list`, and `prompts/list`, enforces `prompts/get`, denies unknown methods by default, and enforces single-use capability tokens (`TokenReplayCache`).
2. **Verifiable (code):** Safety invariants (`no-self-escalation`, `no-audit-tampering`, `no-lethal-trifecta`) evaluate across **all** non-human subjects, resolve canonical vocabulary categories (`cred/*` → `secret`, `endpoint/*` → `api`, `topic/*` → `queue`), expand wildcards (`*`, `table/*`, `db.*`, `permissions/*`), block HTTP GET (`read` on `api/*`/`http/*`), `infra/*`, and egress MCP tools alongside secrets (`.env`, `secret/*`, `table/*api_key*`), skip expired grants, enforce server-derived sensitivity floors, ignore proposer-supplied `effective_from`/`effective_until` by default, and roll back legacy write paths atomically.
3. **Tamperproof (deployment + cryptography):** Code running under the same OS user identity as an untrusted agent cannot prevent that agent from modifying same-user files or simulating GUI clicks. Production deployments should separate **three identities**:
   - **The agent:** runs under its own OS user, container, VM, or sandbox without write access to the permission store, signing key, or enforcer configuration.
   - **The human approver:** proves presence using a key the agent cannot read or forge (passphrase-encrypted Ed25519 key, OS keychain/Touch ID, YubiKey, or WebAuthn/passkey user-presence check via `CallbackApprovalSigner`). Signatures and revocation lists are bound to a persistent `store_id` so dev grants/CRLs cannot be replayed into prod.
   - **The enforcer & store:** runs in a separate domain (remote Oxigraph HTTP via `PERMISSION_STORE_URL` or dedicated system service) with hash-chained JSONL audit logs (`JsonlAuditSink` + `verify_jsonl_audit_log`) and `--revocation-watermark` (failing closed if corrupt).

### 1. Local UI (`rac ui`) Session Auth, CSP & CSRF
- `rac ui` binds to `127.0.0.1` by default, serves a strict per-response nonce `Content-Security-Policy` with **zero inline event handlers** (`onclick`/`onchange`/`oninput` eliminated), requires a 256-bit CSPRNG per-session unlock token exchanged only via `POST /api/auth/unlock` or `X-RAC-Token` (`?token=` disabled), sets `HttpOnly; SameSite=Strict` cookies with an 8h TTL, requires `X-RAC-CSRF` on browser `POST` mutations, ignores `approver_id` in request bodies, and enforces strict loopback `Host` and same-origin `Origin` checks.
- **Agents cannot reach the dashboard:** the host serving `rac ui` is part of the permission system. No agent grant can name it, in any spelling (port, brackets, trailing dot, any loopback or unspecified address form), and no grant can name a file under a `.agent_rac` directory.
- **Boundary:** Protects local approvals **from browsers, malicious tabs (CSRF), and DNS rebinding**. It does **not** by itself isolate the store from a local process running as the same OS user with write access to the Oxigraph directory.

### 2. Local Agent with Shell / Filesystem Access → Use Ed25519 Signed Approvals
- To stop an agent running as the same OS user from writing unsigned approvals, stripping expiry dates, or deleting revocation triples in Oxigraph:
  1. Generate a passphrase-encrypted keypair (`rac keygen --encrypt`) or plug in an OS keychain / hardware key / WebAuthn signer via `CallbackApprovalSigner`.
  2. Configure enforcement with **only the public key** (`AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` or `--trusted-pubkeys`) and fail-closed mode (`AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true` or `--require-signed`).
  3. Set a maximum signed grant duration (`AGENT_RAC_MAX_APPROVAL_TTL_SECONDS` or `--max-ttl`) to cap rollback windows.
- Enforcement (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`) verifies:
  - The Ed25519 approval signature over `{grant_id, subject, action, resource, approved_by, approved_at, effective_from, approved_effective_until, risk_level, sensitivity, status}`
  - Earliest expiry `min(effective_until, approved_effective_until)` and absence of stripped `effectiveUntil` or duplicate injected triples
  - The Ed25519-signed monotonic `SignedRevocationList` (failing closed if deleted, tampered with, or rolled back below the enforcer's high-water mark)

### 3. Cold-Start Full-Disk Rollback Boundary
- If an agent has unrestricted write access to the entire filesystem and can roll back the embedded Oxigraph directory *before* a fresh enforcer process has seen the latest revocation sequence, `--max-ttl` bounds the maximum window.
- For complete rollback immunity across cold restarts, run Oxigraph under a separate OS user / container where the agent only has read-only access (or store `revocation_watermark_path` outside the agent's writable paths).

### 4. Row and Column Scope for SQL Tables
- **Scoped table grants:** a `table/*` grant carries a `DataScope` that names the rows (all rows, a fixed filter such as `region = 'EU'`, or only the rows of the person the agent works for) and the columns the agent may use. All columns is an explicit approver choice; a requested all-columns scope is never carried into an approval silently.
- **One grant filter:** `grant_filter` is the single place that decides whether a grant counts (signed revocation list, active window, approval signature, signed maximum duration). The access decision, the row/column check and the PostgreSQL compiler all use it, and the row/column check takes its scope from the exact grants the table decision matched.
- **Combining grants:** several grants on one table combine when one contains the other, or they share rows, or they share columns. `approve_grant` refuses any other combination with `SCOPES_CONFLICT`, so every approved set compiles to an exact rows-by-columns boundary. `table/orders` and `table/public.orders` count as one table. Superseding a grant keeps its scope unless the approver passes a new one; the replacement passes the same check and the same screening as a new proposal.
- **Request check (`check_scoped_request`, `ScopedSession`):** runs the table check first (`ACCESS_DENIED`, `APPROVAL_REQUIRED`), then reads the statement with PostgreSQL's own parser and refuses columns outside the scope (`COLUMN_NOT_ALLOWED`), including schema-qualified references, `*`, whole-row references with or without a schema, qualifiers that name no table in the statement, `NATURAL JOIN`, `JOIN ... USING` and `ON CONFLICT` columns, `INSERT` without a column list and `ON CONFLICT DO UPDATE SET` targets. The person comes only from a verified OIDC login (`ON_BEHALF_OF_REQUIRED`, `ON_BEHALF_OF_MISMATCH`) and is set per transaction in `rac.person`.
- **Database checks (`ScopedSession`):** refuses connections whose role is a superuser or bypasses row security (`PRIVILEGED_CONNECTION`), refuses when the compiled row rules for the current set of grants and every command of the request are missing or out of date, and, for tables limited by the database's own person rules (setup A), when row security is off (`ROW_SCOPE_NOT_ENFORCED`).
- **Compiled PostgreSQL rules (`rac compile --target postgres`):**
  - Column-level `GRANT`s for the listed columns, after revoking every earlier table and column privilege of the role.
  - One `RESTRICTIVE` row rule per table and command, named from the set of grants it implements, plus a permissive companion, so the agent's rows are exactly the approved rows whatever permissive policies the table already has.
  - Person link tables are read through a `SECURITY DEFINER` function that returns only the current person's links; the agent's role holds no rights on the link table.
  - Rules from earlier compiles that no longer match a grant are dropped.
- **Deployment:** connect the agent as its own compiled role through `ScopedSession`. PostgreSQL then checks column privileges and row rules on every column and row the query actually touches, and every allowed and refused request is written to the hash-chained decision log.
