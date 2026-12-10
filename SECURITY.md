# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No — upgrade to `>= 0.3.1` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use **GitHub Private Vulnerability Reporting** on this repository (`Security → Advisories → Report a vulnerability`) with:
- A clear description of the issue and affected component(s)
- Minimal reproduction steps or proof-of-concept script
- Impact assessment and any suggested remediation

We aim to acknowledge reports within 48 hours and publish a fix promptly once verified.

---

## Threat Model & Security Boundaries

Agent RAC is designed to be explicit about what each control protects against:

### 1. Local UI (`rac ui`) Session Auth & CSRF
- `rac ui` binds to `127.0.0.1` by default, requires a 256-bit CSPRNG per-session unlock token (never embedded in unauthenticated `GET /` HTML and never passed in `webbrowser.open()` arguments), sets `HttpOnly; SameSite=Strict` cookies with an 8h TTL and bounded session eviction, requires `X-RAC-CSRF` on browser `POST` mutations, ignores `approver_id` in request bodies, and enforces strict loopback `Host` and same-origin `Origin` checks.
- **Boundary:** This protects local approvals **from browsers, malicious tabs (CSRF), and DNS rebinding**. It does **not** by itself isolate the store from a local process running as the same OS user with write access to the Oxigraph directory.

### 2. Local Agent with Shell / Filesystem Access → Use Ed25519 Signed Approvals
- To stop an agent running as the same OS user from writing unsigned approvals, stripping expiry dates, or deleting revocation triples in Oxigraph:
  1. Generate a passphrase-encrypted keypair (`rac keygen --encrypt`) or plug in an OS keychain / hardware key via `CallbackApprovalSigner`.
  2. Configure enforcement with **only the public key** (`AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` or `--trusted-pubkeys`) and fail-closed mode (`AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true` or `--require-signed`).
  3. Set a maximum signed grant duration (`AGENT_RAC_MAX_APPROVAL_TTL_SECONDS` or `--max-ttl`) to cap rollback windows.
- Enforcement (`can_act`, `@rac.guard`, `rac mcp-proxy`, `rac check`) verifies:
  - The Ed25519 approval signature over `{grant_id, subject, action, resource, approved_by, approved_at, effective_from, approved_effective_until}`
  - Earliest expiry `min(effective_until, approved_effective_until)` and absence of stripped `effectiveUntil` or duplicate injected triples
  - The Ed25519-signed monotonic `SignedRevocationList` (failing closed if deleted, tampered with, or rolled back below the enforcer's high-water mark)

### 3. Cold-Start Full-Disk Rollback Boundary
- If an agent has unrestricted write access to the entire filesystem and can roll back the embedded Oxigraph directory *before* a fresh enforcer process has seen the latest revocation sequence, `--max-ttl` bounds the maximum window.
- For complete rollback immunity across cold restarts, run Oxigraph under a separate OS user / container where the agent only has read-only access (or store `revocation_watermark_path` outside the agent's writable paths).
