# Agent RAC reference

Commands, settings and extras. Start with the [README](../README.md) or the [setup guide](GETTING_STARTED.md).

## CLI Reference (`rac`)

| Command | Purpose |
| --- | --- |
| `rac ui [--port 8787] [--store <dir>] [--scan-root <dir> \| --no-scan-root] [--signing-key <pem>]` | Launch the embedded Local UI (workspace access is enabled on the current directory by default; pass `--no-scan-root` to disable). |
| `rac scan <scope> --agent <id> [--yaml-out rac.yaml] [--report-out report.md]` | Scan Python/polyglot code, SQL, MCP configs, and secrets; score risk and stage `proposed` grants. |
| `rac init [scope] [--agent <id>]` | Zero-to-policy initialization: scans a directory, stages proposals, exports `rac.yaml`, and prints shadow proxy commands. |
| `rac check --agent <id> --action <act> --resource <res>` | Evaluate access (`0` = allow, `1` = deny). Supports `--on-behalf-of`, `--at`, `--require-signed`, `--trusted-pubkeys`, and `--max-ttl`. |
| `rac mcp-proxy --agent <id> --server <name> -- <cmd...>` | Run the drop-in stdio MCP Policy Proxy (`--mode enforce\|shadow`, `--require-signed`, `--max-ttl`, `--audit-jsonl`). |
| `rac compile --agent <id> --target <postgres\|egress\|docker-mounts>` | Compile verified grants into native PostgreSQL DDL, egress allowlist JSON, or safe Docker bind mounts. |
| `rac doctor [--store <dir>] [--json]` | Run SHACL-aligned structural & referential health checks on the permission graph and show recent validation errors. |
| `rac inspect [--store <dir>] [--port 8799]` | Launch the read-only local RDF Graph Inspector (`Store.read_only`) to visually debug nodes, edges, and quads alongside live processes. |
| `rac history [--subject <id>] [--as-of <ISO-8601>] [--grant-id <id>]` | Inspect point-in-time grant state or trace a grant's `supersedes` lineage. |
| `rac decisions [--agent <id>]` / `rac decision <id>` | List recent access decisions or inspect the exact reason codes and integrity of a decision ID. |
| `rac export --out rac.yaml [--include-history]` | Export grants from Oxigraph to declarative `rac.yaml`. |
| `rac import rac.yaml [--proposed-by <id>]` | Import `rac.yaml` declarations as `status="proposed"` grants (never auto-approves). |
| `rac keygen [--encrypt] [--out-private <pem>] [--out-public <pem>]` | Generate an Ed25519 approver keypair for cryptographically signed approvals and revocation lists. |

## Configuration

| Environment Variable | Description | Default |
| --- | --- | --- |
| `PERMISSION_STORE_URL` | Remote Oxigraph HTTP SPARQL endpoint (use `docker compose up -d` to share one store across `rac ui` and live agents). | *(unset)* |
| `OXIGRAPH_STORE_PATH` | Local directory for the embedded Oxigraph store. | `/data/oxigraph` |
| `IRI_BASE_URL` | Base IRI namespace for RDF permission graph nodes. | `urn:agent-rac` |
| `AGENT_RAC_SCAN_ROOT` | Workspace root directory for `rac ui` file & codebase browsing. | Current working directory |
| `AGENT_RAC_WORKSPACE_ROOT` | Workspace root used to normalize relative vs. external `code/@abs/...` file paths. | Process startup directory |
| `AGENT_RAC_TRUSTED_APPROVER_PUBKEYS` | Comma-separated paths/PEMs of trusted Ed25519 approver public keys. | *(unset)* |
| `AGENT_RAC_REQUIRE_SIGNED_APPROVALS` | Fail closed (`true`) unless all active approvals and revocations are signed by a trusted key. | `false` (auto `true` if keys set) |
| `AGENT_RAC_MAX_APPROVAL_TTL_SECONDS` | Maximum allowed TTL in seconds for signed approvals. | *(unset)* |
| `AGENT_RAC_DECISION_LOG_PATH` | Path to the hash-chained JSONL decision log. | `~/.agent_rac/decisions.jsonl` |
| `AGENT_RAC_AUDIT_JSONL_PATH` | Optional JSONL sink path for `rac mcp-proxy` audit telemetry. | *(unset)* |

## Cryptographically Signed Approvals (Ed25519)

When an agent runs on the same machine as the permission store, enable **Ed25519 signed approvals** so enforcement verifies every approval and revocation against trusted **public keys** only:

```bash
# 1. Generate a passphrase-encrypted Ed25519 keypair (private key mode 0600)
rac keygen --encrypt \
  --out-private ~/.rac/approver.priv.pem \
  --out-public ~/.rac/approver.pub.pem

# 2. Enforce fail-closed (enforcement holds ONLY the public key)
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=~/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_MAX_APPROVAL_TTL_SECONDS=3600

# 3. Sign approvals & revocations in the local UI (it asks for the passphrase every time)
rac ui --store ./perm-store --signing-key ~/.rac/approver.priv.pem
```

Any unsigned grant, forged approval, stripped expiry date, duplicate injected triple, or deleted/rolled-back revocation is automatically denied. The [safe setup](SAFE_SETUP.md) is the recommended way to use this; [`SECURITY.md`](../SECURITY.md) has the full threat model.

## Compile Grants to Native Executor Controls (`rac compile`)

Compile verified grants directly into native infrastructure controls with zero argument-parser mismatch:

```bash
# Least-privilege PostgreSQL role & column DDL (run with psql)
rac compile --agent billing-bot --target postgres --store ./perm-store --out billing.sql

# Outbound HTTP proxy allowlist JSON (Envoy, Squid, Cilium, egress proxies)
rac compile --agent billing-bot --target egress --store ./perm-store

# Read-only / read-write Docker bind mounts from approved code/* grants
rac compile --agent billing-bot --target docker-mounts --workspace-root . --store ./perm-store
```

## Hand one approved call to another process

Mint a short-lived, single-use HMAC token with `issue_capability_token` and check it with `verify_capability_token`.

## Bundled Agent Skill (`rac-scope-discovery`)

Install [`skills/rac-scope-discovery`](../skills/rac-scope-discovery/SKILL.md) into your coding agent (**Antigravity**, **Claude Code**, **Cursor**, or **GitHub Copilot**) to scan repositories, flag unsafe findings, stage `proposed` grants, and wire `@rac.guard` / `rac mcp-proxy`:

```bash
# Example for Antigravity
mkdir -p ~/.gemini/antigravity/skills/rac-scope-discovery
cp -r skills/rac-scope-discovery/* ~/.gemini/antigravity/skills/rac-scope-discovery/
```

## GitHub Action (`rac-scan`)

Run automated permission discovery and PR risk reports on every pull request:

```yaml
- uses: purvapande/agent-rac/.github/actions/rac-scan@main
  with:
    scope: ./src
    agent-id: billing-bot
    fail-on-critical: "true"
    post-pr-comment: "true"
```
