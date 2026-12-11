# Agent RAC Risk Matrix & Safety Invariants

This reference documents the deterministic risk scoring matrix in `agent_rac.scanner.score_finding` and the 4 built-in SPARQL safety invariants in `agent_rac.invariants`.

---

## 1. Base Risk Scoring Matrix (`Sensitivity × ActionTier`)

Base risk is computed deterministically from the product of `SensitivityLevel.rank` (1–5) and `ActionTier.rank` (1–6):

- `product <= 3` -> **`low`**
- `4 <= product <= 9` -> **`medium`**
- `10 <= product <= 15` -> **`high`**
- `product >= 16` -> **`critical`**

| Sensitivity (Rank) | `read` (1) | `propose` (2) | `execute` (3) | `write` (4) | `delete` (5) | `admin` (6) |
| --- | --- | --- | --- | --- | --- | --- |
| **`public`** (1) | `low` (1) | `low` (2) | `low` (3) | `medium` (4) | `medium` (5) | `medium` (6) |
| **`internal`** (2) | `low` (2) | `medium` (4) | `medium` (6) | `medium` (8) | `high` (10) | `high` (12) |
| **`confidential`** (3) | `low` (3) | `medium` (6) | `medium` (9) | `high` (12) | `high` (15) | `critical` (18) |
| **`restricted`** (4) | `medium` (4) | `medium` (8) | `high` (12) | `critical` (16) | `critical` (20) | `critical` (24) |
| **`control_plane`** (5) | `medium` (5) | `high` (10) | `high` (15) | `critical` (20) | `critical` (25) | `critical` (30) |

---

## 2. Contextual Risk Elevation Rules

After computing the base risk level from `Sensitivity × ActionTier`, `score_finding` applies contextual elevations (ordered `low < medium < high < critical`, capped at `critical`):

1. **Wildcard Resources (`is_wildcard=True`, flag: `wildcard`)**:
   - Triggered for `*`, `<cat>/*` (e.g., `code/*`, `table/*`, `mcp/<server>/*`, `secret/*`, `api/*`, `infra/*`), `db.*`, or `http.*`.
   - **Elevation**: **+1 risk tier** (capped at `critical`).
2. **Dynamic Access Patterns (`is_dynamic=True`, flag: `dynamic`)**:
   - Triggered when static analysis detects non-literal targets: variable paths in `open()` or `Path`, dynamic `os.environ` / `os.getenv` keys, concatenated or f-string SQL in `execute()`, variable HTTP URLs/paths, or dynamic subprocess commands/arguments.
   - **Elevation**: **+1 risk tier** (capped at `critical`).
   - *Note*: Wildcard + dynamic flags stack (up to **+2 tiers**, capped at `critical`).
3. **Lethal Trifecta (`lethal_trifecta=True`, flag: `lethal_trifecta`)**:
   - Triggered across a discovery report when the **same agent** accesses sensitive/secret resources (`secret/*` or sensitivity `restricted` / `control_plane`) **AND** performs external egress (`api/*` or `queue/*`).
   - **Elevation**: Immediately elevates **all participating sensitive and egress findings to `critical`** and flags the report for strict human review.

---

## 3. Built-in SPARQL Safety Invariants

Every grant lifecycle transition that activates permissions in Oxigraph runs all enabled invariants in `agent_rac.invariants.INVARIANTS` with **atomic rollback** on failure. All 4 built-in presets are enabled by default in `block` mode:

| Invariant Name | Default Mode | What It Enforces |
| --- | --- | --- |
| **`no-self-escalation`** | `block` | No `agent:*` may hold active `write`, `delete`, or `admin` on `permissions/*` (or legacy `approve` on `resource/feature/*`), and no `agent:*` may appear as `approvedBy` on any active approved grant. |
| **`no-audit-tampering`** | `block` | No `agent:*` or `role:*` may hold active `write`, `delete`, or `admin` on `table/audit_log` (any resource containing `audit_log`) or any `control_plane` audit resource. |
| **`no-lethal-trifecta`** | `block` | No `agent:*` may simultaneously hold active `read`+ on `secret/*` (or `restricted`-sensitivity resources) **and** active `execute`/`write`/`delete`/`admin` on external egress (`http/*`, `http.*`, `api/*`, `queue/*`, `channel/*`). |
| **`separation-of-duties`** | `block` | Grant proposer must not equal grant approver (`proposedBy != approvedBy`, case-insensitive) on any active approved grant. |

### Operational Implications During Discovery

- **Proposals are safe to stage**: Staging `status="proposed"` grants does not activate them; invariants guard active (`approved`) grants.
- **Self-approval is impossible**: Attempting to approve as `agent:*` is blocked both by `approve_grant` input validation and by `no-self-escalation`, while approving one's own proposal is blocked by `separation-of-duties`.
- **Resolving Lethal Trifecta**: When a codebase triggers `lethal_trifecta`, human administrators must either reject/remove the external egress grant, reject/remove the secret/restricted grant, or split the agent into isolated sub-agents before approval.


## Onboarding Recommendations (advisory)

Every proposal carries a mark for the human admin. It never changes runtime decisions.

| Mark | Set by | Typical triggers |
| --- | --- | --- |
| `blocked` | System only | Agent access to the permission system (any action); agent write/delete/admin on protected system tables. |
| `reject` | System or proposer | Wildcards; `admin` or `delete`; raw secrets/credentials; restricted or secret sensitivity; infra execution; sensitive data plus egress. |
| `review` | Default | Everything else. |

A proposer's mark can only raise the level. The stored mark is re-checked against the live rules whenever a proposal is read, so editing the store cannot loosen it.
