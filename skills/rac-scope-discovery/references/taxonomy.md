# Agent RAC Resource Taxonomy & Action Lattice

This reference documents the canonical resource categories, sensitivity levels, IRI shapes, and normalized 6-tier action lattice defined in `agent_rac.vocabulary`.

---

## 1. Canonical Resource Categories (10 Built-in)

Every resource in Agent RAC is classified into one of 10 canonical categories (extensible via `register_category(...)`):

| Category | Aliases | Default Sensitivity | Description |
| --- | --- | --- | --- |
| `code` | `file`, `src`, `module` | `internal` | Source files, repositories, modules, and filesystem paths. |
| `table` | `db`, `database` | `confidential` | Relational tables, schemas, and named databases. |
| `doc` | `corpus`, `vector`, `extraction`, `dictionary` | `internal` | Documents, corpora, vector stores, and knowledge artifacts. |
| `mcp` | `tool` | `internal` | MCP servers, tools, and callable agent capabilities. |
| `api` | `http`, `endpoint` | `internal` | Outbound or internal HTTP/REST/GraphQL APIs and hosts. |
| `queue` | `channel`, `topic` | `internal` | Message queues, event topics, and external messaging channels. |
| `secret` | `cred`, `credential` | `restricted` | Secrets, API keys, tokens, and credential vaults. |
| `infra` | `script`, `shell`, `command` | `restricted` | Shell commands, scripts, containers, and cloud infrastructure. |
| `user` | `team`, `org`, `role`, `feature`, `group` | `control_plane` | Users, teams, organizations, roles, features, and resource groups. |
| `agent` | *(none)* | `control_plane` | AI agents and sub-agents subject to governance. |

---

## 2. Sensitivity Levels (5 Tiers)

| Sensitivity Level | Rank | Typical Usage |
| --- | --- | --- |
| `public` | 1 | Public documentation, open datasets, non-sensitive public APIs. |
| `internal` | 2 | Source code, internal docs, MCP tools, internal APIs, queues. |
| `confidential` | 3 | Relational database tables, business/customer records. |
| `restricted` | 4 | Secrets, API keys, credentials, shell/infrastructure execution. |
| `control_plane` | 5 | Users, roles, agents, permission graphs, and audit logs. |

---

## 3. Canonical IRI Shapes

Resource keys use the form `<category>/<identifier>` and map deterministically to canonical IRIs using `IRI_BASE_URL` (default: `urn:agent-rac`):

```text
urn:agent-rac/resource/<cat>/<id>
```

### Round-Trip Examples

| Resource Key | Canonical IRI |
| --- | --- |
| `code/src/app.py` | `urn:agent-rac/resource/code/src/app.py` |
| `table/orders` | `urn:agent-rac/resource/table/orders` |
| `doc/runbooks/deploy.md` | `urn:agent-rac/resource/doc/runbooks/deploy.md` |
| `mcp/github/create_pr` | `urn:agent-rac/resource/mcp/github/create_pr` |
| `api/api.stripe.com` | `urn:agent-rac/resource/api/api.stripe.com` |
| `queue/billing-events` | `urn:agent-rac/resource/queue/billing-events` |
| `secret/STRIPE_API_KEY` | `urn:agent-rac/resource/secret/STRIPE_API_KEY` |
| `infra/git` | `urn:agent-rac/resource/infra/git` |
| `user/alice` | `urn:agent-rac/resource/user/alice` |
| `agent/billing-bot` | `urn:agent-rac/resource/agent/billing-bot` |

**Alias Sub-Namespace Preservation:** When a category alias is supplied instead of the canonical name (for example, `db/analytics`), `resource_to_iri` preserves the alias as a sub-namespace under the canonical category:

- `db/analytics` -> `urn:agent-rac/resource/table/db/analytics`

**Wildcard & Prefix Matching:** During grant evaluation, `GrantStore` supports exact matches, global wildcard `*`, category wildcards (`<cat>/*`, `db.*`, `http.*`), and trailing-slash directory prefixes (`code/src/`). Wildcards elevate finding risk and should be narrowed before approval.

---

## 4. 6-Tier Normalized Action Lattice

Actions form a strictly ordered 6-tier monotonic lattice from weakest to strongest:

```text
read (1) < propose (2) < execute (3) < write (4) < delete (5) < admin (6)
```

Holding a stronger tier satisfies any weaker tier (`action_satisfies(held, required)` is `True` iff `held.rank >= required.rank`). For example, an approved `write` grant satisfies `read`, `propose`, `execute`, and `write`, but does **not** satisfy `delete` or `admin`.

### Action Tier & Alias Table

| Action Tier | Rank | Built-in Aliases (`DEFAULT_ACTION_ALIASES`) | Satisfies (`ActionTier.closure` inverse) |
| --- | --- | --- | --- |
| `read` | 1 | `read`, `select`, `view`, `get`, `list`, `search`, `query`, `inspect` | `read` |
| `propose` | 2 | `propose`, `draft`, `suggest`, `submit` | `read`, `propose` |
| `execute` | 3 | `execute`, `call`, `invoke`, `run`, `trigger` | `read`, `propose`, `execute` |
| `write` | 4 | `write`, `insert`, `update`, `create`, `add`, `edit`, `put`, `post`, `patch`, `publish`, `send` | `read`, `propose`, `execute`, `write` |
| `delete` | 5 | `delete`, `remove`, `drop`, `destroy`, `purge` | `read`, `propose`, `execute`, `write`, `delete` |
| `admin` | 6 | `admin`, `manage`, `approve`, `grant`, `revoke`, `owner` | `read`, `propose`, `execute`, `write`, `delete`, `admin` |

Custom enterprise action aliases can be mapped onto any of the 6 tiers via `register_action_alias(alias, tier)`.
