---
name: rac-scope-discovery
description: Discover, contextualize, and stage least-privilege Agent RAC permission proposals for an AI agent codebase, then guide human administrators through Approval Queue review and deterministic enforcement wiring (@rac.guard / rac mcp-proxy).
version: 0.2.0
---

# Agent RAC Scope Discovery

Use this skill to onboard an AI agent into **Agent RAC** governance with least-privilege, human-approved permissions and deterministic runtime enforcement.

Before interpreting findings or writing reasoning, consult the bundled reference guides:
- [Resource Taxonomy & Action Lattice](references/taxonomy.md) — the 10 canonical resource categories, aliases, default sensitivities, canonical IRI shapes, and 6-tier action lattice.
- [Risk Matrix & Safety Invariants](references/risk_matrix.md) — `Sensitivity × ActionTier` scoring, contextual elevation rules, and the 4 built-in SPARQL safety invariants.

---

## 4-Step Discovery & Onboarding Workflow

### Step 1: Confirm Scope

Identify and confirm the discovery boundary with the user before running any scan:

1. **Agent ID**: The canonical identifier for the agent being governed (e.g., `billing-agent` / `agent:billing-agent`).
2. **Target Repository / Directory**: The root path containing the agent's source code and configuration.
3. **Key Surfaces to Verify in Scope**:
   - **Python source files** (`*.py`): imports, `open()` / `Path` file I/O, `subprocess` / `os.system`, `httpx` / `requests` / `aiohttp` calls, FastMCP `@mcp.tool` decorators, and `os.getenv` / `os.environ` lookups.
   - **MCP configurations** (`mcp.json`, `.mcp.json`, `*mcp*.json`): configured `mcpServers` entries.
   - **SQL & ORM schemas** (`*.sql`, SQLAlchemy `__tablename__` / `Table(...)`, Alembic `op.*` migrations, raw SQL strings).
   - **Environment / secret templates** (`.env`, `.env.example`, `.env.*`).
4. **Oxigraph Store Path** (optional): Confirm whether to use the default store or an explicit `--store <path>`.

### Step 2: Discover & Contextualize

Run the deterministic multi-surface scanner to extract concrete resource accesses, stage initial proposals, and emit both declarative YAML and a Markdown risk report:

```bash
rac scan <scope> --agent <id> --yaml-out rac.yaml --report-out rac-risk-report.md
```

*(Pass `--store <path>` if targeting a specific Oxigraph store directory.)*

After the scan completes, **contextualize** the deterministic findings against the repository's documentation, system prompts, and READMEs:

1. **Intent vs. Observed Behavior**: Compare what the agent is *supposed* to do (per docs, prompts, and READMEs) against the resources actually touched in code and config. Flag any unexpected tables, outbound hosts, secrets, or shell commands.
2. **Dynamic Access Anomalies**: Inspect every entry in `Dynamic Access Flags` (variable `open()` paths, dynamic `os.environ` keys, concatenated/f-string SQL in `execute()`, variable HTTP URLs, dynamic subprocess commands). Recommend narrowing or replacing dynamic patterns with explicit allowlists.
3. **Wildcard Grants**: Flag any wildcard findings (`*`, `<cat>/*`, `mcp/<server>/*`, `db.*`, `http.*`) and recommend narrowing them to concrete resource identifiers before approval.
4. **Lethal Trifecta**: If the report flags **Lethal Trifecta Detected** (sensitive/secret access combined with external `api/*` or `queue/*` egress), highlight every participating `CRITICAL` finding—the built-in `no-lethal-trifecta` SPARQL invariant will block simultaneous approval unless the architecture is decomposed or egress/secret access is removed.

### Step 3: Stage Proposals (Never Self-Approve)

Verify that every discovered permission is staged in Oxigraph with **`status="proposed"`** and complete audit metadata:

- **`evidence`**: Exact `file:line` location from the scan (e.g., `app/worker.py:42`).
- **`riskLevel`**: Contextual risk level (`low`, `medium`, `high`, `critical`) per [references/risk_matrix.md](references/risk_matrix.md).
- **`reasoning`**: Clear, human-readable explanation of *why* the agent accesses the resource and whether it aligns with documented intent.

If you refine `rac.yaml` (for example, narrowing a wildcard or adding clearer reasoning), stage the updated proposals via:

```bash
rac import rac.yaml --proposed-by <proposer-id>
```

> **HARD SECURITY RULE — NEVER SELF-APPROVE GRANTS**
>
> Agents **MUST NEVER** approve their own grants or any other agent's grants.
> - `approve_grant(...)` strictly rejects any `approver_id` starting with `agent:` (`ValueError`).
> - The `no-self-escalation` SPARQL invariant blocks any `agent:*` from appearing as `approvedBy` or holding `write`/`delete`/`admin` on `permissions/*`.
> - The `separation-of-duties` SPARQL invariant enforces `proposedBy != approvedBy` on every active approved grant.
> - Unapproved (`status="proposed"`) grants **never** authorize access (`can_act(...)` returns `False` until a human approves).

### Step 4: Admin Review & Enforcement Wiring

1. **Direct Human Administrator to the Approval Queue**:
   - Start or point the admin to the Agent RAC Admin Server (`rac serve`, default port `8000`) and open the **Approval Queue** tab in the Admin Dashboard.
   - Instruct the human administrator to review each `proposed` grant's `evidence`, `riskLevel`, and `reasoning`, narrow overly broad resources or actions, set temporal TTLs (`effectiveFrom` / `effectiveUntil`) where appropriate, and **Approve** or **Reject** each proposal.
   - Administrators can verify effective permissions at any time using:
     ```bash
     rac check --agent <id> --action <action> --resource <category>/<resource>
     rac history --subject agent:<id>
     ```

2. **Offer to Wire Deterministic Runtime Enforcement**:
   Once proposals are staged (or approved), offer to wire deterministic enforcement into the agent's runtime so every tool call is checked against Oxigraph:

   - **Python Tool Functions (`@rac.guard`)**:
     ```python
     from agent_rac import (
         PermissionGraph,
         RacGuard,
         extract_file_resource,
         extract_http_resource,
         extract_sql_resource,
     )

     graph = PermissionGraph()
     rac = RacGuard(graph, agent_id="<id>", mode="enforce")  # start with mode="shadow" to observe safely

     @rac.guard(extractor=extract_sql_resource("query"))
     def run_query(query: str):
         ...

     @rac.guard(extractor=extract_http_resource("url", action="write"))
     def post_webhook(url: str, payload: dict):
         ...

     @rac.guard("read", "code/config/settings.yaml")
     def load_settings():
         ...
     ```
   - **MCP Servers (`rac mcp-proxy`)**:
     Wrap any stdio MCP server command behind the deterministic JSON-RPC 2.0 policy proxy (hides unauthorized tools on `tools/list`, blocks unauthorized `tools/call` and `resources/read` with JSON-RPC `-32003`):
     ```bash
     # Shadow rollout with automatic proposal staging:
     rac mcp-proxy --agent <id> --server <server-name> --mode shadow --auto-propose -- <upstream-mcp-command>

     # Deterministic enforcement:
     rac mcp-proxy --agent <id> --server <server-name> --mode enforce -- <upstream-mcp-command>
     ```
