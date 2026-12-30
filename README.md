# Agent RAC: permissions and human approval for AI agents

**Control which MCP tools, database tables, files and APIs your AI agent can use. Everything is denied until you allow it, and risky calls wait for a person.**

[![CI](https://github.com/purvapande/agent-rac/actions/workflows/ci.yml/badge.svg)](https://github.com/purvapande/agent-rac/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-rac)](https://pypi.org/project/agent-rac/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Agent RAC sits between an AI agent and its tools. It checks every call that goes through it, including the arguments, before the tool runs. The check is ordinary code, not another LLM, so a prompt cannot talk it into saying yes.

![The approval queue: support-bot asks to run create_refund for 180 on order A-1042, with Approve Once and Deny buttons](https://raw.githubusercontent.com/purvapande/agent-rac/main/docs/images/approval-queue.png)

Works with **Claude Code, Claude Desktop, Cursor, Codex CLI** and other MCP clients through an MCP proxy, and with **LangChain, LangGraph, CrewAI, OpenAI Agents SDK, PydanticAI and Google ADK** through a Python library. It runs on your machine and is Apache 2.0 licensed.

**Start here:** [using MCP servers](docs/MCP_TUTORIAL.md) (no code to change) or [writing Python tools](#try-it-in-one-minute).

## The problem

Most agents get all or nothing. Give one a database connection and it can read every table. Give it a payments tool and it can refund any amount. The usual alternative is a permission prompt for every step, until you click yes without reading.

Agent RAC lets routine calls through, refuses what you never allowed, and asks only where you said to ask:

| The agent tries to | You allowed | Result |
| --- | --- | --- |
| `SELECT id FROM orders` | read `orders` | runs |
| `SELECT * FROM payroll` | read `orders` | refused |
| `DROP TABLE orders` | read `orders` | refused |
| `refund(amount=15)` | refunds up to 20 | runs |
| `refund(amount=5000)` | refunds up to 20 | refused |
| `cancel_order(A-1042)` | cancelling, with review | waits for you |

## Try it in one minute

Needs Python 3.12 or newer. No API key, no server.

```bash
pip install agent-rac
```

```bash
curl -O https://raw.githubusercontent.com/purvapande/agent-rac/main/examples/quickstart.py
```

```bash
python quickstart.py
```

```text
ALLOWED  read orders: ran it
REFUSED  read payroll: Agent 'support-bot' denied 'read' on 'table/payroll'
REFUSED  drop orders: Agent 'support-bot' denied 'delete' on 'table/orders'
ALLOWED  refund 15: refunded 15
REFUSED  refund 5000: Agent 'support-bot' denied 'execute' on 'mcp/shop/refund'
```

The [script](examples/quickstart.py) is about 60 lines. The part that matters:

```python
allow("read", "table/orders")
allow("execute", "mcp/shop/refund",
      param_constraints=[{"param": "amount", "op": "lte", "value": "20"}])

run_sql, refund = guard_tools([run_sql, refund], graph,
                              agent_id="support-bot", server_name="shop")
```

## Add permissions to an MCP server

You don't change the MCP server. You put `rac mcp-proxy` in front of it. The [MCP tutorial](docs/MCP_TUTORIAL.md) does this step by step with a sample server.

**1. Start a shared permission store.** It lets the approval screen and the proxy run at the same time.

```bash
docker run -d --name rac-store -p 127.0.0.1:7878:7878 -v rac-data:/data ghcr.io/oxigraph/oxigraph:latest serve --location /data --bind 0.0.0.0:7878
```

From a clone of this repository, `docker compose up -d` does the same.

**2. Open the approval screen** and choose what the agent may do. It finds the MCP servers already set up on your machine and lists their tools.

```bash
PERMISSION_STORE_URL=http://127.0.0.1:7878 rac ui --approver human:alice
```

**3. Wrap the server** in your MCP client's config:

```json
{
  "mcpServers": {
    "github": {
      "command": "rac",
      "args": [
        "mcp-proxy", "--agent", "dev-assistant", "--server", "github", "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ],
      "env": { "PERMISSION_STORE_URL": "http://127.0.0.1:7878" }
    }
  }
}
```

The agent now sees only the tools you allowed. A tool set to **Review** makes the call wait and puts it on your screen. After you approve, the agent makes the same call again and it goes through once.

Not ready to block anything? Add `--mode shadow` to log what would have been refused. Add `--auto-propose` to turn those refusals into permission requests you can approve.

Before you rely on it, follow the [safe setup](docs/SAFE_SETUP.md). It makes every approval need your passphrase and keeps your bots away from the permission store.

No Docker? Use `--store ./perm-store` for both commands instead. Only one of them can then run at a time, so set permissions first, close the screen, and start the agent.

## Protect Python tools

```python
from agent_rac import PermissionGraph, RacGuard, extract_sql_resource
from agent_rac.integrations import guard_tools

graph = PermissionGraph(store_path="./perm-store")

# A list of LangChain, CrewAI, OpenAI Agents or PydanticAI tools
safe_tools = guard_tools(my_tools, graph, agent_id="support-bot")

# Or a single function
rac = RacGuard(graph, agent_id="support-bot", mode="enforce")

@rac.guard(extractor=extract_sql_resource())
def run_query(query: str) -> list[dict]:
    return execute_sql(query)
```

The [setup guide](docs/GETTING_STARTED.md) covers each framework, Google ADK and SQL connections.

## What you can control

- **MCP tools:** which tools an agent sees and calls, split into read, create, update and delete.
- **Arguments:** limits such as `amount <= 20`, and which parameter names a table or file.
- **Databases:** tables and single columns. `SELECT *` is refused when only some columns are allowed. SQL may use common calculations but not stored functions.
- **Files:** folders or single files, for read, edit or delete. `.env` files and keys are left out of folder permissions.
- **Order of steps:** for example, a refund only after a successful order lookup in the same run.
- **Data leaks:** stop an agent that has read sensitive data from sending it out.
- **Time:** permissions can expire after 15 minutes, a day or any period you choose.

Every decision is logged with its reason. `rac decision <id>` explains one, and you can look up what an agent was allowed to do at any past moment.

## Why not just...

**...use a read-only database user?** Do that too. It is the stronger wall, and `rac compile --target postgres` writes the role for you. Agent RAC adds what a role can't: limits on arguments, approval of single calls, and the same rules for tools that aren't databases.

**...run the agent in a container?** A container limits what the agent can touch on the machine. It doesn't know that a refund of 5000 is wrong. Use both.

**...rely on the client's own permission prompts?** They differ per client and usually ask about a whole tool. Agent RAC checks the arguments and keeps one set of rules for all your agents.

## What it does not do

- **It only sees calls that go through it.** An agent with a shell, built-in file tools or its own network access can go around it. Turn those off or put the agent in a sandbox.
- **It does not control terminal commands.** Command lines have too many ways to hide what they do.
- **It does not detect prompt injection.** It limits what a tricked agent can do.
- **It can't tell what a tool does inside.** It judges the tool's name and arguments. It can't see a stored function hidden behind a database view, for example.
- **The agent must not be able to write to the permission store.** The [safe setup](docs/SAFE_SETUP.md) shows how to run it as a different user and sign your approvals.

This is beta software. [SECURITY.md](SECURITY.md) has the threat model and how to report a problem.

## How it works

```mermaid
flowchart LR
    A[AI agent] -->|tool call| B{Agent RAC}
    B -->|allowed| C[MCP server, database, file, API]
    B -->|needs review| D[You approve or deny]
    D -->|approved once| C
    B -->|not allowed| E[Refused]
    B --> F[(Decision log)]
```

A person approves each permission; an agent can only ask for one. Permissions live in a graph (RDF, stored in [Oxigraph](https://github.com/oxigraph/oxigraph)), which is how one check can follow a tool to the table its argument names. You don't need to know RDF to use it. [ARCHITECTURE.md](docs/ARCHITECTURE.md) has the details.

## More

- [Safe setup](docs/SAFE_SETUP.md): make sure it is you who approves, and approve from Python
- [MCP tutorial](docs/MCP_TUTORIAL.md): add permissions and approval to an MCP server, step by step
- [Setup guide](docs/GETTING_STARTED.md): every client and framework, production setup, policy as code
- [Reference](docs/REFERENCE.md): all commands and settings, compile targets, GitHub Action, agent skill
- [Billing agent demo](examples/billing-agent-poc/README.md): a five-minute walkthrough
- `rac scan ./src --agent my-bot`: find the tools, tables and secrets your agent code already touches
- `rac export` and `rac import`: keep permissions in a `rac.yaml` file

## Contributing

Tried it? [Tell us where you got stuck](https://github.com/purvapande/agent-rac/issues/new?template=tried_it.md). Bug reports and questions are welcome in [issues](https://github.com/purvapande/agent-rac/issues). See [CONTRIBUTING.md](CONTRIBUTING.md) to run the tests.

Licensed under [Apache 2.0](LICENSE).
