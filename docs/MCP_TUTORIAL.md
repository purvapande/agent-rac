# Tutorial: add permissions and human approval to an MCP server

In about ten minutes you put Agent RAC in front of an MCP server and decide what an agent may do with it. You don't change the server.

We use a small shop server with three tools. They only print what they would do, so nothing can go wrong. At the end the agent can:

| Tool | Rule | Result |
| --- | --- | --- |
| `refund` | up to 20 | runs on its own, and is refused above 20 |
| `cancel_order` | needs review | waits until you approve |
| `delete_customer` | not allowed | the agent doesn't even see it |

You need Python 3.12 or newer, Docker, and an MCP client such as Claude Code or Cursor.

## 1. Install and get the sample server

```bash
pip install agent-rac
```

```bash
mkdir shop-demo && cd shop-demo && curl -O https://raw.githubusercontent.com/purvapande/agent-rac/main/examples/shop_mcp_server.py
```

Tell your client about the server. For Claude Code, save this as `.mcp.json` in the same folder:

```json
{
  "mcpServers": {
    "shop": { "command": "python3", "args": ["shop_mcp_server.py"] }
  }
}
```

At this point an agent could call all three tools with any values.

## 2. Start the permission store and the approval screen

```bash
docker run -d --name rac-store -p 127.0.0.1:7878:7878 -v rac-data:/data ghcr.io/oxigraph/oxigraph:latest serve --location /data --bind 0.0.0.0:7878
```

The store has no login, so keep it on `127.0.0.1` as shown.

```bash
PERMISSION_STORE_URL=http://127.0.0.1:7878 rac ui --approver human:alice
```

Open <http://127.0.0.1:8787> and paste the unlock token from your terminal.

## 3. Choose what the agent may do

1. Click **+ Onboard Agent**, enter the ID `support-bot`, and click **Next**.
2. Find **shop** in the list of servers and load its tools.
3. Tick `refund`. Open its rules (the sliders icon) and add the limit `amount`, `<= at most`, `20`.
4. Tick `cancel_order` and click **Auto** so that it changes to **Review**.
5. Leave `delete_customer` unticked.
6. Open **6. Review & Apply** and click **Set Permissions**.

![Choosing permissions: refund is Auto with amount at most 20, cancel_order is Review, delete_customer is not ticked](images/onboarding-tools.png)

## 4. Put the proxy in front of the server

Change `.mcp.json` so the client starts the proxy, and the proxy starts the server:

```json
{
  "mcpServers": {
    "shop": {
      "command": "rac",
      "args": ["mcp-proxy", "--agent", "support-bot", "--server", "shop", "--",
               "python3", "shop_mcp_server.py"],
      "env": { "PERMISSION_STORE_URL": "http://127.0.0.1:7878" }
    }
  }
}
```

Restart the client so it reads the new file. Keep the name after `--server` the same as the server's name, because permissions are stored under it.

## 5. Try it

Ask the agent to:

- **refund 15 on order A-1042.** It runs.
- **refund 5000 on order A-1042.** It is refused.
- **cancel order A-1042.** The call shows up in the Approval Queue. Click **Approve Once** and tell the agent to try again. It runs once; another cancellation needs a new approval.

To see why something was refused, open **Activity & History**, or run:

```bash
PERMISSION_STORE_URL=http://127.0.0.1:7878 rac decisions --agent support-bot
```

## Use it with your own server

Repeat steps 3 and 4 with your server's name and command. Add `--mode shadow` before the `--` to only log what would be refused while you find the right rules.

Check these before you rely on it:

- **Follow the [safe setup](SAFE_SETUP.md).** So far, a bot running under your account could approve its own requests.
- **Remove the direct entry for the server.** If the client can still start it without the proxy, the agent can too.
- **Mind the agent's other tools.** A shell or a built-in file editor doesn't go through the proxy.
- **If a parameter names a table or file,** set that in the tool's rules under **Tables & Files**, so the agent also needs permission for that table or file.

Next: the [setup guide](GETTING_STARTED.md) and the [threat model](../SECURITY.md).

## Clean up

```bash
docker rm -f rac-store && docker volume rm rac-data
```
