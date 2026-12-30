# Safe setup: make sure it is you who approves

Agent RAC is built for one person who runs many bots. The main risk is a bot approving its own request. Two things prevent that:

1. **You sign every approval** with a key that needs your passphrase.
2. **Your bots run under another account**, where they can't reach the key, the settings or the permission store.

Do both. Without the second, a bot running as you could change the settings or record what you type.

## 1. Sign your approvals

Create a key. You choose the passphrase:

```bash
rac keygen --encrypt --out-private ~/.rac/approver.priv.pem --out-public ~/.rac/approver.pub.pem
```

Start the [permission store](../README.md#add-permissions-to-an-mcp-server), then set these in the terminal where you run `rac ui`:

```bash
export PERMISSION_STORE_URL=http://127.0.0.1:7878
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=~/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_REVOCATION_WATERMARK_PATH=~/.rac/watermark
```

```bash
rac ui --approver human:alice --signing-key ~/.rac/approver.priv.pem
```

The page now asks for your passphrase each time you approve, change or revoke a permission. The key is unlocked for that request only. (This needs a version newer than 0.7.0, which asks once at startup and keeps the key unlocked.) When you onboard a bot, you enter it once for the whole list you reviewed. Denying a request doesn't need it.

Every program that checks permissions needs the same four settings, including `rac mcp-proxy`. It then refuses any permission you didn't sign. Permissions you approved before turning this on must be approved again.

## 2. Run your bots under another account

These steps are for Linux and use a user called `bot`. Run your agent, such as Claude Code, as that user.

An MCP client normally starts the proxy itself, so the proxy would run as the bot and the bot could change its settings. Here `sudo` starts it as you instead, from a script only you can change.

Save this as `/usr/local/bin/shop-for-bot`, owned by root. Replace `alice` with your user name, and use your own server on the last line:

```sh
#!/bin/sh
export PERMISSION_STORE_URL=http://127.0.0.1:7878
export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS=/home/alice/.rac/approver.pub.pem
export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true
export AGENT_RAC_REVOCATION_WATERMARK_PATH=/home/alice/.rac/watermark
cd /home/alice/shop-demo || exit 1
exec /home/alice/venv/bin/rac mcp-proxy --agent support-bot --server shop -- python3 shop_mcp_server.py
```

```bash
sudo chmod 755 /usr/local/bin/shop-for-bot
```

Let `bot` run that script as you, and nothing else. Run `sudo visudo -f /etc/sudoers.d/rac-bot` and add:

```text
bot ALL=(alice) NOPASSWD: /usr/local/bin/shop-for-bot ""
```

In the bot's own `.mcp.json`:

```json
{
  "mcpServers": {
    "shop": { "command": "sudo", "args": ["-n", "-u", "alice", "/usr/local/bin/shop-for-bot"] }
  }
}
```

Keep other people and the bot out of your home folder, which holds the key and the servers' passwords:

```bash
chmod 700 ~
```

The store has no login, so block the bot from it:

```bash
sudo iptables -I OUTPUT -o lo -p tcp --dport 7878 -m owner --uid-owner bot -j REJECT
```

This rule is lost on restart unless you save it with your system's firewall tool.

### Check it

Run these as `bot`. Each one should fail:

```bash
cat /home/alice/.rac/approver.priv.pem
```

```bash
curl http://127.0.0.1:7878
```

```bash
sudo -n -u alice sh
```

**On macOS,** the script and the `sudo` rule follow the same idea with `/Users` paths, but `iptables` doesn't exist and we haven't tested it.

**With containers,** keep the proxy, the store and the key outside the bot's container. If the proxy runs inside it, the bot can change the proxy's settings.

## Approve without the web page

The page uses the same Python API you can call from your own script, chat bot or app:

```python
from getpass import getpass
from pathlib import Path

from agent_rac import LocalKeySigner, PermissionGraph

graph = PermissionGraph()  # reads the four settings above
key = Path("~/.rac/approver.priv.pem").expanduser()

for r in graph.activity.list_pending_approvals():
    print(r["agent_id"], r["resource"], r["arguments"])
    if input("Approve? [y/N] ") == "y":
        graph.approve_runtime_request(
            r["run_id"],
            r["step_id"],
            approver_id="human:alice",
            signer=LocalKeySigner(key, passphrase=getpass()),
            request_digest=r["request_digest"],
        )
```

`request_digest` makes sure you sign the request you were shown. To deny one, call `graph.deny_runtime_request(run_id, step_id, approver_id=...)`. There is no notification for new requests, so your app has to look for them.

Never store the passphrase where a bot can read it, or the bot can approve for you.

## What this doesn't protect against

- **Someone who controls your account or computer.** They can read what you type and change what you see.
- **Approving without reading.** Use Review for the few actions that matter, so you still look at each one.
- **Who you are.** A signature proves your key and passphrase were used. The name after `--approver` is a label that nobody verifies.
- **Several approvers.** Every trusted key can approve everything. There are no roles.
- **An old key.** Keys don't expire. To replace one, remove its public key from the settings. Everything it signed stops working and must be approved again.
- **Changes to the store that aren't permissions.** Links from tools to tables and the leak-protection setting aren't signed. That is why the bot must not reach the store.
