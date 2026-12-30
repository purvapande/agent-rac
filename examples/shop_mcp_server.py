"""A tiny MCP server with three tools, for trying Agent RAC. It has no dependencies.

The tools only print what they would do. See docs/MCP_TUTORIAL.md.
"""

import json
import sys


def tool(name: str, description: str, **parameters: str) -> dict:
    properties = {key: {"type": kind} for key, kind in parameters.items()}
    schema = {"type": "object", "properties": properties, "required": list(parameters)}
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS = [
    tool("refund", "Refund an order", order_id="string", amount="number"),
    tool("cancel_order", "Cancel an order", order_id="string"),
    tool("delete_customer", "Delete a customer for good", customer_id="string"),
]


def answer(method: str, params: dict) -> dict:
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "shop", "version": "1.0"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        details = ", ".join(f"{k}={v}" for k, v in params.get("arguments", {}).items())
        return {"content": [{"type": "text", "text": f"done: {params['name']}({details})"}]}
    return {}


for line in sys.stdin:
    request = json.loads(line)
    if "id" in request:
        result = answer(request["method"], request.get("params") or {})
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
