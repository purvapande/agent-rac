"""What a permission layer does to an agent's tool calls. No API key needed.

    pip install agent-rac
    python quickstart.py
"""

import logging
import tempfile

from agent_rac import AccessDeniedError, PermissionGraph
from agent_rac.integrations import guard_tools


# Two ordinary tools you might hand to an agent.
def run_sql(query: str) -> str:
    """Run a SQL query."""
    return "ran it"


def refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    return f"refunded {amount}"


graph = PermissionGraph(store_path=tempfile.mkdtemp())


def allow(action, resource, mode="standing", **limits):
    request = graph.propose_grant(
        "agent:support-bot", action, resource, proposed_by="agent:setup", **limits
    )
    graph.approve_grant(request.grant_id, "human:alice", execution_mode=mode)


# Nothing works until a person allows it.
allow("execute", "mcp/shop/run_sql")
allow("read", "table/orders")
allow(
    "execute",
    "mcp/shop/refund",
    param_constraints=[{"param": "amount", "op": "lte", "value": "20"}],
)

run_sql, refund = guard_tools(
    [run_sql, refund], graph, agent_id="support-bot", server_name="shop"
)


def attempt(label, tool, **args):
    try:
        print(f"ALLOWED  {label}: {tool(**args)}")
    except AccessDeniedError as error:
        print(f"REFUSED  {label}: {error}")


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    attempt("read orders", run_sql, query="SELECT id FROM orders")
    attempt("read payroll", run_sql, query="SELECT * FROM payroll")
    attempt("drop orders", run_sql, query="DROP TABLE orders")
    attempt("refund 15", refund, order_id="A1", amount=15)
    attempt("refund 5000", refund, order_id="A1", amount=5000)
