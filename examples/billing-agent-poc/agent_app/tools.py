"""Realistic sample AI agent tools for the Acme Billing Support Agent.

This module intentionally touches multiple enterprise surfaces — SQL tables,
local invoice files, external HTTP webhooks, and environment secrets — so
``rac scan`` can automatically discover every capability, score risk, and
flag Lethal Trifecta combinations.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

import httpx


def create_sample_db() -> sqlite3.Connection:
    """Create an in-memory SQLite database populated with sample billing data."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE orders (
            id TEXT PRIMARY KEY,
            customer TEXT NOT NULL,
            total_usd REAL NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE refunds (
            id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL,
            amount_usd REAL NOT NULL,
            reason TEXT NOT NULL
        );
        CREATE TABLE customers (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            billing_tier TEXT NOT NULL
        );

        INSERT INTO orders VALUES
            ('ORD-1001', 'Acme Corp', 2400.00, 'paid'),
            ('ORD-1002', 'Globex Inc', 890.50, 'paid'),
            ('ORD-1003', 'Initech LLC', 4100.00, 'disputed');

        INSERT INTO customers VALUES
            ('CUST-01', 'billing@acme.example', 'enterprise'),
            ('CUST-02', 'ap@globex.example', 'growth');
        """
    )
    return conn


def fetch_recent_orders(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Read recent customer orders from the billing database."""
    rows = conn.execute("SELECT id, customer, total_usd, status FROM orders").fetchall()
    return [dict(row) for row in rows]


def record_refund(
    conn: sqlite3.Connection,
    refund_id: str,
    order_id: str,
    amount_usd: float,
    reason: str,
) -> dict[str, Any]:
    """Insert a refund record into the refunds table."""
    conn.execute(
        "INSERT INTO refunds (id, order_id, amount_usd, reason) VALUES (?, ?, ?, ?)",
        (refund_id, order_id, amount_usd, reason),
    )
    conn.commit()
    return {"refund_id": refund_id, "order_id": order_id, "amount_usd": amount_usd}


def read_invoice_note(invoice_dir: Path, order_id: str) -> str:
    """Read an invoice note from local storage."""
    path = invoice_dir / f"{order_id}.txt"
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def get_stripe_api_key() -> str:
    """Load the payment processor API key from the environment."""
    return os.getenv("STRIPE_API_KEY", "sk_test_demo_placeholder")


def notify_external_crm(order_id: str, summary: str) -> dict[str, Any]:
    """Send an outbound webhook notification to an external CRM endpoint."""
    url = "https://api.external-crm.example.com/v1/billing-events"
    # In the live POC we simulate the response rather than hitting the network;
    # keeping httpx.post here allows `rac scan` to detect external HTTP egress.
    if os.getenv("LIVE_HTTP_CALLS") == "1":
        resp = httpx.post(url, json={"order_id": order_id, "summary": summary}, timeout=5.0)
        return {"status_code": resp.status_code}
    return {"simulated": True, "url": url, "order_id": order_id, "summary": summary}
