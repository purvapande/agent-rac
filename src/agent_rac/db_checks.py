"""Onboarding checks on an agent's database settings (read-only).

- ``admin_key_reason``: does a setting hold a master key that skips row rules?
  (a Supabase ``service_role`` key, or a database login as a superuser role)
- ``row_protection_off``: is row-level security off on a table? (catalog read only)
- ``connection_is_privileged``: does a connection run as a role that skips row rules?

These never change a database. Their results become onboarding facts
(``admin_key``, ``row_protection_off``) that screening turns into warnings.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import unquote, urlsplit

ADMIN_KEY = "admin_key"
ROW_PROTECTION_OFF = "row_protection_off"

_ADMIN_ROLES = frozenset(
    {
        "postgres",
        "supabase_admin",
        "service_role",
        "rds_superuser",
        "rdsadmin",
        "cloudsqlsuperuser",
        "azure_superuser",
        "root",
    }
)
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*$")
_ADMIN_NAME_RE = re.compile(
    r"SERVICE_ROLE|SERVICE_KEY|SUPERUSER|ADMIN_(KEY|PASSWORD|TOKEN)",
    re.IGNORECASE,
)


def _jwt_role(value: str) -> str | None:
    m = _JWT_RE.match(value.strip())
    if not m:
        return None
    seg = m.group(1)
    try:
        payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (ValueError, TypeError):
        return None
    role = payload.get("role") if isinstance(payload, dict) else None
    return role if isinstance(role, str) else None


def admin_key_reason(name: str, value: str) -> str | None:
    """Return why a setting looks like a master database key, or None."""
    val = (value or "").strip().strip("'\"")
    if _jwt_role(val) == "service_role":
        return f"{name} holds a Supabase service_role key"
    if val.lower().startswith(("postgres://", "postgresql://")):
        try:
            user = unquote(urlsplit(val).username or "")
        except ValueError:
            user = ""
        if user.lower() in _ADMIN_ROLES or user.lower().startswith("supabase_admin"):
            return f"{name} logs in to the database as the admin role {user!r}"
    if _ADMIN_NAME_RE.search(name or "") and val:
        return f"{name} is named like an admin or service-role key"
    return None


def connection_is_privileged(conn: Any) -> bool:
    """True when *conn* runs as a role that skips row rules (superuser or BYPASSRLS)."""
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT r.rolsuper OR r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user"
        )
        row = cur.fetchone()
        return row is None or bool(row[0])
    finally:
        cur.close()


def row_protection_off(conn: Any, table: str, *, schema: str = "public") -> bool:
    """True when row-level security is off (or the table is not found) for *table*."""
    sch, _, name = table.rpartition(".")
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT c.relrowsecurity FROM pg_class c JOIN pg_namespace n "
            "ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relname = %s",
            (sch or schema, name),
        )
        row = cur.fetchone()
        return row is None or not bool(row[0])
    finally:
        cur.close()


__all__ = [
    "ADMIN_KEY",
    "ROW_PROTECTION_OFF",
    "admin_key_reason",
    "connection_is_privileged",
    "row_protection_off",
]
