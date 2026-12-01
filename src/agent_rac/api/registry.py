"""Configurable feature catalog and default user types for the Agent RAC admin API."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class UserTypeDefault:
    """Default feature-action grants for a built-in user type."""

    label: str
    features: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class FeatureCatalog:
    """Host-configurable feature, resource-member, tool, and default role catalog."""

    features: dict[str, str] = field(
        default_factory=lambda: {
            "user_types": "Manage roles",
            "resource_groups": "Manage resource groups",
            "user_management": "Manage users",
            "audit_view": "View the activity log",
        }
    )
    feature_groups: dict[str, str] = field(
        default_factory=lambda: {
            "user_types": "admin",
            "resource_groups": "admin",
            "user_management": "admin",
            "audit_view": "admin",
        }
    )
    feature_actions: list[str] = field(
        default_factory=lambda: ["view", "request", "add", "delete", "approve"]
    )
    feature_allowed_actions: dict[str, list[str]] = field(
        default_factory=lambda: {
            "user_types": ["view"],
            "resource_groups": ["view"],
            "user_management": ["view", "add", "delete"],
            "audit_view": ["view"],
        }
    )
    resource_member_types: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "table": {"label": "Database Table", "prefix": "table/", "available": True},
            "database": {"label": "Database", "prefix": "db/", "available": True},
            "code_path": {"label": "Source Code", "prefix": "src/", "available": True},
            "script": {"label": "Script", "prefix": "script/", "available": True},
            "tool": {"label": "Tool", "prefix": "tool/", "available": False},
        }
    )
    tool_registry: dict[str, str] = field(default_factory=dict)
    default_user_types: dict[str, UserTypeDefault] = field(
        default_factory=lambda: {
            "superadmin": UserTypeDefault(
                label="Super Admin",
                features={
                    "user_types": ["view"],
                    "resource_groups": ["view"],
                    "user_management": ["view", "add", "delete"],
                    "audit_view": ["view"],
                },
            ),
        }
    )


DEFAULT_CATALOG = FeatureCatalog()
