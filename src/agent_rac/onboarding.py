"""User-friendly onboarding engine for Agent RAC.

Provides:
- Curated 9-category Tool Catalog separating org-level tool capabilities from
  granular agent-allowed functions (Email, Database/Supabase, Chat, Calendar,
  Docs, CRM/Ticketing, Code/GitHub, Payments/Stripe, Web/HTTP) with safe presets
  (``read_only``, ``draft_only``, ``operator``).
- Live toxic-combo detection (sensitive/secret reads + external egress) before staging.
- Sandboxed directory browsing and allow-list-only scanning strictly contained
  inside ``AGENT_RAC_SCAN_ROOT`` (unmapped directories are never touched).
- 1-click Sample Agent (``billing-bot``) seeder for instant evaluation.
- Ready-to-paste integration snippet generator (``rac mcp-proxy``, Python SDK, ``rac.yaml``).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .grants import GrantNode, RiskLevel
from .graph import PermissionGraph
from .scanner import scan_directory

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        "dist",
        "build",
        ".demo-output",
    }
)


class ToolFunctionSpec(BaseModel):
    """A single granular capability inside an org tool."""

    id: str
    label: str
    action: str
    resource: str
    risk_level: RiskLevel = RiskLevel.MEDIUM
    sensitivity: str = "internal"
    egress: bool = False
    tier: str = "safe"  # "safe" | "elevated" | "high_risk"
    presets: list[str] = Field(default_factory=list)
    description: str = ""


class ToolCatalogItem(BaseModel):
    """Curated tool category grouping org capabilities into selectable functions."""

    id: str
    name: str
    examples: str
    mcp_server_name: str
    mcp_sample_command: list[str]
    functions: list[ToolFunctionSpec]


class ToxicComboWarning(BaseModel):
    """Warning surfaced when selected functions create a data-exfiltration path."""

    code: str
    title: str
    detail: str
    sensitive_resources: list[str] = Field(default_factory=list)
    egress_resources: list[str] = Field(default_factory=list)


class DirectoryEntry(BaseModel):
    """A single directory item returned by the sandboxed workspace browser."""

    name: str
    rel_path: str
    has_children: bool
    file_count: int


TOOL_CATALOG: list[ToolCatalogItem] = [
    ToolCatalogItem(
        id="email",
        name="Email",
        examples="Gmail, Outlook, SMTP",
        mcp_server_name="email",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-gmail"],
        functions=[
            ToolFunctionSpec(
                id="email.list_inbox",
                label="List inbox messages",
                action="read",
                resource="mcp/email/list_inbox",
                risk_level=RiskLevel.LOW,
                sensitivity="confidential",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
                description="View subject lines and senders in inbox.",
            ),
            ToolFunctionSpec(
                id="email.read_message",
                label="Read email contents",
                action="read",
                resource="mcp/email/read_message",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="confidential",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
                description="Read full email bodies and attachments.",
            ),
            ToolFunctionSpec(
                id="email.create_draft",
                label="Create draft reply (human sends)",
                action="propose",
                resource="mcp/email/create_draft",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["draft_only", "operator"],
                description="Draft an email for human review without sending.",
            ),
            ToolFunctionSpec(
                id="email.send_internal",
                label="Send internal email",
                action="write",
                resource="mcp/email/send_internal_email",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="internal",
                tier="elevated",
                presets=["operator"],
                description="Send emails strictly to internal org addresses.",
            ),
            ToolFunctionSpec(
                id="email.send_external",
                label="Send external email",
                action="write",
                resource="api/email.external/send",
                risk_level=RiskLevel.HIGH,
                sensitivity="restricted",
                egress=True,
                tier="elevated",
                presets=[],
                description="Send emails to external recipients (external egress).",
            ),
            ToolFunctionSpec(
                id="email.delete",
                label="Delete emails / empty trash",
                action="delete",
                resource="mcp/email/delete_message",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
                description="Permanently remove emails from mailbox.",
            ),
        ],
    ),
    ToolCatalogItem(
        id="database",
        name="Database & BaaS",
        examples="Supabase, Postgres, BigQuery",
        mcp_server_name="supabase",
        mcp_sample_command=["npx", "-y", "@supabase/mcp-server-supabase"],
        functions=[
            ToolFunctionSpec(
                id="db.list_tables",
                label="List tables & schemas",
                action="read",
                resource="mcp/supabase/list_tables",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
                description="Inspect table names and columns.",
            ),
            ToolFunctionSpec(
                id="db.select_rows",
                label="Select rows (read-only query)",
                action="read",
                resource="table/public.*",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="confidential",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
                description="Read rows from approved database tables.",
            ),
            ToolFunctionSpec(
                id="db.insert_update",
                label="Insert / update rows",
                action="write",
                resource="table/public.*",
                risk_level=RiskLevel.HIGH,
                sensitivity="confidential",
                tier="elevated",
                presets=["operator"],
                description="Create or modify records in database tables.",
            ),
            ToolFunctionSpec(
                id="db.invoke_edge_fn",
                label="Invoke Edge Function / RPC",
                action="execute",
                resource="mcp/supabase/invoke_edge_function",
                risk_level=RiskLevel.HIGH,
                sensitivity="internal",
                tier="elevated",
                presets=[],
                description="Execute server-side database RPCs or edge functions.",
            ),
            ToolFunctionSpec(
                id="db.execute_sql",
                label="Run raw SQL / DDL",
                action="delete",
                resource="mcp/supabase/execute_sql",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
                description="Execute arbitrary SQL including DELETE/DROP.",
            ),
            ToolFunctionSpec(
                id="db.manage_auth",
                label="Manage auth users & RLS policies",
                action="admin",
                resource="mcp/supabase/manage_auth_users",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
                description="Create/delete users or alter Row-Level Security.",
            ),
        ],
    ),
    ToolCatalogItem(
        id="chat",
        name="Chat & Messaging",
        examples="Slack, Microsoft Teams",
        mcp_server_name="slack",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-slack"],
        functions=[
            ToolFunctionSpec(
                id="chat.list_channels",
                label="List channels",
                action="read",
                resource="mcp/slack/list_channels",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="chat.read_history",
                label="Read channel messages",
                action="read",
                resource="mcp/slack/read_channel_history",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="confidential",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="chat.post_internal",
                label="Post to internal channel",
                action="write",
                resource="queue/slack.internal",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="internal",
                tier="elevated",
                presets=["operator"],
            ),
            ToolFunctionSpec(
                id="chat.post_external",
                label="Post to external / Connect channel",
                action="write",
                resource="queue/slack.external",
                risk_level=RiskLevel.HIGH,
                sensitivity="restricted",
                egress=True,
                tier="elevated",
                presets=[],
            ),
            ToolFunctionSpec(
                id="chat.delete_message",
                label="Delete messages",
                action="delete",
                resource="mcp/slack/delete_message",
                risk_level=RiskLevel.HIGH,
                sensitivity="internal",
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
    ToolCatalogItem(
        id="calendar",
        name="Calendar",
        examples="Google Calendar, Outlook Calendar",
        mcp_server_name="calendar",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-google-calendar"],
        functions=[
            ToolFunctionSpec(
                id="cal.list_events",
                label="List events & availability",
                action="read",
                resource="mcp/calendar/list_events",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="cal.create_event",
                label="Create calendar event",
                action="write",
                resource="mcp/calendar/create_event",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="internal",
                tier="elevated",
                presets=["operator"],
            ),
            ToolFunctionSpec(
                id="cal.invite_external",
                label="Invite external attendees",
                action="write",
                resource="api/calendar.external/invite",
                risk_level=RiskLevel.HIGH,
                sensitivity="confidential",
                egress=True,
                tier="elevated",
                presets=[],
            ),
            ToolFunctionSpec(
                id="cal.cancel_event",
                label="Cancel / delete events",
                action="delete",
                resource="mcp/calendar/cancel_event",
                risk_level=RiskLevel.HIGH,
                sensitivity="internal",
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
    ToolCatalogItem(
        id="docs",
        name="Docs & Knowledge",
        examples="Google Drive, Notion, Confluence",
        mcp_server_name="docs",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-gdrive"],
        functions=[
            ToolFunctionSpec(
                id="docs.search_read",
                label="Search & read documents",
                action="read",
                resource="doc/workspace/*",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="docs.add_comment",
                label="Add comments / suggestions",
                action="propose",
                resource="doc/workspace/*",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="docs.create_edit",
                label="Create & edit documents",
                action="write",
                resource="doc/workspace/*",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="internal",
                tier="elevated",
                presets=["operator"],
            ),
            ToolFunctionSpec(
                id="docs.share_external",
                label="Share documents externally",
                action="admin",
                resource="api/drive.external/share",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                egress=True,
                tier="high_risk",
                presets=[],
            ),
            ToolFunctionSpec(
                id="docs.delete",
                label="Delete documents",
                action="delete",
                resource="doc/workspace/*",
                risk_level=RiskLevel.HIGH,
                sensitivity="confidential",
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
    ToolCatalogItem(
        id="crm",
        name="CRM & Ticketing",
        examples="Salesforce, HubSpot, Zendesk, Jira, Linear",
        mcp_server_name="crm",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-linear"],
        functions=[
            ToolFunctionSpec(
                id="crm.read_records",
                label="Search records & tickets",
                action="read",
                resource="mcp/crm/search_records",
                risk_level=RiskLevel.LOW,
                sensitivity="confidential",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="crm.draft_reply",
                label="Add internal note / draft reply",
                action="propose",
                resource="mcp/crm/draft_reply",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="crm.update_issue",
                label="Create / update tickets & deals",
                action="write",
                resource="mcp/crm/update_record",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="confidential",
                tier="elevated",
                presets=["operator"],
            ),
            ToolFunctionSpec(
                id="crm.reply_customer",
                label="Reply directly to customers",
                action="write",
                resource="api/crm.external/reply",
                risk_level=RiskLevel.HIGH,
                sensitivity="confidential",
                egress=True,
                tier="elevated",
                presets=[],
            ),
            ToolFunctionSpec(
                id="crm.bulk_export",
                label="Bulk export / delete contacts",
                action="delete",
                resource="mcp/crm/bulk_export_contacts",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
    ToolCatalogItem(
        id="github",
        name="Code & DevOps",
        examples="GitHub, GitLab",
        mcp_server_name="github",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-github"],
        functions=[
            ToolFunctionSpec(
                id="gh.read_repo",
                label="Read files, issues & PRs",
                action="read",
                resource="mcp/github/read_file",
                risk_level=RiskLevel.LOW,
                sensitivity="internal",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="gh.open_draft_pr",
                label="Comment & open draft PRs",
                action="propose",
                resource="mcp/github/create_pull_request",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="internal",
                tier="safe",
                presets=["draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="gh.push_branch",
                label="Push commits to branch",
                action="write",
                resource="mcp/github/push_files",
                risk_level=RiskLevel.HIGH,
                sensitivity="internal",
                tier="elevated",
                presets=["operator"],
            ),
            ToolFunctionSpec(
                id="gh.merge_pr",
                label="Merge PRs to main",
                action="write",
                resource="mcp/github/merge_pull_request",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
            ),
            ToolFunctionSpec(
                id="gh.delete_branch",
                label="Delete branches / repositories",
                action="delete",
                resource="mcp/github/delete_branch",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
    ToolCatalogItem(
        id="payments",
        name="Payments & Billing",
        examples="Stripe",
        mcp_server_name="stripe",
        mcp_sample_command=["npx", "-y", "@stripe/mcp"],
        functions=[
            ToolFunctionSpec(
                id="pay.list_invoices",
                label="List invoices & customers",
                action="read",
                resource="mcp/stripe/list_invoices",
                risk_level=RiskLevel.LOW,
                sensitivity="confidential",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="pay.create_invoice",
                label="Draft / create invoice",
                action="propose",
                resource="mcp/stripe/create_invoice",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="confidential",
                tier="elevated",
                presets=["draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="pay.issue_refund",
                label="Issue customer refund",
                action="write",
                resource="mcp/stripe/create_refund",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
            ),
            ToolFunctionSpec(
                id="pay.manage_payouts",
                label="Trigger payouts / webhooks",
                action="admin",
                resource="mcp/stripe/manage_payouts",
                risk_level=RiskLevel.CRITICAL,
                sensitivity="restricted",
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
    ToolCatalogItem(
        id="web",
        name="Web & HTTP",
        examples="Web Search, Fetch, Outbound Webhooks",
        mcp_server_name="fetch",
        mcp_sample_command=["npx", "-y", "@modelcontextprotocol/server-fetch"],
        functions=[
            ToolFunctionSpec(
                id="web.search",
                label="Search public web",
                action="read",
                resource="mcp/fetch/web_search",
                risk_level=RiskLevel.LOW,
                sensitivity="public",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="web.fetch_url",
                label="Fetch public URLs (GET)",
                action="read",
                resource="api/public.web/get",
                risk_level=RiskLevel.MEDIUM,
                sensitivity="internal",
                tier="safe",
                presets=["read_only", "draft_only", "operator"],
            ),
            ToolFunctionSpec(
                id="web.http_post",
                label="POST to external HTTP endpoints",
                action="write",
                resource="api/external.webhook/post",
                risk_level=RiskLevel.HIGH,
                sensitivity="restricted",
                egress=True,
                tier="high_risk",
                presets=[],
            ),
        ],
    ),
]


def get_scan_root() -> Path | None:
    """Return the configured ``AGENT_RAC_SCAN_ROOT`` directory, or ``None`` if disabled."""
    raw = (os.getenv("AGENT_RAC_SCAN_ROOT") or "").strip()
    if not raw:
        return None
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        return None
    return root


def _resolve_contained_path(rel_path: str, root: Path) -> Path:
    """Resolve *rel_path* strictly inside *root*, rejecting any traversal or symlink escape."""
    cleaned = (rel_path or "").strip().lstrip("/")
    target = (root / cleaned).resolve() if cleaned else root
    if not target.is_relative_to(root):
        msg = f"Path {rel_path!r} escapes allowed scan root"
        raise PermissionError(msg)
    return target


def browse_workspace(rel_path: str = "", *, root: Path | None = None) -> dict[str, Any]:
    """List subdirectories inside *root* at *rel_path* (read-only, sandboxed)."""
    scan_root = root or get_scan_root()
    if scan_root is None:
        msg = (
            "Directory explorer is disabled. Set AGENT_RAC_SCAN_ROOT to an allowed workspace "
            "directory to enable visual folder scanning."
        )
        raise ValueError(msg)

    target = _resolve_contained_path(rel_path, scan_root)
    if not target.is_dir():
        msg = f"Directory not found: {rel_path!r}"
        raise FileNotFoundError(msg)

    entries: list[DirectoryEntry] = []
    for child in sorted(target.iterdir(), key=lambda p: p.name.lower()):
        if not child.is_dir() or child.name in _IGNORED_DIRS or child.name.startswith("."):
            continue
        try:
            resolved_child = child.resolve()
            if not resolved_child.is_relative_to(scan_root):
                continue
            sub_items = list(child.iterdir())
        except OSError:
            continue
        has_children = any(
            p.is_dir() and p.name not in _IGNORED_DIRS and not p.name.startswith(".")
            for p in sub_items
        )
        file_count = sum(1 for p in sub_items if p.is_file())
        entries.append(
            DirectoryEntry(
                name=child.name,
                rel_path=str(resolved_child.relative_to(scan_root)),
                has_children=has_children,
                file_count=file_count,
            )
        )

    current_rel = "" if target == scan_root else str(target.relative_to(scan_root))
    return {
        "root_name": scan_root.name,
        "current_path": current_rel,
        "entries": [e.model_dump() for e in entries],
    }


def detect_toxic_combos(items: list[dict[str, Any]]) -> list[ToxicComboWarning]:
    """Detect data-exfiltration combinations across proposed onboarding items."""
    sensitive: list[str] = []
    egress: list[str] = []
    for item in items:
        res = str(item.get("resource") or "")
        act = str(item.get("action") or "").lower()
        sens = str(item.get("sensitivity") or "").lower()
        is_egress = bool(item.get("egress")) or (
            act in {"execute", "write", "delete", "admin"}
            and res.lower().startswith(("api/", "http/", "queue/", "channel/"))
        )
        is_sensitive = res.lower().startswith("secret/") or sens in {"restricted", "confidential"}
        if is_sensitive and not is_egress and res not in sensitive:
            sensitive.append(res)
        if is_egress and res not in egress:
            egress.append(res)

    if sensitive and egress:
        return [
            ToxicComboWarning(
                code="lethal-trifecta-risk",
                title="Potential Data Exfiltration Path Detected",
                detail=(
                    "Combining sensitive data/secret access with external egress lets a prompt-injected "
                    "agent exfiltrate data. Agent RAC's SPARQL safety invariants will block approving "
                    "restricted secrets alongside external egress."
                ),
                sensitive_resources=sensitive,
                egress_resources=egress,
            )
        ]
    return []


def scan_mapped_directories(
    rel_paths: list[str],
    *,
    agent_id: str,
    root: Path | None = None,
) -> dict[str, Any]:
    """Scan ONLY the explicitly mapped directories (never staging until user confirms)."""
    scan_root = root or get_scan_root()
    if scan_root is None:
        msg = "AGENT_RAC_SCAN_ROOT is not configured."
        raise ValueError(msg)
    if not rel_paths:
        msg = "Select at least one directory to scan."
        raise ValueError(msg)

    all_findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    scanned_paths: list[str] = []

    for rel in rel_paths:
        target = _resolve_contained_path(rel, scan_root)
        if not target.exists():
            msg = f"Mapped path does not exist: {rel!r}"
            raise FileNotFoundError(msg)
        scanned_paths.append(str(target.relative_to(scan_root)) or ".")
        report = scan_directory(target, agent_id=agent_id, stage_proposals=False)
        for f in report.findings:
            key = (f.action, f.resource)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            all_findings.append(
                {
                    "category": f.category,
                    "action": f.action,
                    "resource": f.resource,
                    "risk_level": f.risk_level.value,
                    "sensitivity": f.sensitivity.value,
                    "evidence": f.evidence,
                    "reasoning": f.reasoning,
                    "egress": f.category in {"api", "queue"}
                    and f.action in {"execute", "write", "delete", "admin"},
                }
            )

    warnings = detect_toxic_combos(all_findings)
    return {
        "agent_id": agent_id,
        "scanned_paths": scanned_paths,
        "finding_count": len(all_findings),
        "findings": all_findings,
        "warnings": [w.model_dump() for w in warnings],
    }


def generate_integration_snippets(
    agent_id: str,
    *,
    selected_tool_ids: list[str] | None = None,
) -> dict[str, str]:
    """Generate copy-paste MCP proxy, Python SDK, and rac.yaml snippets for *agent_id*."""
    clean_agent = agent_id.strip().removeprefix("agent:") or "my-agent"
    catalog_by_id = {item.id: item for item in TOOL_CATALOG}
    chosen_tools = [catalog_by_id[tid] for tid in (selected_tool_ids or []) if tid in catalog_by_id]
    if not chosen_tools:
        chosen_tools = [catalog_by_id["github"]]

    mcp_servers: dict[str, Any] = {}
    for tool in chosen_tools:
        mcp_servers[tool.mcp_server_name] = {
            "command": "rac",
            "args": [
                "mcp-proxy",
                "--agent",
                clean_agent,
                "--server",
                tool.mcp_server_name,
                "--mode",
                "shadow",
                "--",
                *tool.mcp_sample_command,
            ],
        }
    mcp_json = json.dumps({"mcpServers": mcp_servers}, indent=2)

    python_snippet = f"""from agent_rac import PermissionGraph, RacGuard
from agent_rac.integrations import guard_tools

graph = PermissionGraph(store_path="./perm-store")
rac = RacGuard(graph, agent_id="{clean_agent}", mode="shadow")

# Wrap LangChain, CrewAI, OpenAI, or PydanticAI tools in one line
safe_tools = guard_tools(my_tools, graph, agent_id="{clean_agent}", mode="shadow")
"""

    cli_snippet = f"""# 1. Start in shadow mode (zero downtime; every refusal is logged with a decision ID.
#    To grant something new, start an onboarding run: Onboard Agent or rac onboard-agent)
rac mcp-proxy --agent {clean_agent} --server {chosen_tools[0].mcp_server_name} \\
  --mode shadow -- {" ".join(chosen_tools[0].mcp_sample_command)}

# 2. Once reviewed in the Approval Queue, flip to enforce mode:
rac mcp-proxy --agent {clean_agent} --server {chosen_tools[0].mcp_server_name} \\
  --mode enforce -- {" ".join(chosen_tools[0].mcp_sample_command)}
"""
    return {
        "mcp_config_json": mcp_json,
        "python_sdk": python_snippet,
        "cli_shadow_to_enforce": cli_snippet,
    }


def load_sample_billing_agent(
    graph: PermissionGraph,
    *,
    proposed_by: str = "onboarding-demo",
) -> list[GrantNode]:
    """Stage realistic ``billing-bot`` proposals (including a Lethal Trifecta demo pair)."""
    sample_specs: list[dict[str, Any]] = [
        {
            "action": "read",
            "resource": "table/orders",
            "risk_level": RiskLevel.MEDIUM,
            "sensitivity": "confidential",
            "evidence": "examples/billing-agent-poc/agent_app/tools.py:38",
            "reasoning": "Read customer order totals to answer billing support inquiries.",
        },
        {
            "action": "execute",
            "resource": "mcp/stripe/list_invoices",
            "risk_level": RiskLevel.LOW,
            "sensitivity": "confidential",
            "evidence": "examples/billing-agent-poc/agent_app/mcp_config.json",
            "reasoning": "List recent Stripe invoices for billing reconciliation.",
        },
        {
            "action": "write",
            "resource": "table/refunds",
            "risk_level": RiskLevel.HIGH,
            "sensitivity": "confidential",
            "evidence": "examples/billing-agent-poc/agent_app/tools.py:64",
            "reasoning": "Create refund records for escalated customer tickets (recommend 1h TTL).",
        },
        {
            "action": "read",
            "resource": "secret/STRIPE_API_KEY",
            "risk_level": RiskLevel.CRITICAL,
            "sensitivity": "restricted",
            "evidence": "examples/billing-agent-poc/agent_app/.env.example:1",
            "reasoning": "Reads Stripe API secret from environment (watch Lethal Trifecta invariant!).",
        },
        {
            "action": "write",
            "resource": "api/hooks.partner.example/notify",
            "risk_level": RiskLevel.HIGH,
            "sensitivity": "internal",
            "evidence": "examples/billing-agent-poc/agent_app/tools.py:91",
            "reasoning": "Sends outbound webhook notifications (blocked if paired with STRIPE_API_KEY).",
        },
    ]

    staged: list[GrantNode] = []
    for spec in sample_specs:
        node = graph.propose_grant(
            "agent:billing-bot",
            spec["action"],
            spec["resource"],
            proposed_by=proposed_by,
            risk_level=spec["risk_level"],
            sensitivity=spec["sensitivity"],
            evidence=spec["evidence"],
            reasoning=spec["reasoning"],
        )
        staged.append(node)
    return staged


def generate_onboarding_snippets(
    agent_id: str,
    *,
    runtime: str = "mcp",
    servers: list[Any] | None = None,
    workspace_root: str | None = None,
) -> dict[str, str]:
    """Setup snippets for an agent onboarded with real MCP servers and file grants.

    *servers* are ``mcp_discovery.McpServerConfig`` objects the person connected. Each
    stdio server's existing config entry is shown wrapped in ``rac mcp-proxy`` with the
    same ``--server`` name the tool grants were written for. Environment values are
    never printed: the snippet lists the variable names to keep from the current entry.
    """
    clean_agent = agent_id.strip().removeprefix("agent:") or "my-agent"
    out: dict[str, str] = {}
    root_env = {"AGENT_RAC_WORKSPACE_ROOT": workspace_root} if workspace_root else {}

    entries: dict[str, Any] = {}
    remote: list[str] = []
    for srv in servers or []:
        if getattr(srv, "transport", "stdio") != "stdio" or not getattr(srv, "command", None):
            remote.append(f"{srv.name} ({getattr(srv, 'display_url', None) or 'remote'})")
            continue
        env: dict[str, str] = dict(root_env)
        for key in getattr(srv, "env_keys", []) or []:
            env[key] = "<keep the value from your current config>"
        entry: dict[str, Any] = {
            "command": "rac",
            "args": [
                "mcp-proxy",
                "--agent",
                clean_agent,
                "--server",
                srv.name,
                "--mode",
                "shadow",
                "--",
                # Redacted: secret-looking arguments show as <redacted>; keep your values.
                *(getattr(srv, "display_command", None) or srv.command),
            ],
        }
        if env:
            entry["env"] = env
        if getattr(srv, "cwd", None):
            entry["cwd"] = srv.cwd
        entries[srv.name] = entry
    if entries:
        sources = sorted(
            {getattr(s, "source_file", "") for s in servers or [] if s.name in entries}
        )
        out["mcp_config_json"] = json.dumps({"mcpServers": entries}, indent=2)
        out["mcp_config_note"] = (
            "Replace these entries in: "
            + ", ".join(sources)
            + ". Arguments shown as <redacted> keep the value from your current config. "
            "Start in shadow mode, check the Agent Activity tab, then change "
            "--mode shadow to --mode enforce."
        )
    if remote:
        out["remote_servers_note"] = (
            "These servers use HTTP and cannot be wrapped by the `rac mcp-proxy` command yet: "
            + ", ".join(remote)
            + ". Their tool grants are stored, but nothing enforces them until the calls go "
            "through McpPolicyProxy (agent_rac.mcp_proxy.HttpMcpTransport) in your own code."
        )

    env_line = (
        f'import os\nos.environ["AGENT_RAC_WORKSPACE_ROOT"] = {workspace_root!r}\n'
        if workspace_root
        else ""
    )
    out["python_sdk"] = f"""{env_line}from agent_rac import PermissionGraph
from agent_rac.integrations import guard_tools

graph = PermissionGraph(store_path="./perm-store")
# Wraps LangChain, CrewAI, OpenAI Agents, PydanticAI and ADK tools; start in shadow mode.
safe_tools = guard_tools(my_tools, graph, agent_id="{clean_agent}", mode="shadow")
"""
    if workspace_root:
        out["workspace_note"] = (
            f"File grants are named relative to {workspace_root}. Run the agent (or rac "
            f"mcp-proxy) with AGENT_RAC_WORKSPACE_ROOT={workspace_root} so its file paths "
            "get the same names."
        )
    out["runtime"] = runtime
    return out
