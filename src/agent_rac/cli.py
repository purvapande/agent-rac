"""Zero-dependency CLI (`rac`) for multi-surface discovery, policy checks, and governance."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from .grants import GrantNode
from .graph import PermissionGraph
from .policy_yaml import PolicyValidationError, export_graph_to_yaml, import_yaml_as_proposals
from .scanner import scan_directory


def _open_graph(
    store: str | None,
    *,
    require_signed: bool | None = None,
    trusted_pubkeys: str | None = None,
    max_ttl: int | None = None,
    revocation_watermark: str | None = None,
) -> PermissionGraph:
    """Open a ``PermissionGraph``, honoring explicit CLI flags when provided."""
    kwargs: dict[str, Any] = {}
    if trusted_pubkeys is not None:
        kwargs["trusted_approver_keys"] = trusted_pubkeys
    if require_signed:
        kwargs["require_signed_approvals"] = True
    if max_ttl is not None:
        kwargs["max_approval_ttl_seconds"] = max_ttl
    if revocation_watermark is not None:
        kwargs["revocation_watermark_path"] = revocation_watermark
    if store:
        PermissionGraph._store = None
        graph = PermissionGraph(store_path=store, **kwargs)
    else:
        graph = PermissionGraph(**kwargs)
    # Startup: from now on only an open onboarding run may file grant proposals.
    # A person still approves each one.
    graph.require_onboarding_runs()
    return graph


def _current_person() -> str:
    """The person running the CLI, recorded as the starter of onboarding runs."""
    import getpass

    try:
        return f"human:{getpass.getuser()}"
    except Exception:  # noqa: BLE001 - no user name available
        return "human:unknown"


def _parse_iso_datetime(raw: str | None, *, flag_name: str) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError as exc:
        msg = f"Invalid ISO-8601 timestamp for {flag_name}: {raw!r}"
        raise ValueError(msg) from exc


def _clean_tty(text: str) -> str:
    return "".join(
        ch
        for ch in text
        if ord(ch) >= 32 and not (0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069)
    )


def _format_grant_line(grant: GrantNode) -> str:
    eff_from = grant.effective_from.isoformat() if grant.effective_from else "-"
    eff_until = grant.effective_until.isoformat() if grant.effective_until else "-"
    approver = _clean_tty(grant.approved_by or "-")
    ev = _clean_tty(grant.evidence or "-")
    subj = _clean_tty(grant.subject)
    res = _clean_tty(grant.resource)
    return (
        f"{_clean_tty(grant.grant_id)}  status={grant.status.value:<8}  "
        f"subject={subj}  action={grant.action:<7}  "
        f"resource={res}  risk={grant.risk_level.value:<8}  "
        f"approved_by={approver}  from={eff_from}  until={eff_until}  evidence={ev}"
    )


# ── Subcommand handlers ────────────────────────────────────────────────────


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        graph = _open_graph(args.store) if not args.no_stage else None
        report = scan_directory(
            args.scope,
            args.agent,
            graph=graph,
            stage_proposals=not args.no_stage,
            yaml_out=args.yaml_out,
            report_out=args.report_out,
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Scanned scope: {report.scope} (agent={report.agent_id})")
    print(f"Findings: {len(report.findings)} | Staged proposals: {len(report.staged_grants)}")
    if report.lethal_trifecta_detected:
        print("WARNING: Lethal trifecta detected (sensitive/secret access + external egress)")
    if report.dynamic_flags:
        print(f"Dynamic flags: {len(report.dynamic_flags)}")
        for flag in report.dynamic_flags:
            print(f"  - {flag}")
    for finding in report.findings:
        print(
            f"  [{finding.risk_level.value.upper():<8}] {finding.action:<7} "
            f"{finding.resource} ({finding.evidence})"
        )
    if args.yaml_out:
        print(f"Wrote YAML policy: {args.yaml_out}")
    if args.report_out:
        print(f"Wrote risk report: {args.report_out}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        at_dt = _parse_iso_datetime(args.at, flag_name="--at")
        graph = _open_graph(
            args.store,
            require_signed=bool(getattr(args, "require_signed", False)),
            trusted_pubkeys=getattr(args, "trusted_pubkeys", None),
            max_ttl=getattr(args, "max_ttl", None),
            revocation_watermark=getattr(args, "revocation_watermark", None),
        )
        graph.assert_signing_configured()
        allowed = graph.can_act(
            args.agent,
            args.action,
            args.resource,
            on_behalf_of=args.on_behalf_of,
            at=at_dt,
        )
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    verdict = "ALLOW" if allowed else "DENY"
    obo = f" on_behalf_of={args.on_behalf_of}" if args.on_behalf_of else ""
    at_part = f" at={args.at}" if args.at else ""
    print(f"{verdict}: agent={args.agent} action={args.action} resource={args.resource}{obo}{at_part}")
    return 0 if allowed else 1


def _cmd_history(args: argparse.Namespace) -> int:
    try:
        as_of_dt = _parse_iso_datetime(args.as_of, flag_name="--as-of")
        graph = _open_graph(args.store)
        if args.grant_id:
            grants = graph.get_supersedes_chain(args.grant_id)
            if not grants:
                print(f"Grant not found: {args.grant_id}", file=sys.stderr)
                return 1
        else:
            grants = graph.list_grants(
                subject=args.subject,
                status=args.status,
                as_of=as_of_dt,
            )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not grants:
        print("No grants found.")
        return 0

    for grant in grants:
        print(_format_grant_line(grant))
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    graph = _open_graph(args.store)
    export_graph_to_yaml(
        graph,
        yaml_path=args.out,
        include_history=args.include_history,
    )
    print(f"Exported policy YAML to {args.out}")
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    try:
        graph = _open_graph(args.store)
        staged = import_yaml_as_proposals(
            graph,
            args.yaml_path,
            proposed_by=args.proposed_by,
            created_by=_current_person(),
        )
    except (FileNotFoundError, PolicyValidationError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Staged {len(staged)} proposed grant(s) from {args.yaml_path}")
    return 0


def _cmd_mcp_proxy(args: argparse.Namespace) -> int:
    upstream_cmd: list[str] = list(args.upstream_cmd or [])
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        print("Error: upstream command is required after '--'", file=sys.stderr)
        return 2

    # Lazy import so cli.py works even when mcp_proxy.py is absent or built separately
    try:
        from .mcp_proxy import McpPolicyProxy, StdioMcpTransport
    except ImportError as exc:
        print(f"Error: MCP policy proxy is not available: {exc}", file=sys.stderr)
        return 2

    from .integrations.telemetry import build_audit_sink_from_env, make_mcp_proxy_audit_hook

    graph: Any
    use_cloud = bool(
        getattr(args, "cloud", False)
        or getattr(args, "api_url", None)
        or os.getenv("AGENT_RAC_API_URL")
    )
    if use_cloud:
        from .remote_client import RemotePermissionClient, load_cloud_credentials

        saved = load_cloud_credentials() or {}
        api_url = getattr(args, "api_url", None) or os.getenv("AGENT_RAC_API_URL") or saved.get("api_url")
        api_key = getattr(args, "api_key", None) or os.getenv("AGENT_RAC_API_KEY") or saved.get("api_key")
        tenant_id = getattr(args, "tenant_id", None) or os.getenv("AGENT_RAC_TENANT_ID") or saved.get("tenant_id")
        trusted_pubkeys = getattr(args, "trusted_pubkeys", None) or saved.get("public_key_pem")
        try:
            graph = RemotePermissionClient(
                api_url=api_url,
                api_key=api_key,
                tenant_id=tenant_id,
                trusted_approver_keys=trusted_pubkeys,
                cache_ttl_seconds=getattr(args, "cache_ttl", None),
                approval_wait_seconds=getattr(args, "approval_wait", None),
            )
        except (ValueError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            graph = _open_graph(
                args.store,
                require_signed=bool(getattr(args, "require_signed", False)),
                trusted_pubkeys=getattr(args, "trusted_pubkeys", None),
                max_ttl=getattr(args, "max_ttl", None),
                revocation_watermark=getattr(args, "revocation_watermark", None),
            )
            graph.assert_signing_configured()
        except (ValueError, RuntimeError, FileNotFoundError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    sink = build_audit_sink_from_env(
        jsonl_path=getattr(args, "audit_jsonl", None),
    )
    audit_hook = make_mcp_proxy_audit_hook(sink) if sink is not None else None
    contracts: Any = None
    if getattr(args, "tool_contracts", None):
        from .tool_contracts import load_tool_contracts

        try:
            contracts = load_tool_contracts(args.tool_contracts)
        except (OSError, ValueError) as exc:
            print(f"Error: cannot load tool contracts: {exc}", file=sys.stderr)
            return 2
    transport = StdioMcpTransport(upstream_cmd)
    proxy: Any = McpPolicyProxy(
        graph,
        transport,
        args.agent,
        server_name=args.server,
        mode=args.mode,
        auto_propose=args.auto_propose,
        audit_hook=audit_hook,
        on_behalf_of=getattr(args, "on_behalf_of", None),
        require_on_behalf_of=bool(getattr(args, "require_on_behalf_of", False)),
        tool_contracts=contracts,
        require_tool_contracts=bool(getattr(args, "require_tool_contracts", False)),
    )
    # MCP clients stop a server with SIGTERM: exit normally so the session's run is ended.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        if args.mode == "enforce" and proxy.start_session_run() and not graph.is_shared_store:
            print(
                "Agent RAC: this store is locked while the proxy runs, so `rac ui` cannot open it. "
                "To approve Review calls live, set PERMISSION_STORE_URL to a shared store "
                "(docs/GETTING_STARTED.md, section 3D).",
                file=sys.stderr,
            )
        proxy.run_stdio()
    finally:
        proxy.close()
        if sink is not None:
            sink.flush()
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    """Zero-to-policy initialization for a mapped agent directory."""
    from pathlib import Path

    scope = Path(args.scope).resolve()
    if not scope.exists():
        print(f"Error: path does not exist: {scope}", file=sys.stderr)
        return 2

    default_agent = args.agent or scope.name.lower().replace(" ", "-")
    if not args.non_interactive and sys.stdin.isatty():
        entered_agent = input(f"Agent ID [{default_agent}]: ").strip()
        agent_id = entered_agent or default_agent
    else:
        agent_id = default_agent

    graph = _open_graph(args.store)
    report = scan_directory(
        scope,
        agent_id=agent_id,
        graph=graph,
        stage_proposals=True,
        proposed_by="rac-init",
        created_by=_current_person(),
    )

    yaml_out = Path(args.yaml_out)
    export_graph_to_yaml(graph, yaml_path=yaml_out)

    print(f"\nInitialized Agent RAC for '{agent_id}'")
    print(f"  Mapped scope: {scope} (all unmapped directories remain denied by default)")
    print(f"  Discovered & staged {len(report.staged_grants)} proposed grant(s) -> {yaml_out}")
    if report.lethal_trifecta_detected:
        print("  WARNING: Lethal Trifecta risk detected (sensitive/secret access + external egress)!")

    print("\nNext steps:")
    print("  1. Launch the local UI to review & approve proposals (or onboard more tools):")
    print("       rac ui")
    print("  2. Wrap your MCP server in Shadow Mode:")
    print(f"       rac mcp-proxy --agent {agent_id} --server my-mcp --mode shadow --auto-propose -- <upstream-cmd>")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    """Launch the zero-dependency embedded local Open Source UI."""
    import getpass
    from pathlib import Path

    from .onboarding import get_scan_root
    from .signing import Ed25519Signer, is_encrypted_pem
    from .ui_server import serve_ui

    graph = _open_graph(args.store)
    disable_scan_root = bool(getattr(args, "no_scan_root", False))
    if disable_scan_root:
        scan_root = None
    elif args.scan_root:
        scan_root = Path(args.scan_root).expanduser().resolve()
        if not scan_root.is_dir():
            print(f"Error: --scan-root is not an existing directory: {scan_root}", file=sys.stderr)
            return 2
    else:
        scan_root = get_scan_root() or Path.cwd().resolve()

    signer = None
    if args.signing_key:
        key_path = Path(args.signing_key)
        passphrase: str | None = None
        if is_encrypted_pem(key_path):
            passphrase = getpass.getpass("Passphrase for Ed25519 signing key: ")
        signer = Ed25519Signer(key_path, passphrase=passphrase)

    try:
        serve_ui(
            graph,
            host=args.host,
            port=args.port,
            approver_id=args.approver,
            scan_root=scan_root,
            disable_scan_root=disable_scan_root,
            approval_signer=signer,
            open_browser=not args.no_open,
        )
    except ValueError as exc:
        print(f"Error: {_clean_tty(str(exc))}", file=sys.stderr)
        return 2
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    """Generate an approver keypair (FIPS 204 ML-DSA or Ed25519) for signed approvals."""
    import getpass
    import os
    from pathlib import Path

    from .signing import DEFAULT_SIGNING_ALGORITHM, generate_approver_keypair

    passphrase: str | None = None
    if getattr(args, "encrypt", False):
        pw1 = getpass.getpass("Enter passphrase to encrypt private key: ")
        pw2 = getpass.getpass("Confirm passphrase: ")
        if not pw1 or pw1 != pw2:
            print("Error: passphrases did not match or were empty.", file=sys.stderr)
            return 2
        passphrase = pw1

    alg = getattr(args, "alg", None) or DEFAULT_SIGNING_ALGORITHM
    priv_pem, pub_pem, key_id = generate_approver_keypair(algorithm=alg, passphrase=passphrase)
    priv_path = Path(args.out_private)
    pub_path = Path(args.out_public)

    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    # Write private key with restrictive 0600 permissions
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(priv_pem)
    pub_path.write_text(pub_pem, encoding="utf-8")

    enc_note = "passphrase-encrypted, mode 0600" if passphrase else "UNENCRYPTED — pass --encrypt for passphrase protection, mode 0600"
    print(f"Generated {alg.upper()} approver keypair ({key_id}):")
    print(f"  Private key ({enc_note}): {priv_path}")
    print(f"  Public key  (share with enforcement runtime): {pub_path}")
    print("\nEnable fail-closed enforcement-time signature verification:")
    print(f"  export AGENT_RAC_TRUSTED_APPROVER_PUBKEYS={pub_path.resolve()}")
    print("  export AGENT_RAC_REQUIRE_SIGNED_APPROVALS=true")
    print("\nSign approvals in local UI:")
    print(f"  rac ui --signing-key {priv_path.resolve()}")
    return 0


def _cmd_connect(args: argparse.Namespace) -> int:
    """Pair this developer machine with Agent RAC Cloud and upload local discovery proposals."""
    from pathlib import Path

    from .mcp_discovery import discover_local_mcp_servers
    from .remote_client import (
        RemoteControlPlaneError,
        RemotePermissionClient,
        save_cloud_credentials,
    )

    api_url = (args.api_url or os.getenv("AGENT_RAC_API_URL") or "").strip()
    if not api_url:
        print(
            "Error: --api-url (or AGENT_RAC_API_URL) is required to connect to Agent RAC Cloud.",
            file=sys.stderr,
        )
        return 2

    discovered: dict[str, Any] = {"mcp_servers": [], "scan_findings": []}
    if not getattr(args, "no_scan", False):
        try:
            mcp_result = discover_local_mcp_servers()
            if isinstance(mcp_result, dict):
                discovered["mcp_servers"] = list(mcp_result.get("servers") or [])
            elif isinstance(mcp_result, list):
                discovered["mcp_servers"] = [
                    s.model_dump(mode="json") if hasattr(s, "model_dump") else dict(s)
                    for s in mcp_result
                ]
        except Exception as exc:  # noqa: BLE001
            print(f"Warning: local MCP discovery skipped: {exc}", file=sys.stderr)

        if getattr(args, "scan_root", None):
            scope = Path(args.scan_root).resolve()
            if scope.exists():
                report = scan_directory(
                    scope,
                    agent_id=args.agent or scope.name.lower().replace(" ", "-"),
                    graph=None,
                    stage_proposals=False,
                )
                discovered["scan_findings"] = [
                    f.model_dump(mode="json") if hasattr(f, "model_dump") else str(f)
                    for f in getattr(report, "findings", [])
                ]

    try:
        res = RemotePermissionClient.pair_device(
            api_url=api_url,
            pairing_code=args.code,
            discovered_payload=discovered,
        )
    except RemoteControlPlaneError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    api_key = str(res.get("api_key") or res.get("connect_token") or "")
    if api_key:
        cred_path = save_cloud_credentials(
            api_url=api_url,
            api_key=api_key,
            tenant_id=res.get("tenant_id"),
            public_key_pem=res.get("public_key_pem"),
        )
        print(f"Connected to Agent RAC Cloud ({api_url}) — credentials saved to {cred_path} (mode 0600).")
    else:
        print(f"Paired with Agent RAC Cloud ({api_url}).")
    print(
        f"Uploaded {len(discovered['mcp_servers'])} discovered MCP server(s) and "
        f"{len(discovered['scan_findings'])} scan finding(s)."
    )
    print("\nWrap any local MCP server with:")
    print(f"  rac mcp-proxy --cloud --agent {args.agent or 'dev-assistant'} --server <name> -- <upstream-cmd>")
    return 0


# ── Parser construction ────────────────────────────────────────────────────


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rac",
        description="Agent RAC — multi-surface discovery, policy checks, and temporal governance CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # rac scan
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan a directory/file across Python, SQL, MCP, and secret surfaces.",
    )
    p_scan.add_argument("scope", help="Path to directory or file to scan.")
    p_scan.add_argument("--agent", required=True, help="Agent identifier to attribute findings to.")
    p_scan.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_scan.add_argument("--yaml-out", default=None, help="Write discovered policy to rac.yaml.")
    p_scan.add_argument("--report-out", default=None, help="Write Markdown risk report.")
    p_scan.add_argument(
        "--no-stage",
        action="store_true",
        help="Do not stage proposed grants into Oxigraph.",
    )
    p_scan.set_defaults(func=_cmd_scan)

    # rac check
    p_check = subparsers.add_parser(
        "check",
        help="Evaluate whether an agent can perform an action on a resource (exit 0=allow, 1=deny).",
    )
    p_check.add_argument("--agent", required=True, help="Agent identifier.")
    p_check.add_argument("--action", required=True, help="Action to check (e.g. read, write, execute).")
    p_check.add_argument("--resource", required=True, help="Canonical resource key (e.g. table/orders).")
    p_check.add_argument("--on-behalf-of", default=None, help="Optional delegating user ID.")
    p_check.add_argument("--at", default=None, help="Optional ISO-8601 timestamp for temporal check.")
    p_check.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_check.add_argument(
        "--require-signed",
        action="store_true",
        help="Fail closed (exit 2) if no trusted Ed25519 approver public keys are configured.",
    )
    p_check.add_argument(
        "--trusted-pubkeys",
        default=None,
        help="Comma-separated Ed25519 public key PEM path(s) (overrides AGENT_RAC_TRUSTED_APPROVER_PUBKEYS).",
    )
    p_check.add_argument(
        "--max-ttl",
        type=int,
        default=None,
        help="Maximum allowed signed grant TTL in seconds (rejects indefinite or longer grants).",
    )
    p_check.add_argument(
        "--revocation-watermark",
        default=None,
        help="Path to external revocation high-water mark file (overrides AGENT_RAC_REVOCATION_WATERMARK_PATH).",
    )
    p_check.set_defaults(func=_cmd_check)

    # rac history
    p_hist = subparsers.add_parser(
        "history",
        help="Inspect temporal grant history, point-in-time state, or supersedes lineage.",
    )
    p_hist.add_argument("--subject", default=None, help="Filter by subject (e.g. agent:bot or bot).")
    p_hist.add_argument(
        "--status",
        default=None,
        choices=["proposed", "approved", "rejected", "revoked"],
        help="Filter by grant status.",
    )
    p_hist.add_argument("--as-of", default=None, help="ISO-8601 timestamp for point-in-time reconstruction.")
    p_hist.add_argument("--grant-id", default=None, help="Show supersedes lineage chain for a grant ID.")
    p_hist.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_hist.set_defaults(func=_cmd_history)

    # rac export
    p_export = subparsers.add_parser(
        "export",
        help="Export grants from Oxigraph to declarative rac.yaml.",
    )
    p_export.add_argument("--out", required=True, help="Destination rac.yaml file path.")
    p_export.add_argument(
        "--include-history",
        action="store_true",
        help="Include revoked and rejected grants in export.",
    )
    p_export.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_export.set_defaults(func=_cmd_export)

    # rac import
    p_import = subparsers.add_parser(
        "import",
        help="Import grants from rac.yaml as status='proposed' Grant Nodes.",
    )
    p_import.add_argument("yaml_path", help="Path to rac.yaml policy file.")
    p_import.add_argument(
        "--proposed-by",
        default="rac-cli",
        help="Proposer identity. Pass an onboarding agent from `rac onboard-agent` to file as it.",
    )
    p_import.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_import.set_defaults(func=_cmd_import)

    # rac mcp-proxy
    p_proxy = subparsers.add_parser(
        "mcp-proxy",
        help="Run the MCP stdio policy proxy wrapping an upstream MCP server command.",
    )
    p_proxy.add_argument("--agent", required=True, help="Agent identifier.")
    p_proxy.add_argument("--server", required=True, help="Logical MCP server name.")
    p_proxy.add_argument(
        "--mode",
        default="enforce",
        choices=["enforce", "shadow"],
        help="Proxy enforcement mode (default: enforce).",
    )
    p_proxy.add_argument(
        "--auto-propose",
        action="store_true",
        help="Automatically stage proposed grants for denied tool calls.",
    )
    p_proxy.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_proxy.add_argument(
        "--require-signed",
        action="store_true",
        help="Fail closed (exit 2) if no trusted Ed25519 approver public keys are configured.",
    )
    p_proxy.add_argument(
        "--trusted-pubkeys",
        default=None,
        help="Comma-separated Ed25519 public key PEM path(s) (overrides AGENT_RAC_TRUSTED_APPROVER_PUBKEYS).",
    )
    p_proxy.add_argument(
        "--max-ttl",
        type=int,
        default=None,
        help="Maximum allowed signed grant TTL in seconds (rejects indefinite or longer grants).",
    )
    p_proxy.add_argument(
        "--revocation-watermark",
        default=None,
        help="Path to external revocation high-water mark file (overrides AGENT_RAC_REVOCATION_WATERMARK_PATH).",
    )
    p_proxy.add_argument(
        "--audit-jsonl",
        default=None,
        help="Optional JSONL file path for audit telemetry (overrides AGENT_RAC_AUDIT_JSONL_PATH).",
    )
    p_proxy.add_argument(
        "--cloud",
        action="store_true",
        help="Evaluate permissions against Agent RAC Cloud Control Plane API instead of local Oxigraph.",
    )
    p_proxy.add_argument(
        "--api-url",
        default=None,
        help="Agent RAC Cloud API URL (overrides AGENT_RAC_API_URL and ~/.agent_rac/cloud.json).",
    )
    p_proxy.add_argument(
        "--api-key",
        default=None,
        help="Scoped per-agent API token (overrides AGENT_RAC_API_KEY and ~/.agent_rac/cloud.json).",
    )
    p_proxy.add_argument(
        "--tenant-id",
        default=None,
        help="Expected tenant ID for signed policy snapshot verification.",
    )
    p_proxy.add_argument(
        "--cache-ttl",
        type=int,
        default=None,
        help="Optional short-TTL (seconds) for local ML-DSA signed policy snapshot caching (0 = live API only).",
    )
    p_proxy.add_argument(
        "--approval-wait",
        type=float,
        default=None,
        help="Seconds to hold-and-wait for live Review approval in cloud mode (default: 90).",
    )
    p_proxy.add_argument(
        "--on-behalf-of",
        default=None,
        help="User every call acts for, e.g. user:alice. The agent can neither change nor omit it.",
    )
    p_proxy.add_argument(
        "--require-on-behalf-of",
        action="store_true",
        help="Refuse calls that name no user. Use --on-behalf-of when the user is known.",
    )
    p_proxy.add_argument(
        "--tool-contracts",
        default=None,
        help="YAML file declaring which arguments of each tool are files, URLs, SQL or resources.",
    )
    p_proxy.add_argument(
        "--require-tool-contracts",
        action="store_true",
        help="Refuse tools without a declared contract instead of guessing from argument names.",
    )
    p_proxy.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command (preceded by '--').",
    )
    p_proxy.set_defaults(func=_cmd_mcp_proxy)

    # rac init
    p_init = subparsers.add_parser(
        "init",
        help="Zero-to-policy initialization for a mapped agent directory.",
    )
    p_init.add_argument("scope", nargs="?", default=".", help="Directory to map and scan (default: '.').")
    p_init.add_argument("--agent", default=None, help="Agent identifier (prompted if omitted).")
    p_init.add_argument("--yaml-out", default="rac.yaml", help="Output rac.yaml path (default: rac.yaml).")
    p_init.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_init.add_argument(
        "--non-interactive",
        action="store_true",
        help="Skip interactive prompts and use flags/defaults.",
    )
    p_init.set_defaults(func=_cmd_init)

    # rac ui
    p_ui = subparsers.add_parser(
        "ui",
        help="Launch the embedded local Open Source UI (Approval Queue, Time-Travel, Guided Onboarding).",
    )
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_ui.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    p_ui.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    scan_group = p_ui.add_mutually_exclusive_group()
    scan_group.add_argument(
        "--scan-root",
        default=None,
        help="Sandbox root directory for file access and codebase scanning (default: current working directory, or AGENT_RAC_SCAN_ROOT if set).",
    )
    scan_group.add_argument(
        "--no-scan-root",
        action="store_true",
        help="Start without workspace file access or codebase scanning.",
    )
    p_ui.add_argument(
        "--approver",
        default="human:local-admin",
        help="Human approver ID recorded on local UI approvals (default: human:local-admin).",
    )
    p_ui.add_argument(
        "--signing-key",
        default=None,
        help="Optional Ed25519 private key PEM path to cryptographically sign approvals.",
    )
    p_ui.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the browser on startup.",
    )
    p_ui.set_defaults(func=_cmd_ui)

    # rac keygen
    p_kg = subparsers.add_parser(
        "keygen",
        help="Generate an approver keypair (FIPS 204 ML-DSA or Ed25519) for signed approvals.",
    )
    p_kg.add_argument(
        "--alg",
        default=None,
        choices=["ml-dsa-65", "ml-dsa-44", "ml-dsa-87", "ed25519"],
        help="Signing algorithm (default: ml-dsa-65 post-quantum FIPS 204).",
    )
    p_kg.add_argument(
        "--out-private",
        default="rac-approver-private.pem",
        help="Destination path for private key PEM (mode 0600).",
    )
    p_kg.add_argument(
        "--out-public",
        default="rac-approver-public.pem",
        help="Destination path for public key PEM.",
    )
    p_kg.add_argument(
        "--encrypt",
        action="store_true",
        help="Prompt for a passphrase to encrypt the private key PEM.",
    )
    p_kg.set_defaults(func=_cmd_keygen)

    # rac connect
    p_conn = subparsers.add_parser(
        "connect",
        help="Pair this developer machine with Agent RAC Cloud and upload local MCP/folder proposals.",
    )
    p_conn.add_argument(
        "--code",
        required=True,
        help="One-time pairing code displayed in the Agent RAC Cloud Web UI onboarding wizard.",
    )
    p_conn.add_argument(
        "--api-url",
        default=None,
        help="Agent RAC Cloud API URL (overrides AGENT_RAC_API_URL).",
    )
    p_conn.add_argument(
        "--agent",
        default=None,
        help="Optional agent identifier for local scan attribution.",
    )
    p_conn.add_argument(
        "--scan-root",
        default=None,
        help="Optional local directory to scan and include in onboarding proposals.",
    )
    p_conn.add_argument(
        "--no-scan",
        action="store_true",
        help="Skip local MCP and codebase discovery during pairing.",
    )
    p_conn.set_defaults(func=_cmd_connect)

    # rac onboard-agent
    p_onb = subparsers.add_parser(
        "onboard-agent",
        help="Create a new onboarding agent for one agent or app (used by the onboarding skill)",
    )
    p_onb.add_argument("--for", dest="subject", required=True, help="Agent being onboarded, e.g. agent:billing-bot")
    p_onb.add_argument("--by", dest="created_by", default=None, help="Person starting this run (default: $USER)")
    p_onb.add_argument("--hours", type=float, default=1.0, help="Hours until it expires (default 1, max 24)")
    p_onb.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_onb.add_argument("--close", default=None, metavar="ONBOARDING_AGENT_ID", help="Close this onboarding agent instead")
    p_onb.set_defaults(func=_cmd_onboard_agent)

    p_dec = subparsers.add_parser(
        "decision",
        help="Show why one access decision was made, by its decision ID (for people, not agents)",
    )
    p_dec.add_argument("decision_id", help="The decision ID an agent received, e.g. dec_...")
    p_dec.add_argument("--log", default=None, help="Decision log path (default: standard path)")
    p_dec.add_argument("--spool", default=None, help="Backup spool path (default: standard path)")
    p_dec.add_argument("--json", action="store_true", help="Print the raw records as JSON")
    p_dec.set_defaults(func=_cmd_decision)

    p_decs = subparsers.add_parser(
        "decisions", help="List recent access decisions from the decision log"
    )
    p_decs.add_argument("--agent", default=None, help="Only this agent (e.g. agent:analyst)")
    p_decs.add_argument(
        "--decision", choices=["allow", "approval_required", "deny"], default=None
    )
    p_decs.add_argument("--limit", type=int, default=50)
    p_decs.add_argument("--log", default=None)
    p_decs.add_argument("--spool", default=None)
    p_decs.add_argument("--json", action="store_true")
    p_decs.set_defaults(func=_cmd_decisions)

    p_comp = subparsers.add_parser(
        "compile",
        help="Compile active approved grants into native executor policies (postgres DDL, egress allowlist, docker mounts).",
    )
    p_comp.add_argument("--agent", required=True, help="Agent identifier.")
    p_comp.add_argument(
        "--target",
        required=True,
        choices=["postgres", "egress", "docker-mounts"],
        help="Native enforcement target format.",
    )
    p_comp.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_comp.add_argument("--out", default=None, help="Optional output file path (defaults to stdout).")
    p_comp.add_argument("--role", default=None, help="PostgreSQL role name (for --target postgres).")
    p_comp.add_argument("--schema", default="public", help="PostgreSQL schema (default: public).")
    p_comp.add_argument(
        "--workspace-root",
        default=".",
        help="Host workspace root (for --target docker-mounts).",
    )
    p_comp.add_argument(
        "--require-signed",
        action="store_true",
        help="Fail closed (exit 2) if no trusted Ed25519 approver public keys are configured.",
    )
    p_comp.add_argument("--trusted-pubkeys", default=None, help="Trusted Ed25519 public key PEM path(s).")
    p_comp.add_argument("--max-ttl", type=int, default=None, help="Maximum allowed signed grant TTL in seconds.")
    p_comp.add_argument("--revocation-watermark", default=None, help="External revocation watermark file path.")
    p_comp.set_defaults(func=_cmd_compile)

    p_doc = subparsers.add_parser(
        "doctor",
        help="Validate permission graph structure (SHACL shapes) and display recent validation errors.",
    )
    p_doc.add_argument("--store", default=None, help="Path to embedded Oxigraph store.")
    p_doc.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    p_doc.add_argument(
        "--record",
        action="store_true",
        help="Append any discovered audit violations into graph_errors.jsonl.",
    )
    p_doc.set_defaults(func=_cmd_doctor)

    p_insp = subparsers.add_parser(
        "inspect",
        help="Launch the read-only local RDF Graph Inspector for debugging the permission store.",
    )
    p_insp.add_argument(
        "--store",
        default=None,
        help="Path to embedded Oxigraph store (defaults to PERMISSION_GRAPH_STORE_PATH or ./perm-store).",
    )
    p_insp.add_argument("--port", type=int, default=8799, help="Localhost port (default: 8799).")
    p_insp.add_argument("--no-open", action="store_true", help="Do not open a browser tab automatically.")
    p_insp.set_defaults(func=_cmd_inspect)

    return parser


def _open_decision_log(args: argparse.Namespace) -> Any:
    from .decision_log import DecisionLog

    return DecisionLog(args.log, spool_path=args.spool)


def _cmd_onboard_agent(args: argparse.Namespace) -> int:
    """Create (or close) a per-run onboarding agent, limited to one agent or app."""
    from datetime import timedelta

    graph = _open_graph(args.store)
    if args.close:
        graph.close_onboarding_session(args.close)
        print(f"Closed onboarding agent {args.close}")
        return 0
    if not 0 < args.hours <= 24:
        print("Error: --hours must be more than 0 and at most 24", file=sys.stderr)
        return 2
    created_by = args.created_by or _current_person()
    try:
        sess = graph.start_onboarding_session(
            args.subject, created_by=created_by, ttl=timedelta(hours=args.hours)
        )
    except ValueError as exc:
        print(f"Error: {_clean_tty(str(exc))}", file=sys.stderr)
        return 2
    print(f"Onboarding agent: {sess.agent_id}")
    print(f"  May propose for: {sess.scope}")
    print(f"  Started by: {sess.created_by}")
    print(f"  Expires: {sess.expires_at.isoformat()}")
    print("  Use it as --proposed-by for rac import. A person approves every request.")
    return 0


def _cmd_decision(args: argparse.Namespace) -> int:
    from .decision_log import explain_text, search_records

    log = _open_decision_log(args)
    records = search_records(log, decision_id=args.decision_id.strip())
    ok, _, err = log.verify()
    if args.json:
        print(json.dumps({"log_verified": ok, "log_error": err, "records": records}, indent=2))
    else:
        print(explain_text(records))
        if not ok:
            print(f"WARNING: the decision log failed its integrity check: {err}")
    if not any(r.get("record_type") == "decision" for r in records):
        return 1
    return 0 if ok else 3


def _cmd_decisions(args: argparse.Namespace) -> int:
    from .decision_log import search_records

    log = _open_decision_log(args)
    records = search_records(
        log, agent_id=args.agent, decision=args.decision, record_type="decision"
    )[-args.limit :]
    if args.json:
        print(json.dumps(records, indent=2))
        return 0
    for r in records:
        codes = [r["rule"]] if r.get("rule") else [
            c.get("code") for c in r.get("candidates") or [] if c.get("code") != "MATCHED"
        ]
        print(
            f"{r.get('timestamp')}  {r.get('decision_id')}  {r.get('decision')!s:<17} "
            f"{r.get('agent_id')}  {r.get('action')} {r.get('resource')}  {','.join(codes)}"
        )
    return 0


def _cmd_compile(args: argparse.Namespace) -> int:
    from pathlib import Path

    from .compiler import compile_policy

    try:
        graph = _open_graph(
            args.store,
            require_signed=bool(getattr(args, "require_signed", False)),
            trusted_pubkeys=getattr(args, "trusted_pubkeys", None),
            max_ttl=getattr(args, "max_ttl", None),
            revocation_watermark=getattr(args, "revocation_watermark", None),
        )
        graph.assert_signing_configured()
        output = compile_policy(
            graph,
            args.agent,
            target=args.target,
            role_name=args.role,
            schema=args.schema,
            workspace_root=args.workspace_root,
        )
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
        print(f"Compiled {args.target} policy for {args.agent} -> {out_path}")
    else:
        sys.stdout.write(output)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    graph = _open_graph(args.store)
    violations = graph.audit_shapes(record_to_log=bool(args.record))
    recent = graph.error_log.read(limit=50)
    blocking = [v for v in violations if v.severity == "block"]
    warnings = [v for v in violations if v.severity == "warn"]
    if args.as_json:
        print(
            json.dumps(
                {
                    "ok": len(blocking) == 0,
                    "blocking_count": len(blocking),
                    "warning_count": len(warnings),
                    "violations": [v.model_dump() for v in violations],
                    "recent_errors": recent,
                },
                indent=2,
            )
        )
    else:
        if not violations:
            print("OK: All structural graph shape checks passed (0 blocking, 0 warnings).")
        else:
            print(
                f"Graph health check: {len(blocking)} blocking, {len(warnings)} warning(s)."
            )
            for v in violations:
                tag = "BLOCK" if v.severity == "block" else "WARN "
                print(f"  [{tag}] {v.shape_id} ({v.focus_node}): {v.message}")
        if recent:
            print(f"\nRecent logged errors ({len(recent)}):")
            for r in recent[:10]:
                print(
                    f"  {r.get('timestamp', '')} [{r.get('severity', 'block').upper()}] "
                    f"{r.get('operation', '')}: {r.get('message', '')}"
                )
    return 1 if blocking else 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    from .debug.graph_inspector import serve_graph_inspector

    store_path = args.store or os.getenv("PERMISSION_GRAPH_STORE_PATH") or "./perm-store"
    return serve_graph_inspector(
        store_path,
        port=int(args.port),
        open_browser=not bool(args.no_open),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning an integer exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler = getattr(args, "func", None)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return int(handler(args))
    except OSError as exc:
        # B17: e.g. the embedded Oxigraph store is locked by another rac process
        print(
            "Error: the permission store is unavailable (it may be locked by another rac "
            "process such as `rac ui` or `rac mcp-proxy`; stop it or use --store to point "
            f"at a different store). Details: {_clean_tty(str(exc))}",
            file=sys.stderr,
        )
        return 2
    except RuntimeError as exc:
        print(f"Error: {_clean_tty(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
