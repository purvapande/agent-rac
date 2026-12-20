"""Fail-closed local terminal & Git command parser, guard extractor, and Git hook compiler.

Normalizes shell command lines into canonical ``infra/cmd/<binary>[/<subcommand>]``
resources with structured argument extraction so Agent RAC's existing permission
graph, ``Auto``/``Review`` execution modes, parameter limits, and workflow/agent
dependencies apply deterministically to local terminal and Git actions.
"""

from __future__ import annotations

import re
import shlex
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from .graph import PermissionGraph

_FORBIDDEN_INDIRECTION = frozenset({"eval", "exec", "source", "."})
_SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh"})
_GIT_READ_SUBCMDS = frozenset(
    {"status", "diff", "log", "show", "rev-parse", "describe", "ls-files", "blame", "shortlog"}
)
_GIT_MUTATE_SUBCMDS = frozenset({"add", "commit", "checkout", "switch", "branch", "tag", "stash", "merge"})
_GIT_REMOTE_SUBCMDS = frozenset({"push", "pull", "fetch", "clone"})
_GIT_DESTRUCTIVE_SUBCMDS = frozenset({"reset", "clean", "rebase", "cherry-pick", "filter-branch"})
_DESTRUCTIVE_BINARIES = frozenset({"rm", "rmdir", "sudo", "su", "chmod", "chown", "kill", "killall", "pkill", "dd", "mkfs"})
_EGRESS_BINARIES = frozenset({"curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "telnet"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SAFE_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

# Curated catalog of common local Git & terminal commands for onboarding UI
TERMINAL_COMMAND_CATALOG: list[dict[str, Any]] = [
    {
        "group": "Git & GitHub",
        "items": [
            {"id": "git_read", "label": "git read (status, diff, log)", "resource": "infra/cmd/git/read", "risk": "low", "default_mode": "standing", "params": []},
            {"id": "git_commit", "label": "git commit", "resource": "infra/cmd/git/commit", "risk": "medium", "default_mode": "standing", "params": [{"name": "no_verify", "type": "string", "required": False}, {"name": "amend", "type": "string", "required": False}]},
            {"id": "git_branch", "label": "git branch / checkout / switch", "resource": "infra/cmd/git/branch", "risk": "low", "default_mode": "standing", "params": [{"name": "branch", "type": "string", "required": False}]},
            {"id": "git_push", "label": "git push", "resource": "infra/cmd/git/push", "risk": "high", "default_mode": "require_human_approval", "egress": True, "params": [{"name": "branch", "type": "string", "required": False}, {"name": "remote", "type": "string", "required": False}, {"name": "force", "type": "string", "required": False}]},
            {"id": "gh_pr_create", "label": "gh pr create", "resource": "infra/cmd/gh/pr/create", "risk": "medium", "default_mode": "require_human_approval", "egress": True, "params": [{"name": "base", "type": "string", "required": False}, {"name": "draft", "type": "string", "required": False}]},
            {"id": "gh_pr_merge", "label": "gh pr merge", "resource": "infra/cmd/gh/pr/merge", "risk": "high", "default_mode": "require_human_approval", "egress": True, "params": []},
        ],
    },
    {
        "group": "Tests & Linters",
        "items": [
            {"id": "pytest", "label": "pytest", "resource": "infra/cmd/pytest", "risk": "low", "default_mode": "standing", "params": []},
            {"id": "npm_test", "label": "npm test", "resource": "infra/cmd/npm/test", "risk": "low", "default_mode": "standing", "params": []},
            {"id": "ruff", "label": "ruff", "resource": "infra/cmd/ruff", "risk": "low", "default_mode": "standing", "params": []},
            {"id": "mypy", "label": "mypy", "resource": "infra/cmd/mypy", "risk": "low", "default_mode": "standing", "params": []},
        ],
    },
    {
        "group": "Packages & Containers",
        "items": [
            {"id": "pip_install", "label": "pip install", "resource": "infra/cmd/pip/install", "risk": "high", "default_mode": "require_human_approval", "egress": True, "params": [{"name": "package", "type": "string", "required": False}]},
            {"id": "npm_install", "label": "npm install", "resource": "infra/cmd/npm/install", "risk": "high", "default_mode": "require_human_approval", "egress": True, "params": [{"name": "package", "type": "string", "required": False}]},
            {"id": "docker_build", "label": "docker build", "resource": "infra/cmd/docker/build", "risk": "medium", "default_mode": "require_human_approval", "params": []},
        ],
    },
]


class ParsedShellCommand(BaseModel):
    """Canonical representation of one command segment in a shell command line."""

    raw: str
    binary: str
    subcommand: str | None = None
    resource: str
    action: str = "execute"
    arguments: dict[str, str] = Field(default_factory=dict)
    tier: int = 2
    is_egress: bool = False


class ShellCheckResult(BaseModel):
    """Outcome of checking a full shell command line against Agent RAC."""

    decision: str  # "allow" | "approval_required" | "deny"
    commands: list[ParsedShellCommand] = Field(default_factory=list)
    failed_command: str | None = None
    reason: str | None = None
    decision_ids: list[str] = Field(default_factory=list)


def _split_shell_segments(command: str) -> list[str]:
    """Split a shell command on &&, ||, ;, | while respecting single/double quotes.

    Refuses backticks, command substitution $(...), newlines, and NUL/control chars.
    """
    if not command or not command.strip():
        raise ValueError("Empty shell command")
    if "\x00" in command or "\n" in command or "\r" in command:
        raise ValueError("Multiline or control characters are not permitted in shell commands")

    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single:
            if ch == "`":
                raise ValueError("Backtick command substitution is blocked fail-closed")
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                raise ValueError("Command substitution $(...) is blocked fail-closed")
        if not in_single and not in_double:
            if ch in (";", "|"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                if ch == "|" and i + 1 < n and command[i + 1] == "|":
                    i += 2
                else:
                    i += 1
                continue
            if ch == "&":
                if i + 1 < n and command[i + 1] == "&":
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf = []
                    i += 2
                    continue
                raise ValueError("Background shell operator '&' is blocked fail-closed")
            if ch in (">", "<"):
                raise ValueError("Shell I/O redirection is blocked fail-closed")
        buf.append(ch)
        i += 1

    if in_single or in_double:
        raise ValueError("Unbalanced quotes in shell command")
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    if not segments:
        raise ValueError("No executable command segments found")
    return segments


def _clean_segment(name: str) -> str:
    cleaned = name.strip().lower()
    if not _SAFE_SEGMENT_RE.fullmatch(cleaned):
        raise ValueError(f"Unsupported command token: {name!r}")
    return cleaned


def _parse_single_segment(raw_seg: str) -> ParsedShellCommand:
    tokens = shlex.split(raw_seg, posix=True)
    # Strip leading env assignments like FOO=bar
    while tokens and _ENV_ASSIGN_RE.fullmatch(tokens[0]):
        tokens.pop(0)
    if not tokens:
        raise ValueError("Empty command segment after env assignments")

    raw_bin = tokens[0]
    binary = _clean_segment(PurePosixPath(raw_bin).name)
    rest = tokens[1:]

    if binary in _FORBIDDEN_INDIRECTION:
        raise ValueError(f"Shell indirection command {binary!r} is blocked fail-closed")
    if binary in _SHELL_BINARIES and any(t in ("-c", "-lc", "-ic") for t in rest):
        raise ValueError(f"Nested shell execution '{binary} -c' is blocked fail-closed")

    args: dict[str, str] = {}

    # ── git ──
    if binary == "git":
        idx = 0
        # Skip global git flags before subcommand (e.g. git -C /path commit)
        while idx < len(rest) and rest[idx].startswith("-"):
            flag = rest[idx]
            idx += 2 if flag in ("-C", "-c", "--git-dir", "--work-tree") and idx + 1 < len(rest) else 1
        if idx >= len(rest):
            return ParsedShellCommand(raw=raw_seg, binary="git", subcommand="read", resource="infra/cmd/git/read", tier=1)
        sub = _clean_segment(rest[idx])
        sub_args = rest[idx + 1 :]
        if sub in _GIT_READ_SUBCMDS:
            return ParsedShellCommand(raw=raw_seg, binary="git", subcommand="read", resource="infra/cmd/git/read", tier=1)
        if sub == "commit":
            args["no_verify"] = "true" if any(a in ("--no-verify", "-n") for a in sub_args) else "false"
            args["amend"] = "true" if "--amend" in sub_args else "false"
            return ParsedShellCommand(raw=raw_seg, binary="git", subcommand="commit", resource="infra/cmd/git/commit", arguments=args, tier=2)
        if sub == "push":
            args["force"] = "true" if any(a in ("-f", "--force", "--force-with-lease") for a in sub_args) else "false"
            pos = [a for a in sub_args if not a.startswith("-")]
            if len(pos) >= 1:
                args["remote"] = pos[0]
            if len(pos) >= 2:
                args["branch"] = pos[1].split(":")[-1]
            return ParsedShellCommand(raw=raw_seg, binary="git", subcommand="push", resource="infra/cmd/git/push", arguments=args, tier=3, is_egress=True)
        if sub in ("checkout", "switch", "branch"):
            pos = [a for a in sub_args if not a.startswith("-")]
            if pos:
                args["branch"] = pos[-1]
            return ParsedShellCommand(raw=raw_seg, binary="git", subcommand="branch", resource="infra/cmd/git/branch", arguments=args, tier=2)
        tier = 4 if sub in _GIT_DESTRUCTIVE_SUBCMDS else (3 if sub in _GIT_REMOTE_SUBCMDS else 2)
        return ParsedShellCommand(
            raw=raw_seg,
            binary="git",
            subcommand=sub,
            resource=f"infra/cmd/git/{sub}",
            arguments=args,
            tier=tier,
            is_egress=sub in _GIT_REMOTE_SUBCMDS,
        )

    # ── gh (GitHub CLI) ──
    if binary == "gh" and len(rest) >= 2 and not rest[0].startswith("-") and not rest[1].startswith("-"):
        grp = _clean_segment(rest[0])
        verb = _clean_segment(rest[1])
        sub_args = rest[2:]
        if grp == "pr" and verb == "create":
            args["draft"] = "true" if any(a in ("--draft", "-d") for a in sub_args) else "false"
            for i, a in enumerate(sub_args):
                if a in ("--base", "-B") and i + 1 < len(sub_args):
                    args["base"] = sub_args[i + 1]
        is_read = verb in ("view", "list", "status", "diff", "checks")
        return ParsedShellCommand(
            raw=raw_seg,
            binary="gh",
            subcommand=f"{grp}/{verb}",
            resource=f"infra/cmd/gh/{grp}/{verb}",
            arguments=args,
            tier=1 if is_read else 3,
            is_egress=not is_read,
        )

    # ── npm / pnpm / yarn / pip / uv / docker ──
    if binary in ("npm", "pnpm", "yarn", "pip", "pip3", "uv", "docker") and rest and not rest[0].startswith("-"):
        norm_bin = "pip" if binary == "pip3" else binary
        sub = _clean_segment(rest[0])
        sub_args = rest[1:]
        if sub in ("install", "i", "add"):
            sub = "install"
            pkgs = [a for a in sub_args if not a.startswith("-")]
            if pkgs:
                args["package"] = pkgs[0]
            return ParsedShellCommand(raw=raw_seg, binary=norm_bin, subcommand="install", resource=f"infra/cmd/{norm_bin}/install", arguments=args, tier=3, is_egress=True)
        tier = 2 if sub in ("test", "run", "build", "lint", "check") else 3
        return ParsedShellCommand(raw=raw_seg, binary=norm_bin, subcommand=sub, resource=f"infra/cmd/{norm_bin}/{sub}", arguments=args, tier=tier, is_egress=(sub == "push"))

    # ── curl / wget ──
    if binary in ("curl", "wget"):
        method = "GET"
        for i, a in enumerate(rest):
            if a in ("-X", "--request") and i + 1 < len(rest):
                method = rest[i + 1].upper()
            elif a.startswith("http://") or a.startswith("https://"):
                parsed_url = urlparse(a)
                if parsed_url.hostname:
                    args["host"] = parsed_url.hostname.lower()
        args["method"] = method
        return ParsedShellCommand(raw=raw_seg, binary=binary, resource=f"infra/cmd/{binary}", arguments=args, tier=3, is_egress=True)

    # ── General binaries ──
    tier = 4 if binary in _DESTRUCTIVE_BINARIES else (3 if binary in _EGRESS_BINARIES else 2)
    if binary in ("pytest", "ruff", "mypy", "ls", "pwd", "echo", "rg", "grep", "find"):
        tier = 1 if binary in ("ls", "pwd", "echo", "rg", "grep", "find") else 2
    return ParsedShellCommand(
        raw=raw_seg,
        binary=binary,
        resource=f"infra/cmd/{binary}",
        arguments=args,
        tier=tier,
        is_egress=binary in _EGRESS_BINARIES,
    )


def parse_shell_command(command: str) -> list[ParsedShellCommand]:
    """Parse *command* into canonical ``ParsedShellCommand`` items (fail-closed)."""
    segments = _split_shell_segments(command)
    return [_parse_single_segment(seg) for seg in segments]


def check_shell_command(
    graph: PermissionGraph,
    agent_id: str,
    command: str,
    *,
    run_id: str | None = None,
) -> ShellCheckResult:
    """Evaluate every command in *command* against *graph*; most-restrictive wins."""
    try:
        parsed = parse_shell_command(command)
    except ValueError as exc:
        return ShellCheckResult(decision="deny", reason=f"Blocked by shell parser: {exc}")

    worst = "allow"
    failed_cmd: str | None = None
    reason: str | None = None
    decision_ids: list[str] = []

    for cmd in parsed:
        rec = graph.explain_access(
            agent_id,
            "execute",
            cmd.resource,
            run_id=run_id,
            arguments=cmd.arguments or None,
        )
        decision_ids.append(rec.decision_id)
        if rec.decision == "deny":
            return ShellCheckResult(
                decision="deny",
                commands=parsed,
                failed_command=cmd.resource,
                reason=rec.rule_detail or f"Denied {cmd.resource}",
                decision_ids=decision_ids,
            )
        if rec.decision == "approval_required" and worst != "deny":
            worst = "approval_required"
            failed_cmd = cmd.resource
            reason = f"Human review required for {cmd.resource}"

    return ShellCheckResult(
        decision=worst,
        commands=parsed,
        failed_command=failed_cmd,
        reason=reason,
        decision_ids=decision_ids,
    )


def compile_git_hooks(agent_id: str, *, store_path: str | None = None) -> dict[str, str]:
    """Generate deterministic ``pre-commit`` and ``pre-push`` Git hook scripts."""
    norm_agent = agent_id if agent_id.startswith("agent:") else f"agent:{agent_id}"
    store_flag = f' --store "{store_path}"' if store_path else ""

    def _script(resource: str, label: str) -> str:
        return (
            "#!/usr/bin/env sh\n"
            f"# Generated by Agent RAC for {norm_agent}\n"
            "set -e\n"
            f'AGENT="${{AGENT_RAC_AGENT_ID:-{norm_agent}}}"\n'
            'RUN_FLAG=""\n'
            'if [ -n "$AGENT_RAC_RUN_ID" ]; then RUN_FLAG="--run-id $AGENT_RAC_RUN_ID"; fi\n'
            f'if ! rac check --agent "$AGENT" --action execute --resource {resource}{store_flag} $RUN_FLAG >/dev/null 2>&1; then\n'
            f'  echo "Agent RAC blocked {label} for $AGENT ({resource})." >&2\n'
            "  exit 1\n"
            "fi\n"
        )

    return {
        "pre-commit": _script("infra/cmd/git/commit", "git commit"),
        "pre-push": _script("infra/cmd/git/push", "git push"),
    }
