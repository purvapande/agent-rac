"""File and folder access for the onboarding wizard.

The person browses files and folders under the allowed scan root and sets each one to
read, write or delete. This module turns those choices into grant proposals:

- A folder becomes ``code/<folder>/*``; a file becomes ``code/<file>``. Names use the
  canonical form from :mod:`agent_rac.paths` with the scan root as the workspace root,
  so the agent (or ``rac mcp-proxy``) must run with ``AGENT_RAC_WORKSPACE_ROOT`` set to
  the same folder for the names to match.
- A folder grant does not reach files that are more sensitive than the folder (``.env``,
  keys, unknown extensions, ...). That rule is enforced at access time by
  :func:`agent_rac.hierarchy.can_inherit_from_parent`; the plan runs the same rule and
  lists every file the folder grant will not cover, so nothing is a surprise.
- Choosing a sensitive file directly is allowed but proposed as critical risk.

Nothing here writes to the graph; the UI files the returned grants as proposals.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from .hierarchy import can_inherit_from_parent, resource_sensitivity
from .onboarding import _IGNORED_DIRS, _resolve_contained_path, get_scan_root
from .paths import canonical_code_path
from .vocabulary import SensitivityLevel

Access = Literal["read", "write", "delete"]

MAX_BROWSE_ENTRIES = 2000
MAX_WALK_FILES = 20_000
MAX_EXCLUDED_LISTED = 200

_RISK_BY_ACCESS = {"read": "low", "write": "medium", "delete": "high"}
_SENSITIVE = {SensitivityLevel.RESTRICTED, SensitivityLevel.CONTROL_PLANE}


class FileEntry(BaseModel):
    name: str
    rel_path: str
    kind: Literal["dir", "file"]
    size: int | None = None
    has_children: bool = False
    resource: str
    sensitivity: str
    sensitive: bool


class FileSelection(BaseModel):
    path: str = ""
    access: Access
    workspace: str | None = None


class PlannedFileGrant(BaseModel):
    path: str
    kind: Literal["dir", "file"]
    action: Access
    resource: str
    risk_level: str
    sensitivity: str
    evidence: str
    reasoning: str


class ExcludedFile(BaseModel):
    path: str
    resource: str
    reason: str


class FileAccessPlan(BaseModel):
    grants: list[PlannedFileGrant] = Field(default_factory=list)
    excluded: list[ExcludedFile] = Field(default_factory=list)
    excluded_total: int = 0
    warnings: list[str] = Field(default_factory=list)
    workspace_root: str


def _root(root: Path | None) -> Path:
    r = root or get_scan_root()
    if r is None:
        msg = (
            "File access is disabled. Start the UI with `rac ui --scan-root <folder>` "
            "(or set AGENT_RAC_SCAN_ROOT) to choose files and folders."
        )
        raise ValueError(msg)
    return r.resolve()


def _resource_for(path: Path, root: Path, *, is_dir: bool) -> str:
    rel = canonical_code_path(path, root=root)
    return f"code/{rel}/*" if is_dir else f"code/{rel}"


def _skip(p: Path) -> bool:
    return p.name in _IGNORED_DIRS or (p.name.startswith(".") and p.is_dir())


def browse_files(rel_path: str = "", *, root: Path | None = None) -> dict[str, Any]:
    """List folders and files at *rel_path* inside the scan root (read-only)."""
    scan_root = _root(root)
    target = _resolve_contained_path(rel_path, scan_root)
    if not target.is_dir():
        msg = f"Directory not found: {rel_path!r}"
        raise FileNotFoundError(msg)

    entries: list[FileEntry] = []
    truncated = False
    children = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    for child in children:
        if _skip(child):
            continue
        try:
            resolved = child.resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(scan_root):
            continue  # symlink out of the root: never shown
        if len(entries) >= MAX_BROWSE_ENTRIES:
            truncated = True
            break
        is_dir = resolved.is_dir()
        resource = _resource_for(resolved, scan_root, is_dir=is_dir)
        sens = resource_sensitivity(resource.removesuffix("/*"))
        has_children = False
        size: int | None = None
        if is_dir:
            try:
                has_children = any(not _skip(p) for p in resolved.iterdir())
            except OSError:
                has_children = False
        else:
            try:
                size = resolved.stat().st_size
            except OSError:
                size = None
        entries.append(
            FileEntry(
                name=child.name,
                rel_path=resolved.relative_to(scan_root).as_posix(),
                kind="dir" if is_dir else "file",
                size=size,
                has_children=has_children,
                resource=resource,
                sensitivity=sens.value,
                sensitive=sens in _SENSITIVE,
            )
        )

    current = "" if target == scan_root else target.relative_to(scan_root).as_posix()
    parent: str | None = None
    if current:
        up = Path(current).parent.as_posix()
        parent = "" if up == "." else up
    return {
        "root_name": scan_root.name,
        "workspace_root": str(scan_root),
        "current_path": current,
        "parent_path": parent,
        "entries": [e.model_dump() for e in entries],
        "truncated": truncated,
    }


def plan_file_grants(
    selections: list[dict[str, Any]] | list[FileSelection],
    *,
    root: Path | None = None,
) -> FileAccessPlan:
    """Turn per-path access choices into grant proposals and list what they will not cover."""
    scan_root = _root(root)
    plan = FileAccessPlan(workspace_root=str(scan_root))
    seen: set[tuple[str, str]] = set()

    for raw in selections:
        sel = raw if isinstance(raw, FileSelection) else FileSelection.model_validate(raw)
        target = _resolve_contained_path(sel.path, scan_root)
        if not target.exists():
            msg = f"Path does not exist: {sel.path!r}"
            raise FileNotFoundError(msg)
        if target == scan_root:
            msg = (
                "Choose folders inside the workspace, not the whole workspace root; "
                "a root-wide grant is too broad to propose from the wizard."
            )
            raise ValueError(msg)
        is_dir = target.is_dir()
        resource = _resource_for(target, scan_root, is_dir=is_dir)
        if (sel.access, resource) in seen:
            continue
        seen.add((sel.access, resource))
        sens = resource_sensitivity(resource.removesuffix("/*"))
        rel = target.relative_to(scan_root).as_posix()
        risk = _RISK_BY_ACCESS[sel.access]
        if is_dir and sel.access == "read":
            risk = "medium"
        if sens in _SENSITIVE:
            risk = "critical"
            plan.warnings.append(
                f"{rel} is sensitive ({sens.value}); it was chosen directly and is "
                "proposed as critical risk."
            )
        plan.grants.append(
            PlannedFileGrant(
                path=rel,
                kind="dir" if is_dir else "file",
                action=sel.access,
                resource=resource,
                risk_level=risk,
                sensitivity=sens.value,
                evidence=f"onboarding-files:{rel}",
                reasoning=f"{sel.access} access to {'folder' if is_dir else 'file'} {rel}",
            )
        )
        if is_dir:
            _collect_excluded(target, scan_root, resource, sel.access, plan)

    if plan.excluded_total > len(plan.excluded):
        plan.warnings.append(
            f"{plan.excluded_total} file(s) are not covered by the folder grants; "
            f"the first {len(plan.excluded)} are listed."
        )
    return plan


def list_local_directories(dir_path: str = "", *, default_dir: Path | None = None) -> dict[str, Any]:
    """List subdirectories of *dir_path* (or home) for the workspace/codebase picker."""
    home = Path.home().resolve()
    raw = (dir_path or "").strip()
    target = Path(raw).expanduser().resolve() if raw else (default_dir or home).resolve()
    if not target.is_dir():
        msg = f"Directory not found: {target}"
        raise FileNotFoundError(msg)

    dirs: list[dict[str, Any]] = []
    truncated = False
    try:
        children = sorted(target.iterdir(), key=lambda p: p.name.lower())
    except PermissionError as exc:
        msg = f"Permission denied reading directory: {target}"
        raise PermissionError(msg) from exc

    for child in children:
        if not child.is_dir() or child.name.startswith(".") or child.name in _IGNORED_DIRS:
            continue
        if len(dirs) >= MAX_BROWSE_ENTRIES:
            truncated = True
            break
        try:
            resolved = child.resolve()
            has_sub = any(
                c.is_dir() and not c.name.startswith(".") and c.name not in _IGNORED_DIRS
                for c in resolved.iterdir()
            )
        except OSError:
            has_sub = False
            resolved = child
        dirs.append({"name": child.name, "path": str(resolved), "has_children": has_sub})

    parent = str(target.parent) if target.parent != target else None
    return {
        "current": str(target),
        "name": target.name or str(target),
        "parent": parent,
        "home": str(home),
        "dirs": dirs,
        "truncated": truncated,
    }


def plan_multi_workspace_grants(
    selections: list[dict[str, Any]] | list[FileSelection],
    *,
    default_root: Path | None = None,
) -> FileAccessPlan:
    """Plan file/folder grants across one or more explicitly selected workspaces.

    Backwards-compatible with legacy selections that omit ``workspace`` (using *default_root*).
    When ``workspace`` is set, resources are anchored at ``workspace.parent`` (so selecting
    the workspace itself produces ``code/<workspace_name>/*`` and selecting a child produces
    ``code/<workspace_name>/<rel>``), preventing collisions across multiple workspaces.
    """
    parsed = [
        raw if isinstance(raw, FileSelection) else FileSelection.model_validate(raw)
        for raw in selections
    ]
    if not any(s.workspace for s in parsed):
        return plan_file_grants(parsed, root=default_root)

    roots_used: list[str] = []
    plan = FileAccessPlan(workspace_root="")
    seen: set[tuple[str, str]] = set()

    for sel in parsed:
        if sel.workspace:
            ws = Path(sel.workspace).expanduser().resolve()
            if not ws.is_dir():
                msg = f"Workspace directory not found: {sel.workspace!r}"
                raise FileNotFoundError(msg)
            if str(ws) not in roots_used:
                roots_used.append(str(ws))
            cleaned = (sel.path or "").strip().strip("/")
            if not cleaned or cleaned == ".":
                target = ws
            else:
                target = _resolve_contained_path(cleaned, ws)
            if not target.exists():
                msg = f"Path does not exist: {sel.path!r}"
                raise FileNotFoundError(msg)
            anchor = ws.parent if ws.parent != ws else ws
            if target == anchor:
                msg = "Cannot grant the filesystem root directly; pick a specific workspace folder."
                raise ValueError(msg)
            is_dir = target.is_dir()
            resource = _resource_for(target, anchor, is_dir=is_dir)
            rel_display = target.relative_to(anchor).as_posix()
            walk_root = anchor
        else:
            scan_root = _root(default_root)
            if str(scan_root) not in roots_used:
                roots_used.append(str(scan_root))
            target = _resolve_contained_path(sel.path, scan_root)
            if not target.exists():
                msg = f"Path does not exist: {sel.path!r}"
                raise FileNotFoundError(msg)
            if target == scan_root:
                msg = (
                    "Choose folders inside the workspace, not the whole workspace root; "
                    "a root-wide grant is too broad to propose from the wizard."
                )
                raise ValueError(msg)
            is_dir = target.is_dir()
            resource = _resource_for(target, scan_root, is_dir=is_dir)
            rel_display = target.relative_to(scan_root).as_posix()
            walk_root = scan_root

        if (sel.access, resource) in seen:
            continue
        seen.add((sel.access, resource))
        sens = resource_sensitivity(resource.removesuffix("/*"))
        risk = _RISK_BY_ACCESS[sel.access]
        if is_dir and sel.access == "read":
            risk = "medium"
        if sens in _SENSITIVE:
            risk = "critical"
            plan.warnings.append(
                f"{rel_display} is sensitive ({sens.value}); it was chosen directly and is "
                "proposed as critical risk."
            )
        plan.grants.append(
            PlannedFileGrant(
                path=rel_display,
                kind="dir" if is_dir else "file",
                action=sel.access,
                resource=resource,
                risk_level=risk,
                sensitivity=sens.value,
                evidence=f"onboarding-files:{rel_display}",
                reasoning=f"{sel.access} access to {'folder' if is_dir else 'file'} {rel_display}",
            )
        )
        if is_dir:
            _collect_excluded(target, walk_root, resource, sel.access, plan)

    plan.workspace_root = ", ".join(roots_used) if roots_used else str(default_root or "")
    if plan.excluded_total > len(plan.excluded):
        plan.warnings.append(
            f"{plan.excluded_total} file(s) are not covered by the folder grants; "
            f"the first {len(plan.excluded)} are listed."
        )
    return plan


def _collect_excluded(
    folder: Path, scan_root: Path, grant_resource: str, action: str, plan: FileAccessPlan
) -> None:
    walked = 0
    for dirpath, dirnames, filenames in os.walk(folder, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
        for fname in sorted(filenames):
            walked += 1
            if walked > MAX_WALK_FILES:
                plan.warnings.append(
                    f"Stopped checking {folder.relative_to(scan_root).as_posix()} after "
                    f"{MAX_WALK_FILES} files; files past that were not checked."
                )
                return
            fp = Path(dirpath) / fname
            try:
                resolved = fp.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(scan_root):
                continue
            child_res = _resource_for(resolved, scan_root, is_dir=False)
            ok, reason = can_inherit_from_parent(grant_resource, child_res, granted_action=action)
            if ok:
                continue
            plan.excluded_total += 1
            if len(plan.excluded) < MAX_EXCLUDED_LISTED:
                plan.excluded.append(
                    ExcludedFile(
                        path=resolved.relative_to(scan_root).as_posix(),
                        resource=child_res,
                        reason=reason or "Not covered by the folder grant.",
                    )
                )


__all__ = [
    "FileAccessPlan",
    "FileSelection",
    "browse_files",
    "plan_file_grants",
]
