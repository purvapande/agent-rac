"""One canonical ``code/`` resource name for a filesystem path.

A file gets the same resource name whether or not it exists yet, so one folder grant
covers reading existing files and creating new ones:

1. Resolve the path (``~`` expanded, relative paths taken from the current directory,
   symlinks followed, ``..`` removed). ``os.path.realpath`` does this for paths that do
   not exist yet too.
2. If the result is inside the workspace root, name it relative to the root:
   ``code/src/app.py``.
3. Otherwise name it under a separate ``@abs/`` namespace: ``code/@abs/etc/passwd``.
   A grant on the workspace folder ``tmp/`` (``code/tmp/*``) therefore never covers the
   system folder ``/tmp``.

The workspace root is ``AGENT_RAC_WORKSPACE_ROOT`` when set, else the current directory
as it was when this module was first imported. An agent that later calls ``chdir``
does not move the root.
Set it to the agent's project folder for the guard, the MCP proxy and onboarding alike,
so the names they produce agree. Onboarding grants are written in this same form.
"""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path

ENV_WORKSPACE_ROOT = "AGENT_RAC_WORKSPACE_ROOT"
OUTSIDE_PREFIX = "@abs/"

_START_DIR: str | None = os.getcwd()


def _start_dir() -> str:
    global _START_DIR
    if _START_DIR is None:
        _START_DIR = os.getcwd()
    return _START_DIR


def reset_start_dir() -> None:
    """Capture the current directory again (for tests and long-lived tools)."""
    global _START_DIR
    _START_DIR = os.getcwd()


def workspace_root() -> str:
    """The resolved workspace root.

    ``AGENT_RAC_WORKSPACE_ROOT`` when set, else the current directory captured when this
    module was first imported (not the current directory at check time).
    """
    raw = (os.getenv(ENV_WORKSPACE_ROOT) or "").strip()
    base = os.path.expanduser(raw) if raw else _start_dir()
    return os.path.realpath(base).replace("\\", "/")


def canonical_code_path(path: str | os.PathLike[str], *, root: str | Path | None = None) -> str:
    """Return the canonical path part of a ``code/`` resource (no ``code/`` prefix).

    Raises ``ValueError`` for an empty path or one that names the filesystem root.
    """
    raw = os.fspath(path).strip().replace("\\", "/")
    if not raw:
        msg = "Empty path"
        raise ValueError(msg)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        msg = f"Control character (such as NUL) in path: {raw!r}"
        raise ValueError(msg)
    if raw.startswith("~"):
        raw = os.path.expanduser(raw).replace("\\", "/")
    try:
        resolved = os.path.realpath(raw).replace("\\", "/")
    except (OSError, ValueError):
        resolved = posixpath.normpath(posixpath.join(os.getcwd().replace("\\", "/"), raw))
    # Relative paths are taken from the current directory, as the file call itself would.
    base = (
        os.path.realpath(os.fspath(root)).replace("\\", "/")
        if root is not None
        else workspace_root()
    )
    base = base.rstrip("/") or "/"
    if base != "/" and (resolved == base or resolved.startswith(base + "/")):
        rel = resolved[len(base) :].lstrip("/")
        if not rel:
            msg = f"Path names the workspace root itself: {path!r}"
            raise ValueError(msg)
        return rel
    out = resolved.lstrip("/")
    # Windows drive letters ("C:/x") stay as given after the slash conversion.
    if not out or out == ".":
        msg = f"Invalid normalized path: {path!r}"
        raise ValueError(msg)
    return OUTSIDE_PREFIX + out


def requested_code_resource(path: str | os.PathLike[str]) -> str:
    """The ``code/`` resource a tool call asks for.

    A search pattern (``src/**/*.py``) asks for the folder it searches (``src/*``).
    """
    raw = os.fspath(path)
    if os.name == "posix" and "\\" in raw and ".." in re.split(r"[/\\]", raw):
        # Here a backslash is part of a name for the tool but a separator for this check,
        # so ``..`` would lead the two to different files.
        msg = f"Backslash together with '..' in path: {raw!r}"
        raise ValueError(msg)
    segments = canonical_code_path(path).split("/")
    for i, segment in enumerate(segments):
        if "*" in segment:
            segments[i:] = ["*"]
            break
    return "code/" + "/".join(segments)


def absolute_code_path(resource: str) -> str:
    """Absolute path of a ``code/`` resource, inside or outside the workspace."""
    rest = resource.removeprefix("code/")
    if rest.startswith(OUTSIDE_PREFIX):
        return "/" + rest.removeprefix(OUTSIDE_PREFIX)
    return f"{workspace_root().rstrip('/')}/{rest}"


def code_request_reaches(requested: str, target: str) -> bool:
    """True if a request for a folder or a pattern also covers the file *target*."""
    if not (requested.startswith("code/") and target.startswith("code/")) or requested == target:
        return False
    path = absolute_code_path(requested)
    # Wildcards (``*``, ``?``, ``[a]``, ``{a,b}``, ``@(a|b)``): the fixed part before them.
    fixed = re.split(r"[*?\[{]|[!+@]\(", path, maxsplit=1)[0]
    reach = path.rstrip("/") + "/" if fixed == path else fixed.rsplit("/", 1)[0] + "/"
    return absolute_code_path(target).casefold().startswith(reach.casefold())


__all__ = [
    "ENV_WORKSPACE_ROOT",
    "OUTSIDE_PREFIX",
    "absolute_code_path",
    "canonical_code_path",
    "code_request_reaches",
    "requested_code_resource",
    "reset_start_dir",
    "workspace_root",
]
