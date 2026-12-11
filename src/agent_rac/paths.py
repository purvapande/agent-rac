"""One canonical ``code/`` resource name for a filesystem path.

A file gets the same resource name whether or not it exists yet, so one folder grant
covers reading existing files and creating new ones:

1. Resolve the path (``~`` expanded, relative paths taken from the current directory,
   symlinks followed, ``..`` removed). ``os.path.realpath`` does this for paths that do
   not exist yet too.
2. If the result is inside the workspace root, name it relative to the root:
   ``code/src/app.py``.
3. Otherwise name it by its absolute path without the leading slash: ``code/etc/passwd``.

The workspace root is ``AGENT_RAC_WORKSPACE_ROOT`` when set, else the current directory.
Set it to the agent's project folder for the guard, the MCP proxy and onboarding alike,
so the names they produce agree. Onboarding grants are written in this same form.
"""

from __future__ import annotations

import os
import posixpath
from pathlib import Path

ENV_WORKSPACE_ROOT = "AGENT_RAC_WORKSPACE_ROOT"


def workspace_root() -> str:
    """The resolved workspace root (``AGENT_RAC_WORKSPACE_ROOT`` or the current directory)."""
    raw = (os.getenv(ENV_WORKSPACE_ROOT) or "").strip()
    base = os.path.expanduser(raw) if raw else os.getcwd()
    return os.path.realpath(base).replace("\\", "/")


def canonical_code_path(path: str | os.PathLike[str], *, root: str | Path | None = None) -> str:
    """Return the canonical path part of a ``code/`` resource (no ``code/`` prefix).

    Raises ``ValueError`` for an empty path or one that names the filesystem root.
    """
    raw = os.fspath(path).strip().replace("\\", "/")
    if not raw:
        msg = "Empty path"
        raise ValueError(msg)
    if raw.startswith("~"):
        raw = os.path.expanduser(raw).replace("\\", "/")
    try:
        resolved = os.path.realpath(raw).replace("\\", "/")
    except (OSError, ValueError):
        resolved = posixpath.normpath(posixpath.join(os.getcwd().replace("\\", "/"), raw))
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
    return out


__all__ = ["ENV_WORKSPACE_ROOT", "canonical_code_path", "workspace_root"]
