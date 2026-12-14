"""How several row/column scopes on one table combine into one exact scope.

An agent can hold more than one grant on the same table and action. The database can
enforce their union only when it is a plain rectangle: one set of rows and one set of
columns. Postgres column privileges apply to every row the row rules let through, so
grant A (all rows, column ``id``) plus grant B (EU rows, columns ``id, ssn``) would
compile to ``ssn`` on every row, which neither grant allowed.

The rule used everywhere (approval, the runtime check, the compiler):

1. Drop every scope that another scope contains (rows and columns both).
2. What remains is exact when all remaining scopes share the same rows (columns add
   up) or all share the same columns (rows add up).

Anything else is refused at approval time.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass

from .data_scope import DataScope, RowScope

_ALL_ROWS = "all"


def rows_key(scope: DataScope | None) -> str:
    """Canonical text for the rows a scope covers; ``"all"`` for every row."""
    if scope is None or scope.rows == RowScope.ALL:
        return _ALL_ROWS
    data = scope.model_dump(mode="json", include={"rows", "setup", "link", "filter"})
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _cols(scope: DataScope | None) -> frozenset[str] | None:
    """Listed columns, or None for every column."""
    if scope is None or scope.columns is None:
        return None
    return frozenset(scope.columns)


def _rows_contain(outer: str, inner: str) -> bool:
    return outer == _ALL_ROWS or outer == inner


def _cols_contain(outer: frozenset[str] | None, inner: frozenset[str] | None) -> bool:
    if outer is None:
        return True
    return inner is not None and inner <= outer


@dataclass(frozen=True)
class MergedScope:
    """The combined scope of several grants on one table and action."""

    exact: bool
    rows: tuple[str, ...]  # sorted rows keys; ("all",) means every row
    columns: frozenset[str] | None  # None means every column
    scopes: tuple[DataScope | None, ...]  # the scopes left after dropping contained ones
    reason: str | None = None

    @property
    def all_rows(self) -> bool:
        return self.rows == (_ALL_ROWS,)

    @property
    def needs_person(self) -> bool:
        """True when every remaining scope limits rows to the person."""
        return bool(self.scopes) and all(s is not None and s.needs_person for s in self.scopes)

    def allows_column(self, column: str) -> bool:
        return self.columns is None or column.lower() in self.columns


def merge_scopes(scopes: Iterable[DataScope | None]) -> MergedScope:
    """Combine *scopes* (None = the whole table) into one scope, or explain why not."""
    seen: set[str] = set()
    items: list[DataScope | None] = []
    for s in scopes:
        key = s.to_json() if s is not None else ""
        if key not in seen:
            seen.add(key)
            items.append(s)
    if not items:
        return MergedScope(exact=True, rows=(), columns=frozenset(), scopes=())
    keyed = [(rows_key(s), _cols(s), s) for s in items]
    kept: list[tuple[str, frozenset[str] | None, DataScope | None]] = []
    for i, (r, c, s) in enumerate(keyed):
        dominated = False
        for j, (r2, c2, _) in enumerate(keyed):
            if i == j or not (_rows_contain(r2, r) and _cols_contain(c2, c)):
                continue
            # Equal scopes contain each other: keep the first one only.
            if (r2, c2) != (r, c) or j < i:
                dominated = True
                break
        if not dominated:
            kept.append((r, c, s))
    rows = tuple(sorted({r for r, _, _ in kept}))
    col_sets = [c for _, c, _ in kept]
    columns: frozenset[str] | None
    if any(c is None for c in col_sets):
        columns = None
    else:
        columns = frozenset().union(*col_sets)  # type: ignore[arg-type]
    same_rows = len(rows) == 1
    same_cols = len({c for c in col_sets}) == 1
    exact = same_rows or same_cols
    reason = None
    if not exact:
        reason = (
            "These permissions give different columns on different rows. The database "
            "applies column rights to every row it shows, so together they would expose "
            "the wider columns on all of the rows. Give them the same rows or the same "
            "columns, or use a separate agent for the second one."
        )
    return MergedScope(
        exact=exact,
        rows=rows,
        columns=columns,
        scopes=tuple(s for _, _, s in kept),
        reason=reason,
    )


def rows_digest(scopes: Iterable[DataScope | None]) -> str:
    """Digest of the combined rows of *scopes*; changes whenever the row rule must."""
    keys = sorted({rows_key(s) for s in scopes})
    if _ALL_ROWS in keys:
        keys = [_ALL_ROWS]
    return hashlib.sha256("\n".join(keys).encode("utf-8")).hexdigest()[:16]


def agent_digest(agent_id: str) -> str:
    from .grants import _normalize_subject

    norm = _normalize_subject(agent_id).strip().lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:8]


def table_rule_name(agent_id: str, command: str, scopes: Iterable[DataScope | None]) -> str:
    """Name of the compiled restrictive row rule for one agent, table command and row set.

    The compiler and ``ScopedSession`` both derive it, so a rule compiled from an older
    set of grants has a different name and the session refuses until it is recompiled.
    """
    return f"rac_{agent_digest(agent_id)}_{command.lower()}_{rows_digest(scopes)}"


def table_base_rule_name(agent_id: str, command: str) -> str:
    """Name of the permissive companion rule (``USING (true)``) for one agent and command."""
    return f"rac_{agent_digest(agent_id)}_{command.lower()}_base"


__all__ = [
    "MergedScope",
    "agent_digest",
    "merge_scopes",
    "rows_digest",
    "rows_key",
    "table_base_rule_name",
    "table_rule_name",
]


def canonical_table(name: str, schema: str = "public") -> str:
    """``schema.table`` for a table resource name; ``orders`` and ``public.orders`` match.

    Unqualified names take *schema* (the database default, ``public``). Names are
    compared as Postgres folds unquoted identifiers: in lower case.
    """
    n = name.strip().removeprefix("table/").strip().lower()
    return n if "." in n else f"{schema.lower()}.{n}"


def table_names(name: str, schema: str = "public") -> list[str]:
    """Every resource spelling of one table: ``schema.table`` and, in *schema*, ``table``."""
    full = canonical_table(name, schema)
    sch, _, rel = full.rpartition(".")
    out = [full]
    if sch == schema.lower():
        out.append(rel)
    return out
