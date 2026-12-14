"""Column scope for table permissions.

A table permission can list the only columns an agent may use. Any column not listed is
hidden, including columns added to the table later. "All columns" is chosen on purpose.

A grant without a data scope keeps today's behaviour: the whole table.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

# Refusal codes used by the request check (see column_scope.py) and by approval.
COLUMN_NOT_ALLOWED = "COLUMN_NOT_ALLOWED"
PRIVILEGED_CONNECTION = "PRIVILEGED_CONNECTION"
DATA_SCOPE_INVALID = "DATA_SCOPE_INVALID"

_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_MAX_COLUMNS = 256


def _ident(value: str, what: str) -> str:
    v = value.strip() if isinstance(value, str) else value
    if not isinstance(v, str) or not _IDENT_RE.match(v):
        msg = f"{what} must be a plain lowercase SQL name (letters, digits, underscore): {value!r}"
        raise ValueError(msg)
    return v


class DataScope(BaseModel):
    """Column scope of one table permission."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    columns: list[str] | None = None
    # "All columns" must be chosen on purpose; an empty list is never read as "all".
    all_columns: bool = False

    @field_validator("columns")
    @classmethod
    def _cols(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        if not v:
            msg = "List at least one column, or choose all columns on purpose"
            raise ValueError(msg)
        if len(v) > _MAX_COLUMNS:
            msg = f"At most {_MAX_COLUMNS} columns"
            raise ValueError(msg)
        return sorted({_ident(c, "column") for c in v})

    @model_validator(mode="after")
    def _check(self) -> DataScope:
        if self.columns is None and not self.all_columns:
            msg = "List the columns this permission may use, or choose all columns on purpose"
            raise ValueError(msg)
        if self.columns is not None and self.all_columns:
            msg = "Choose either listed columns or all columns, not both"
            raise ValueError(msg)
        return self

    def to_json(self) -> str:
        """Canonical JSON (sorted keys, no spaces); used for storage and signatures."""
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()[:12]

    @classmethod
    def from_json(cls, raw: str) -> DataScope:
        return cls.model_validate(json.loads(raw))

    def allows_column(self, column: str) -> bool:
        return self.columns is None or column.lower() in self.columns

    def describe(self) -> str:
        """Plain words for the approval screen."""
        if self.columns is None:
            return "all columns (chosen on purpose)"
        return f"columns {', '.join(self.columns)} (every other column stays hidden)"


def coerce_data_scope(value: DataScope | dict[str, Any] | str | None) -> DataScope | None:
    """Accept a DataScope, a dict or a JSON string; ``None`` means no scope (whole table)."""
    if value is None or isinstance(value, DataScope):
        return value
    if isinstance(value, str):
        return DataScope.from_json(value)
    if isinstance(value, dict):
        return DataScope.model_validate(value)
    msg = f"Unsupported data scope value: {type(value).__name__}"
    raise TypeError(msg)


def merge_columns(scopes: list[DataScope | None]) -> DataScope | None:
    """The columns several grants on one table allow together (their union).

    ``None`` (a whole-table grant) or an all-columns scope allows every column.
    """
    cols: set[str] = set()
    for s in scopes:
        if s is None:
            return None
        if s.all_columns:
            return DataScope(all_columns=True)
        cols.update(s.columns or [])
    return DataScope(columns=sorted(cols)) if cols else None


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


def describe_permission(subject: str, action: str, resource: str, scope: DataScope | None) -> str:
    """One plain sentence, e.g. 'agent:upsell may read table/revenue, columns id, total ...'."""
    verb = {"read": "read", "write": "read and write", "delete": "delete in"}.get(action, action)
    base = f"{subject} may {verb} {resource}"
    if scope is None:
        return f"{base}, whole table (all columns; made before column scope, needs review)"
    return f"{base}, {scope.describe()}"


__all__ = [
    "COLUMN_NOT_ALLOWED",
    "DATA_SCOPE_INVALID",
    "PRIVILEGED_CONNECTION",
    "DataScope",
    "canonical_table",
    "coerce_data_scope",
    "describe_permission",
    "merge_columns",
    "table_names",
]
