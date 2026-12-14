"""Row and column scope for table permissions.

A table permission can say which rows and which columns an agent may use:

- ``rows``: ``all`` (every row), ``person`` (only rows of the person the agent works
  for) or ``filter`` (a fixed filter known at approval, such as ``region = EU``).
- ``columns``: the only columns the agent may use. Any column not listed is hidden,
  including columns added to the table later.

For ``person`` rows the database either already knows its users (setup ``A``: the
customer's own row rules apply) or it uses one shared login (setup ``B``: the approver
picks once how a row links to a person, either a column or a link table).

A grant without a data scope keeps today's behaviour: the whole table.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

# Refusal codes used by the request check (see row_scope.py) and by approval.
ON_BEHALF_OF_REQUIRED = "ON_BEHALF_OF_REQUIRED"
ON_BEHALF_OF_MISMATCH = "ON_BEHALF_OF_MISMATCH"
COLUMN_NOT_ALLOWED = "COLUMN_NOT_ALLOWED"
ROW_SCOPE_NOT_ENFORCED = "ROW_SCOPE_NOT_ENFORCED"
PRIVILEGED_CONNECTION = "PRIVILEGED_CONNECTION"
ROW_LINK_REQUIRED = "ROW_LINK_REQUIRED"
DATA_SCOPE_INVALID = "DATA_SCOPE_INVALID"
# Two permissions on one table give different columns on different rows (scope_merge).
SCOPES_CONFLICT = "SCOPES_CONFLICT"

# Postgres session setting that carries the person for setup B row rules.
PERSON_SETTING = "rac.person"

_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_MAX_COLUMNS = 256
_MAX_FILTER_VALUES = 64
_MAX_VALUE_LEN = 256


class RowScope(StrEnum):
    ALL = "all"
    PERSON = "person"
    FILTER = "filter"


def _ident(value: str, what: str) -> str:
    v = value.strip() if isinstance(value, str) else value
    if not isinstance(v, str) or not _IDENT_RE.match(v):
        msg = f"{what} must be a plain lowercase SQL name (letters, digits, underscore): {value!r}"
        raise ValueError(msg)
    return v


def _table_ident(value: str, what: str) -> str:
    parts = value.strip().split(".") if isinstance(value, str) else []
    if not 1 <= len(parts) <= 2:
        msg = f"{what} must be 'table' or 'schema.table': {value!r}"
        raise ValueError(msg)
    for p in parts:
        _ident(p, what)
        if p.startswith("pg_") or p == "information_schema":
            msg = f"{what} must not name a system schema or table: {value!r}"
            raise ValueError(msg)
    return ".".join(parts)


class RowLink(BaseModel):
    """How a row links to a person (setup B). Exactly one of *column* or *table*."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    column: str | None = None
    table: str | None = None
    table_row_column: str | None = None
    table_person_column: str | None = None
    row_key: str = "id"

    @model_validator(mode="after")
    def _check(self) -> RowLink:
        if (self.column is None) == (self.table is None):
            msg = "A row link names either a column or a link table, not both"
            raise ValueError(msg)
        if self.column is not None:
            _ident(self.column, "link column")
            if self.table_row_column or self.table_person_column:
                msg = "table_row_column and table_person_column only apply to a link table"
                raise ValueError(msg)
        else:
            _table_ident(self.table or "", "link table")
            if not self.table_row_column or not self.table_person_column:
                msg = "A link table needs table_row_column and table_person_column"
                raise ValueError(msg)
            _ident(self.table_row_column, "link table row column")
            _ident(self.table_person_column, "link table person column")
        _ident(self.row_key, "row key")
        return self

    def describe(self) -> str:
        if self.column:
            return f"{self.column} holds the person"
        return (
            f"{self.table} lists the person in {self.table_person_column} "
            f"for each {self.table_row_column}"
        )


class RowFilter(BaseModel):
    """A fixed filter known at approval time, such as ``region = EU``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    column: str
    op: Literal["=", "!=", "in"] = "="
    value: str | list[str]

    @field_validator("column")
    @classmethod
    def _col(cls, v: str) -> str:
        return _ident(v, "filter column")

    @model_validator(mode="after")
    def _check(self) -> RowFilter:
        values = self.value if isinstance(self.value, list) else [self.value]
        if self.op == "in" and not isinstance(self.value, list):
            msg = "Filter 'in' needs a list of values"
            raise ValueError(msg)
        if self.op != "in" and isinstance(self.value, list):
            msg = f"Filter '{self.op}' needs a single value"
            raise ValueError(msg)
        if not values or len(values) > _MAX_FILTER_VALUES:
            msg = f"A filter needs 1 to {_MAX_FILTER_VALUES} values"
            raise ValueError(msg)
        for v in values:
            if not isinstance(v, str) or not v or len(v) > _MAX_VALUE_LEN:
                msg = "Filter values must be non-empty text of at most 256 characters"
                raise ValueError(msg)
            if any(ord(ch) < 32 or ch == "\\" for ch in v):
                msg = "Filter values must not contain control characters or backslashes"
                raise ValueError(msg)
        return self

    def values(self) -> list[str]:
        return list(self.value) if isinstance(self.value, list) else [self.value]

    def describe(self) -> str:
        if self.op == "in":
            return f"{self.column} is one of {', '.join(self.values())}"
        return f"{self.column} {self.op} {self.value}"


class DataScope(BaseModel):
    """Row and column scope of one table permission."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rows: RowScope = RowScope.ALL
    setup: Literal["A", "B"] = "B"
    link: RowLink | None = None
    filter: RowFilter | None = None
    columns: list[str] | None = None
    # "All columns" must be chosen on purpose; an empty list is never read as "all".
    all_columns: bool = False

    @field_validator("columns")
    @classmethod
    def _cols(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        if not v:
            msg = "List at least one column, or leave columns unset for the whole table"
            raise ValueError(msg)
        if len(v) > _MAX_COLUMNS:
            msg = f"At most {_MAX_COLUMNS} columns"
            raise ValueError(msg)
        out = sorted({_ident(c, "column") for c in v})
        return out

    @model_validator(mode="after")
    def _check(self) -> DataScope:
        if self.columns is None and not self.all_columns:
            msg = "List the columns this permission may use, or choose all columns on purpose"
            raise ValueError(msg)
        if self.columns is not None and self.all_columns:
            msg = "Choose either listed columns or all columns, not both"
            raise ValueError(msg)
        if self.rows == RowScope.FILTER and self.filter is None:
            msg = "A fixed-filter row scope needs a filter"
            raise ValueError(msg)
        if self.rows != RowScope.FILTER and self.filter is not None:
            msg = "A filter only applies to the fixed-filter row scope"
            raise ValueError(msg)
        if self.rows != RowScope.PERSON and self.link is not None:
            msg = "A row link only applies to the 'same as the person' row scope"
            raise ValueError(msg)
        if self.rows == RowScope.PERSON and self.setup == "A" and self.link is not None:
            msg = "Setup A uses the database's own user rules; do not pick a row link"
            raise ValueError(msg)
        return self

    # -- helpers --------------------------------------------------------------------

    @property
    def needs_person(self) -> bool:
        return self.rows == RowScope.PERSON

    def missing_link(self) -> bool:
        """True when setup B person scope has no link yet (cannot be approved)."""
        return self.rows == RowScope.PERSON and self.setup == "B" and self.link is None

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
        if self.rows == RowScope.ALL:
            rows = "all rows"
        elif self.rows == RowScope.FILTER:
            assert self.filter is not None
            rows = f"only rows where {self.filter.describe()}"
        elif self.setup == "A":
            rows = "only rows of the person it works for (the database's own user rules)"
        elif self.link is None:
            rows = "only rows of the person it works for (link not chosen yet)"
        else:
            rows = f"only rows of the person it works for ({self.link.describe()})"
        if self.columns is None:
            cols = "all columns (chosen on purpose)"
        else:
            cols = f"columns: {', '.join(self.columns)} (every other column stays hidden)"
        return f"{rows}, {cols}"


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


def describe_permission(subject: str, action: str, resource: str, scope: DataScope | None) -> str:
    """One plain sentence, e.g. 'agent:upsell may read table/revenue, only rows of ...'."""
    verb = {"read": "read", "write": "read and write", "delete": "delete in"}.get(action, action)
    base = f"{subject} may {verb} {resource}"
    if scope is None:
        return f"{base}, whole table (all rows, all columns; made before row and column scope, needs review)"
    return f"{base}, {scope.describe()}"


__all__ = [
    "COLUMN_NOT_ALLOWED",
    "DATA_SCOPE_INVALID",
    "ON_BEHALF_OF_MISMATCH",
    "ON_BEHALF_OF_REQUIRED",
    "PERSON_SETTING",
    "PRIVILEGED_CONNECTION",
    "ROW_LINK_REQUIRED",
    "ROW_SCOPE_NOT_ENFORCED",
    "SCOPES_CONFLICT",
    "DataScope",
    "RowFilter",
    "RowLink",
    "RowScope",
    "coerce_data_scope",
    "describe_permission",
]
