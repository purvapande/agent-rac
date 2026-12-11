"""Row and column scope on table permissions.

A permission on ``table/<name>`` can say *whose* rows and *which* columns an agent may see:

- **Rows**
  - ``all``: every row (for example a company-wide analytics agent).
  - ``person``: the same rows as the person the agent works for. Nobody types a value at
    approval; the person comes from the verified login of whoever started the agent.
    How a row links to a person depends on the database:

    - ``database_users`` (setup A): the database already knows its users (for example
      Supabase, or per-user row rules). The customer's own rules apply.
    - ``column`` (setup B): a column on the table names the person (``account_owner``).
    - ``link_table`` (setup B): a link table lists who works on which row
      (``account_team(account_id, member)``).
  - ``filter``: a fixed filter known at approval time (``region = EU``).
- **Columns**: only the columns listed. Every other column stays hidden, including
  columns added to the table later. ``["*"]`` means all columns and must be chosen
  explicitly.

What the agent can see is always what the permission allows AND what the person can see.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Postgres session setting that carries the verified person for the current request.
SESSION_SETTING = "rac.on_behalf_of"
POLICY_PREFIX = "rac_"
ALL_COLUMNS = "*"
MAX_COLUMNS = 200
MAX_FILTER_VALUES = 50
MAX_FILTER_VALUE_LENGTH = 200

# Refusal codes written to the decision log.
ON_BEHALF_OF_REQUIRED = "ON_BEHALF_OF_REQUIRED"
ON_BEHALF_OF_MISMATCH = "ON_BEHALF_OF_MISMATCH"
COLUMN_NOT_ALLOWED = "COLUMN_NOT_ALLOWED"
ROW_SCOPE_NOT_ENFORCED = "ROW_SCOPE_NOT_ENFORCED"
PRIVILEGED_CONNECTION = "PRIVILEGED_CONNECTION"
LOGIN_NOT_VERIFIED = "LOGIN_NOT_VERIFIED"
ROW_LINK_NOT_CHOSEN = "ROW_LINK_NOT_CHOSEN"

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$")

RowsKind = Literal["all", "person", "filter"]
PersonSource = Literal["database_users", "column", "link_table"]


class RowScopeError(ValueError):
    """Raised when a row or column scope is malformed or incomplete."""


def _ident(name: str | None, what: str) -> str:
    if not isinstance(name, str) or not _IDENT_RE.fullmatch(name.strip()):
        msg = f"{what} must be a plain column name (letters, digits, underscore): {name!r}"
        raise RowScopeError(msg)
    return name.strip().lower()


class RowScope(BaseModel):
    """Row and column scope of one table permission."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rows: RowsKind = "all"
    person_source: PersonSource | None = None
    person_column: str | None = None
    link_table: str | None = None
    link_row_column: str | None = None
    link_person_column: str | None = None
    row_key_column: str | None = None
    filter_column: str | None = None
    filter_values: list[str] = Field(default_factory=list)
    columns: list[str]

    @model_validator(mode="before")
    @classmethod
    def _normalize(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)
        cols = d.get("columns")
        if isinstance(cols, str):
            cols = [c for c in (p.strip() for p in cols.split(",")) if c]
        if cols is None or not isinstance(cols, list) or not cols:
            msg = (
                "columns must be listed: name each column the agent may see, or choose "
                "'*' (all columns) explicitly. Columns not listed stay hidden."
            )
            raise RowScopeError(msg)
        if len(cols) > MAX_COLUMNS:
            msg = f"too many columns (max {MAX_COLUMNS})"
            raise RowScopeError(msg)
        if ALL_COLUMNS in cols:
            if len(cols) != 1:
                msg = "'*' (all columns) cannot be combined with named columns"
                raise RowScopeError(msg)
            d["columns"] = [ALL_COLUMNS]
        else:
            d["columns"] = sorted({_ident(c, "column") for c in cols})
        vals = d.get("filter_values")
        if isinstance(vals, str):
            d["filter_values"] = [vals]
        return d

    @model_validator(mode="after")
    def _check(self) -> RowScope:
        def none_of(*names: str) -> None:
            for n in names:
                if getattr(self, n) not in (None, []):
                    msg = f"{n} does not apply to rows={self.rows!r}"
                    raise RowScopeError(msg)

        link_fields = ("link_table", "link_row_column", "link_person_column", "row_key_column")
        if self.rows == "all":
            none_of(
                "person_source", "person_column", *link_fields, "filter_column", "filter_values"
            )
        elif self.rows == "filter":
            none_of("person_source", "person_column", *link_fields)
            _ident(self.filter_column, "filter_column")
            if not self.filter_values:
                msg = "a fixed filter needs at least one value"
                raise RowScopeError(msg)
            if len(self.filter_values) > MAX_FILTER_VALUES:
                msg = f"too many filter values (max {MAX_FILTER_VALUES})"
                raise RowScopeError(msg)
            for v in self.filter_values:
                if (
                    not isinstance(v, str)
                    or len(v) > MAX_FILTER_VALUE_LENGTH
                    or any(ord(ch) < 32 for ch in v)
                ):
                    msg = "filter values must be short single-line text"
                    raise RowScopeError(msg)
        else:  # person
            none_of("filter_column", "filter_values")
            if self.person_source is None:
                # Allowed on a proposal; approval is refused until a person picks the link.
                none_of("person_column", *link_fields)
            elif self.person_source == "database_users":
                none_of("person_column", *link_fields)
            elif self.person_source == "column":
                none_of(*link_fields)
                _ident(self.person_column, "person_column")
            else:
                none_of("person_column")
                if not isinstance(self.link_table, str) or not _TABLE_RE.fullmatch(
                    self.link_table.strip()
                ):
                    msg = f"link_table must be a plain table name: {self.link_table!r}"
                    raise RowScopeError(msg)
                for n in ("link_row_column", "link_person_column", "row_key_column"):
                    _ident(getattr(self, n), n)
        return self

    # ── normalized accessors ──────────────────────────────────────────────

    @property
    def requires_person(self) -> bool:
        return self.rows == "person"

    @property
    def complete(self) -> bool:
        """False while a person-scoped permission has no link chosen (cannot be approved)."""
        return not (self.rows == "person" and self.person_source is None)

    @property
    def all_columns(self) -> bool:
        return self.columns == [ALL_COLUMNS]

    def canonical(self) -> dict[str, Any]:
        """A stable dict with lower-cased identifiers (used for storage and signing)."""
        out: dict[str, Any] = {"rows": self.rows, "columns": list(self.columns)}
        if self.rows == "person":
            if self.person_source is not None:
                out["person_source"] = self.person_source
            if self.person_source == "column":
                out["person_column"] = (self.person_column or "").strip().lower()
            elif self.person_source == "link_table":
                out["link_table"] = (self.link_table or "").strip().lower()
                out["link_row_column"] = (self.link_row_column or "").strip().lower()
                out["link_person_column"] = (self.link_person_column or "").strip().lower()
                out["row_key_column"] = (self.row_key_column or "").strip().lower()
        elif self.rows == "filter":
            out["filter_column"] = (self.filter_column or "").strip().lower()
            out["filter_values"] = sorted(set(self.filter_values))
        return out

    def to_json(self) -> str:
        return json.dumps(self.canonical(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, raw: str) -> RowScope:
        try:
            data = json.loads(raw)
        except (TypeError, ValueError) as exc:
            msg = f"invalid row scope: {exc}"
            raise RowScopeError(msg) from exc
        if not isinstance(data, dict):
            msg = "invalid row scope: expected an object"
            raise RowScopeError(msg)
        return cls.model_validate(data)

    def digest(self) -> str:
        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()[:12]

    def allows_column(self, column: str) -> bool:
        return self.all_columns or column.strip().lower() in self.columns

    # ── plain words ───────────────────────────────────────────────────────

    def rows_in_words(self) -> str:
        if self.rows == "all":
            return "all rows"
        if self.rows == "filter":
            vals = ", ".join(sorted(set(self.filter_values)))
            return f"only rows where {self.canonical()['filter_column']} is {vals}"
        if self.person_source is None:
            return "only rows of the person it works for (link to a person not chosen yet)"
        if self.person_source == "database_users":
            return "only the rows the person it works for can see (the database's own rules)"
        if self.person_source == "column":
            return (
                "only rows of the person it works for "
                f"(matched on {self.canonical()['person_column']})"
            )
        c = self.canonical()
        return (
            "only rows of the person it works for "
            f"(linked through {c['link_table']}.{c['link_person_column']})"
        )

    def columns_in_words(self) -> str:
        if self.all_columns:
            return "all columns"
        return "columns: " + ", ".join(self.columns) + " (every other column stays hidden)"

    def describe(self, action: str, resource: str) -> str:
        table = resource.split("/", 1)[1] if resource.startswith("table/") else resource
        verb = {"read": "read", "write": "read and write", "delete": "read, write and delete"}.get(
            action, action
        )
        return f"may {verb} {table}, {self.rows_in_words()}, {self.columns_in_words()}"


def parse_row_scope(raw: RowScope | dict[str, Any] | str | None) -> RowScope | None:
    """Coerce API input (model, dict or JSON text) into a ``RowScope`` (``None`` stays ``None``)."""
    if raw is None or raw == "" or raw == {}:
        return None
    if isinstance(raw, RowScope):
        return raw
    if isinstance(raw, str):
        return RowScope.from_json(raw)
    if isinstance(raw, dict):
        try:
            return RowScope.model_validate(raw)
        except RowScopeError:
            raise
        except ValueError as exc:  # pydantic ValidationError
            raise RowScopeError(_first_error(exc)) from exc
    msg = f"invalid row scope: {type(raw).__name__}"
    raise RowScopeError(msg)


def _first_error(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        try:
            first = errors()[0]
            return str(first.get("msg") or exc)
        except Exception:  # noqa: BLE001
            return str(exc)
    return str(exc)


class EffectiveScope(BaseModel):
    """The combined scope of every grant that allowed one request."""

    restricted: bool = False
    all_rows: bool = True
    requires_person: bool = False
    columns: list[str] | None = None  # None = every column
    scopes: list[dict[str, Any]] = Field(default_factory=list)
    digests: list[str] = Field(default_factory=list)

    def allows_column(self, column: str) -> bool:
        return self.columns is None or column.strip().lower() in self.columns


def combine_scopes(scopes: Iterable[RowScope | None]) -> EffectiveScope:
    """Combine the scopes of the grants that matched one request.

    Grants add up (Postgres permissive policies are OR-ed the same way): one unscoped
    grant (made before row scope existed) or one ``all`` rows grant gives every row; the
    visible columns are the union. A person is required only when every matching grant is
    limited to the person the agent works for.
    """
    items = list(scopes)
    if not items or any(s is None for s in items):
        return EffectiveScope()
    real = [s for s in items if s is not None]
    cols: set[str] | None = set()
    for s in real:
        if s.all_columns:
            cols = None
            break
        assert cols is not None
        cols.update(s.columns)
    return EffectiveScope(
        restricted=True,
        all_rows=any(s.rows == "all" for s in real),
        requires_person=all(s.rows == "person" for s in real),
        columns=None if cols is None else sorted(cols),
        scopes=[s.canonical() for s in real],
        digests=sorted({s.digest() for s in real}),
    )


def policy_name(grant_id: str, scope: RowScope) -> str:
    """Name of the Postgres row rule for one grant; changes whenever the scope changes."""
    gid = re.sub(r"[^a-z0-9]", "", grant_id.lower())[:16]
    return f"{POLICY_PREFIX}{gid}_{scope.digest()}"


def quote_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def row_predicate_sql(scope: RowScope, *, table_ref: str) -> str:
    """The ``USING`` expression of the Postgres row rule for *scope*.

    *table_ref* is the quoted name of the protected table (used to correlate a link table).
    """
    person = f"current_setting({quote_literal(SESSION_SETTING)}, true)"
    c = scope.canonical()
    if scope.rows == "all":
        return "true"
    if scope.rows == "filter":
        col = f'"{c["filter_column"]}"'
        vals = ", ".join(quote_literal(v) for v in c["filter_values"])
        return f"{col}::text IN ({vals})"
    if scope.person_source == "database_users":
        # The customer's own per-user rules decide; this rule only admits the agent's role.
        return "true"
    if scope.person_source == "column":
        return f'"{c["person_column"]}"::text = {person}'
    link = ".".join(f'"{p}"' for p in c["link_table"].split("."))
    return (
        f"EXISTS (SELECT 1 FROM {link} rac_link WHERE "
        f'rac_link."{c["link_row_column"]}" = {table_ref}."{c["row_key_column"]}" '
        f'AND rac_link."{c["link_person_column"]}"::text = {person})'
    )


__all__ = [
    "ALL_COLUMNS",
    "COLUMN_NOT_ALLOWED",
    "LOGIN_NOT_VERIFIED",
    "ON_BEHALF_OF_MISMATCH",
    "ON_BEHALF_OF_REQUIRED",
    "POLICY_PREFIX",
    "PRIVILEGED_CONNECTION",
    "ROW_LINK_NOT_CHOSEN",
    "ROW_SCOPE_NOT_ENFORCED",
    "SESSION_SETTING",
    "EffectiveScope",
    "RowScope",
    "RowScopeError",
    "combine_scopes",
    "parse_row_scope",
    "policy_name",
    "row_predicate_sql",
]
