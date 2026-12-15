"""Static database table & column discovery from codebases (zero credentials).

Extracts ``table -> columns`` from:
- SQL DDL / migration files (``*.sql`` — Postgres/Supabase via ``pglast`` with regex fallback)
- Prisma schema files (``*.prisma``)
- Python ORM models (SQLAlchemy, SQLModel, Django via stdlib ``ast``)
- Optional ``rac-schema.json`` manifest (for custom schemas or host-skill output)

Nothing is executed or imported. Sensitive columns (credentials, financial/gov IDs, PII)
are flagged so the UI can exclude them by default when scoping ``table/<name>`` grants.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from .onboarding import _IGNORED_DIRS

__all__ = [
    "ColumnInfo",
    "SchemaDiscoveryResult",
    "TableSchema",
    "classify_column_sensitivity",
    "discover_schema_from_files",
    "discover_schema_in_dirs",
    "is_schema_candidate_path",
]

_MAX_FILE_BYTES = 512 * 1024
_MAX_FILES_PER_SCAN = 500
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

_SECRET_COL_RE = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|secret|api_?key|access_?token|refresh_?token|"
    r"auth_?token|private_?key|token_?hash|password_?hash|salt|client_?secret|jwt)(?:$|_)",
    re.IGNORECASE,
)
_FIN_COL_RE = re.compile(
    r"(?:^|_)(?:ssn|social_?security|credit_?card|card_?number|cvv|cvc|iban|"
    r"bank_?account|routing_?number|tax_?id|pan|national_?id|passport)(?:$|_)",
    re.IGNORECASE,
)
_PII_COL_RE = re.compile(
    r"(?:^|_)(?:email|e_?mail|phone|phone_?number|mobile|dob|date_?of_?birth|"
    r"birth_?date|street_?address|home_?address|ip_?address)(?:$|_)",
    re.IGNORECASE,
)


class ColumnInfo(BaseModel):
    name: str
    data_type: str = ""
    sensitive: bool = False
    sensitivity_reason: str = ""


class TableSchema(BaseModel):
    name: str
    schema_name: str = "public"
    columns: list[ColumnInfo] = Field(default_factory=list)
    source_file: str = ""
    source_kind: Literal["sql", "prisma", "python_orm", "manifest"] = "sql"


class SchemaDiscoveryResult(BaseModel):
    tables: list[TableSchema] = Field(default_factory=list)
    files_scanned: int = 0
    warnings: list[str] = Field(default_factory=list)


def classify_column_sensitivity(col_name: str) -> tuple[bool, str]:
    """Return ``(is_sensitive, reason)`` for a column name."""
    if _SECRET_COL_RE.search(col_name):
        return True, "secret/credential"
    if _FIN_COL_RE.search(col_name):
        return True, "financial/gov-id"
    if _PII_COL_RE.search(col_name):
        return True, "PII"
    return False, ""


def _make_col(name: str, data_type: str = "") -> ColumnInfo | None:
    cleaned = name.strip().strip('"`[]')
    if not cleaned or not _IDENT_RE.fullmatch(cleaned):
        return None
    sens, reason = classify_column_sensitivity(cleaned)
    return ColumnInfo(
        name=cleaned,
        data_type=data_type.strip()[:64],
        sensitive=sens,
        sensitivity_reason=reason,
    )


def _clean_table_name(raw: str) -> tuple[str, str]:
    """Split optional ``schema.table`` and strip quotes."""
    parts = [p.strip().strip('"`[]') for p in raw.split(".") if p.strip()]
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return "public", (parts[0] if parts else "")


# --------------------------------------------------------------------------------------
# 1. SQL DDL parser (pglast + regex fallback)
# --------------------------------------------------------------------------------------

_SQL_CREATE_RE = re.compile(
    r"CREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"([A-Za-z0-9_.\"`\[\]]+)\s*\((.*?)\)\s*;",
    re.IGNORECASE | re.DOTALL,
)
_SQL_ALTER_ADD_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_.\"`\[\]]+)\s+"
    r"ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_\"`\[\]]+)\s+([A-Za-z0-9_()]+)",
    re.IGNORECASE,
)
_SQL_CONSTRAINT_STARTS = frozenset(
    {"PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT", "EXCLUDE", "LIKE", "INDEX", "KEY"}
)


def _parse_sql(rel_path: str, text: str) -> list[TableSchema]:
    tables: dict[tuple[str, str], TableSchema] = {}
    parsed_via_pglast = False
    try:
        from pglast import ast as pg_ast
        from pglast import parser as pg_parser

        stmts = pg_parser.parse_sql(text)
        parsed_via_pglast = True
        for raw_stmt in stmts:
            stmt = raw_stmt.stmt
            if isinstance(stmt, pg_ast.CreateStmt) and stmt.relation and stmt.relation.relname:
                schema_name = stmt.relation.schemaname or "public"
                tbl_name = stmt.relation.relname
                if not _IDENT_RE.fullmatch(tbl_name):
                    continue
                cols: list[ColumnInfo] = []
                for elt in stmt.tableElts or ():
                    if isinstance(elt, pg_ast.ColumnDef) and elt.colname:
                        dtype = ""
                        if elt.typeName and elt.typeName.names:
                            dtype = ".".join(
                                n.sval for n in elt.typeName.names if hasattr(n, "sval") and n.sval
                            )
                            dtype = dtype.removeprefix("pg_catalog.")
                        c = _make_col(elt.colname, dtype)
                        if c:
                            cols.append(c)
                if cols:
                    key = (schema_name, tbl_name)
                    tables[key] = TableSchema(
                        name=tbl_name,
                        schema_name=schema_name,
                        columns=cols,
                        source_file=rel_path,
                        source_kind="sql",
                    )
            elif isinstance(stmt, pg_ast.AlterTableStmt) and stmt.relation and stmt.relation.relname:
                schema_name = stmt.relation.schemaname or "public"
                tbl_name = stmt.relation.relname
                if not _IDENT_RE.fullmatch(tbl_name):
                    continue
                for cmd in stmt.cmds or ():
                    if isinstance(cmd, pg_ast.AlterTableCmd) and isinstance(cmd.def_, pg_ast.ColumnDef):
                        cdef = cmd.def_
                        if not cdef.colname:
                            continue
                        dtype = ""
                        if cdef.typeName and cdef.typeName.names:
                            dtype = ".".join(
                                n.sval for n in cdef.typeName.names if hasattr(n, "sval") and n.sval
                            ).removeprefix("pg_catalog.")
                        c = _make_col(cdef.colname, dtype)
                        if c:
                            key = (schema_name, tbl_name)
                            if key not in tables:
                                tables[key] = TableSchema(
                                    name=tbl_name,
                                    schema_name=schema_name,
                                    columns=[],
                                    source_file=rel_path,
                                    source_kind="sql",
                                )
                            tables[key].columns.append(c)
    except Exception:  # noqa: BLE001 - fall back to regex for SQLite/MySQL DDL
        parsed_via_pglast = False

    if not parsed_via_pglast:
        # Strip -- line comments for regex fallback
        cleaned = re.sub(r"--[^\n]*", "", text)
        for m in _SQL_CREATE_RE.finditer(cleaned):
            schema_name, tbl_name = _clean_table_name(m.group(1))
            if not _IDENT_RE.fullmatch(tbl_name):
                continue
            body = m.group(2)
            cols = []
            for raw_line in _split_top_level_commas(body):
                line = raw_line.strip()
                if not line:
                    continue
                tokens = line.split()
                if not tokens or tokens[0].upper() in _SQL_CONSTRAINT_STARTS:
                    continue
                col_name = tokens[0]
                col_type = tokens[1] if len(tokens) > 1 else ""
                c = _make_col(col_name, col_type)
                if c:
                    cols.append(c)
            if cols:
                tables[(schema_name, tbl_name)] = TableSchema(
                    name=tbl_name,
                    schema_name=schema_name,
                    columns=cols,
                    source_file=rel_path,
                    source_kind="sql",
                )
        for m in _SQL_ALTER_ADD_RE.finditer(cleaned):
            schema_name, tbl_name = _clean_table_name(m.group(1))
            c = _make_col(m.group(2), m.group(3))
            if c and _IDENT_RE.fullmatch(tbl_name):
                key = (schema_name, tbl_name)
                if key not in tables:
                    tables[key] = TableSchema(
                        name=tbl_name,
                        schema_name=schema_name,
                        columns=[],
                        source_file=rel_path,
                        source_kind="sql",
                    )
                tables[key].columns.append(c)

    return list(tables.values())


def _split_top_level_commas(s: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


# --------------------------------------------------------------------------------------
# 2. Prisma schema parser (*.prisma)
# --------------------------------------------------------------------------------------

_PRISMA_MODEL_RE = re.compile(r"model\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}", re.DOTALL)
_PRISMA_MAP_RE = re.compile(r'@@map\(\s*"([^"]+)"\s*\)')
_PRISMA_COL_MAP_RE = re.compile(r'@map\(\s*"([^"]+)"\s*\)')
_PRISMA_SCALARS = frozenset(
    {"String", "Boolean", "Int", "BigInt", "Float", "Decimal", "DateTime", "Json", "Bytes"}
)


def _parse_prisma(rel_path: str, text: str) -> list[TableSchema]:
    out: list[TableSchema] = []
    for m in _PRISMA_MODEL_RE.finditer(text):
        model_name = m.group(1)
        body = m.group(2)
        map_m = _PRISMA_MAP_RE.search(body)
        tbl_name = map_m.group(1) if map_m else model_name.lower()
        if not _IDENT_RE.fullmatch(tbl_name):
            continue
        cols: list[ColumnInfo] = []
        for raw_line in body.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line or line.startswith("@"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            field_name, raw_type = parts[0], parts[1]
            if raw_type.endswith("[]"):
                continue
            base_type = raw_type.rstrip("?")
            if base_type not in _PRISMA_SCALARS and "@relation" in line:
                continue
            col_map = _PRISMA_COL_MAP_RE.search(line)
            c = _make_col(col_map.group(1) if col_map else field_name, base_type)
            if c:
                cols.append(c)
        if cols:
            out.append(
                TableSchema(
                    name=tbl_name,
                    schema_name="public",
                    columns=cols,
                    source_file=rel_path,
                    source_kind="prisma",
                )
            )
    return out


# --------------------------------------------------------------------------------------
# 3. Python ORM parser (SQLAlchemy / SQLModel / Django via stdlib ast)
# --------------------------------------------------------------------------------------


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _parse_python_orm(rel_path: str, text: str) -> list[TableSchema]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out: list[TableSchema] = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        base_names = {_call_name(b) for b in node.bases}
        tablename: str | None = None
        is_django = "Model" in base_names
        is_sqlmodel = "SQLModel" in base_names and any(
            kw.arg == "table" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )
        cols: list[ColumnInfo] = []

        for item in node.body:
            if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                attr = item.targets[0].id
                if attr == "__tablename__" and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str):
                    tablename = item.value.value
                    continue
                if isinstance(item.value, ast.Call):
                    fn = _call_name(item.value.func)
                    if fn in {"Column", "mapped_column"}:
                        dtype = ""
                        if item.value.args:
                            dtype = _call_name(item.value.args[0]) or (
                                _call_name(item.value.args[0].func)
                                if isinstance(item.value.args[0], ast.Call)
                                else ""
                            )
                        c = _make_col(attr, dtype)
                        if c:
                            cols.append(c)
                    elif is_django and fn.endswith("Field"):
                        c = _make_col(attr, fn)
                        if c:
                            cols.append(c)
            elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                attr = item.target.id
                if attr.startswith("_"):
                    continue
                is_mapped = isinstance(item.annotation, ast.Subscript) and _call_name(item.annotation.value) == "Mapped"
                is_mapped_call = isinstance(item.value, ast.Call) and _call_name(item.value.func) in {
                    "mapped_column",
                    "Column",
                    "Field",
                }
                if is_mapped or is_mapped_call or is_sqlmodel:
                    dtype = ""
                    if is_mapped and isinstance(item.annotation, ast.Subscript):
                        dtype = ast.unparse(item.annotation.slice)[:48]
                    else:
                        dtype = ast.unparse(item.annotation)[:48]
                    c = _make_col(attr, dtype)
                    if c:
                        cols.append(c)

        if not cols:
            continue
        if not tablename and not (is_django or is_sqlmodel):
            continue
        final_name = tablename or node.name.lower()
        schema_name, clean_tbl = _clean_table_name(final_name)
        if not _IDENT_RE.fullmatch(clean_tbl):
            continue
        out.append(
            TableSchema(
                name=clean_tbl,
                schema_name=schema_name,
                columns=cols,
                source_file=rel_path,
                source_kind="python_orm",
            )
        )
    return out


# --------------------------------------------------------------------------------------
# 4. Standard rac-schema.json manifest (for custom or host-skill output)
# --------------------------------------------------------------------------------------


def _parse_manifest(rel_path: str, text: str) -> list[TableSchema]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    raw_tables = data.get("tables") if isinstance(data, dict) else None
    if not isinstance(raw_tables, list):
        return []
    out: list[TableSchema] = []
    for item in raw_tables:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        schema_name = str(item.get("schema") or "public").strip() or "public"
        tbl_name = item["name"].strip()
        if not _IDENT_RE.fullmatch(tbl_name):
            continue
        cols: list[ColumnInfo] = []
        for rc in item.get("columns") or []:
            if isinstance(rc, str):
                c = _make_col(rc)
            elif isinstance(rc, dict) and isinstance(rc.get("name"), str):
                c = _make_col(rc["name"], str(rc.get("type") or rc.get("data_type") or ""))
            else:
                c = None
            if c:
                cols.append(c)
        out.append(
            TableSchema(
                name=tbl_name,
                schema_name=schema_name,
                columns=cols,
                source_file=rel_path,
                source_kind="manifest",
            )
        )
    return out


# --------------------------------------------------------------------------------------
# Public discovery API
# --------------------------------------------------------------------------------------


def is_schema_candidate_path(rel_path: str) -> bool:
    """Return True if *rel_path* is a file worth inspecting for database table schemas."""
    p = Path(rel_path)
    name = p.name.lower()
    suffix = p.suffix.lower()
    if name == "rac-schema.json" or suffix in {".sql", ".prisma"}:
        return True
    if suffix == ".py":
        hints = ("model", "schema", "table", "entity", "database", "db", "migration")
        return any(h in name for h in hints) or any(h in part.lower() for part in p.parts[:-1] for h in ("models", "schemas", "db", "database", "migrations"))
    return False


def discover_schema_from_files(files: Iterable[tuple[str, str]]) -> SchemaDiscoveryResult:
    """Parse ``(rel_path, text)`` pairs and return merged, deduplicated table schemas."""
    merged: dict[tuple[str, str], TableSchema] = {}
    scanned = 0
    for rel_path, text in files:
        if len(text.encode("utf-8", errors="ignore")) > _MAX_FILE_BYTES:
            continue
        scanned += 1
        lower = rel_path.lower()
        if lower.endswith("rac-schema.json"):
            found = _parse_manifest(rel_path, text)
        elif lower.endswith(".sql"):
            found = _parse_sql(rel_path, text)
        elif lower.endswith(".prisma"):
            found = _parse_prisma(rel_path, text)
        elif lower.endswith(".py"):
            found = _parse_python_orm(rel_path, text)
        else:
            found = []
        for tbl in found:
            key = (tbl.schema_name, tbl.name)
            if key not in merged:
                merged[key] = tbl
            else:
                existing_names = {c.name for c in merged[key].columns}
                for c in tbl.columns:
                    if c.name not in existing_names:
                        merged[key].columns.append(c)
                        existing_names.add(c.name)

    tables = sorted(merged.values(), key=lambda t: (t.schema_name, t.name))
    return SchemaDiscoveryResult(tables=tables, files_scanned=scanned)


def discover_schema_in_dirs(dirs: Sequence[Path]) -> SchemaDiscoveryResult:
    """Walk one or more local directories and extract database tables and columns."""
    collected: list[tuple[str, str]] = []
    warnings: list[str] = []
    for raw_dir in dirs:
        root = Path(raw_dir).expanduser().resolve()
        if not root.is_dir():
            warnings.append(f"Directory not found: {raw_dir}")
            continue
        for p in sorted(root.rglob("*")):
            if len(collected) >= _MAX_FILES_PER_SCAN:
                warnings.append(f"Stopped after {_MAX_FILES_PER_SCAN} schema candidate files.")
                break
            if not p.is_file() or p.is_symlink():
                continue
            rel_parts = p.relative_to(root).parts
            if any(part in _IGNORED_DIRS or (part.startswith(".") and part != ".sql") for part in rel_parts[:-1]):
                continue
            rel_str = p.relative_to(root).as_posix()
            if not is_schema_candidate_path(rel_str):
                continue
            try:
                if p.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = p.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            display_rel = f"{root.name}/{rel_str}" if len(dirs) > 1 else rel_str
            collected.append((display_rel, text))

    result = discover_schema_from_files(collected)
    result.warnings.extend(warnings)
    return result
