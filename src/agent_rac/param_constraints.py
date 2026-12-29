"""Parameter-level constraints (ABAC guardrails) stored on Grant Nodes in the RDF graph.

Examples:
- ``amount <= 20`` (allow refunds up to 20 EUR)
- ``currency == "EUR"``
- ``account_id == "acc_123"``
- ``code contains "my-worker"`` (restrict Cloudflare execute to one specific worker)

Evaluated deterministically at runtime against tool-call ``arguments``; missing
parameters or non-numeric values on numeric operators always **fail closed**.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Sequence
from decimal import Decimal, InvalidOperation
from typing import Any, Literal
from urllib.parse import unquote

from pydantic import BaseModel, field_validator

__all__ = [
    "ParamConstraint",
    "ParamOperator",
    "coerce_param_constraints",
    "describe_param_constraints",
    "evaluate_param_constraints",
]

ParamOperator = Literal[
    "eq",
    "neq",
    "lt",
    "lte",
    "gt",
    "gte",
    "contains",
    "not_contains",
    "starts_with",
    "ends_with",
]

_OP_LABELS: dict[str, str] = {
    "eq": "==",
    "neq": "!=",
    "lt": "<",
    "lte": "<=",
    "gt": ">",
    "gte": ">=",
    "contains": "contains",
    "not_contains": "does not contain",
    "starts_with": "starts with",
    "ends_with": "ends with",
}

_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$")
_MAX_CONSTRAINTS = 32


class ParamConstraint(BaseModel):
    param: str
    op: ParamOperator
    value: str

    @field_validator("param")
    @classmethod
    def _check_param(cls, v: str) -> str:
        cleaned = v.strip()
        if not _PARAM_RE.fullmatch(cleaned):
            msg = f"Invalid parameter name: {v!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("value")
    @classmethod
    def _check_value(cls, v: Any) -> str:
        text = str(v).strip()
        if not text or len(text) > 500:
            msg = "Constraint value must be non-empty text up to 500 characters"
            raise ValueError(msg)
        return text

    def label(self) -> str:
        return f"{self.param} {_OP_LABELS.get(self.op, self.op)} {self.value}"


def coerce_param_constraints(raw: Any) -> list[ParamConstraint]:
    """Parse a JSON string, list of dicts, or list of ParamConstraint into validated objects."""
    if raw is None or raw == "" or raw == []:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid param_constraints JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise TypeError("param_constraints must be a list")
    if len(raw) > _MAX_CONSTRAINTS:
        raise ValueError(f"At most {_MAX_CONSTRAINTS} parameter constraints are allowed per grant")
    out: list[ParamConstraint] = []
    for item in raw:
        if isinstance(item, ParamConstraint):
            out.append(item)
        elif isinstance(item, dict):
            out.append(ParamConstraint.model_validate(item))
        else:
            raise TypeError("Each parameter constraint must be an object with param, op, value")
    return out


def serialize_param_constraints(constraints: Sequence[ParamConstraint]) -> str | None:
    if not constraints:
        return None
    return json.dumps(
        [c.model_dump(mode="json") for c in constraints],
        separators=(",", ":"),
        sort_keys=True,
    )


def describe_param_constraints(constraints: Sequence[ParamConstraint]) -> str:
    return " AND ".join(c.label() for c in constraints)


def _to_decimal(val: Any) -> Decimal | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        d = Decimal(str(val).strip())
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite():
        return None
    return d


def _lookup_param_values(arguments: dict[str, Any], path: str) -> list[Any]:
    """Return every matching value for *path* (both flat dotted key and nested object path).

    H-7: Returning all representations prevents flat-key shadowing such as
    ``{"order.amount": 10, "order": {"amount": 50000}}`` from bypassing a
    nested constraint on ``order.amount``.
    """
    found = _spellings(arguments, path)
    if "." in path:
        level: list[Any] = [arguments]
        for part in path.split("."):
            level = [v for cur in level for obj in _objects(cur) for v in _spellings(obj, part)]
        found.extend(level)
    return found


def _objects(val: Any, depth: int = 8) -> list[dict[str, Any]]:
    """Mappings at *val*: itself, the items of a list, or an object packed in a JSON string."""
    if depth <= 0:
        msg = "Tool arguments exceed maximum inspection depth (fail-closed)"
        raise ValueError(msg)
    if isinstance(val, dict):
        return [val]
    if isinstance(val, (list, tuple, set, frozenset)):
        return [o for v in val for o in _objects(v, depth - 1)]
    if isinstance(val, str) and val.strip()[:1] in ("{", "["):
        try:
            return _objects(json.loads(val), depth - 1)
        except json.JSONDecodeError:
            return []
    return []


def _spellings(obj: dict[str, Any], name: str) -> list[Any]:
    """Values under *name* in any letter case or padding, so a second spelling cannot hide."""
    want = name.strip().casefold()
    return [v for k, v in obj.items() if str(k).strip().casefold() == want]


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold().strip()


def _string_leaves(val: Any) -> list[str]:
    if isinstance(val, dict):
        return [s for k, v in val.items() for s in (str(k), *_string_leaves(v))]
    if isinstance(val, (list, tuple, set, frozenset)):
        return [s for v in val for s in _string_leaves(v)]
    return [str(val)]


def _holds_mapping(val: Any) -> bool:
    if isinstance(val, (list, tuple, set, frozenset)):
        return any(_holds_mapping(v) for v in val)
    return isinstance(val, dict)


def _escapes_prefix(text: str) -> bool:
    """True if *text* contains a ``..`` path segment, plain or percent-encoded."""
    for _ in range(4):
        if ".." in re.split(r"[/\\]", text):
            return True
        decoded = unquote(text)
        if decoded == text:
            return False
        text = decoded
    return True


def _string_op_ok(op: str, actual: str, expected: str) -> bool:
    if op == "contains":
        return expected in actual
    if op == "not_contains":
        # Refusals ignore letter case and look-alike forms: ``PROD`` is still ``prod``.
        return _fold(expected) not in _fold(actual)
    if op == "starts_with":
        return actual.startswith(expected) and not (
            re.search(r"[/\\]", expected) and _escapes_prefix(actual)
        )
    # ends_with: every entry of a separated list ("a@x.com, b@y.com") must match.
    if re.search(r"[,;\n]", expected):
        return actual.endswith(expected)
    parts = [p.strip() for p in re.split(r"[,;\n]", actual) if p.strip()]
    return bool(parts) and all(p.endswith(expected) for p in parts)


def _lookup_param(arguments: dict[str, Any], path: str) -> tuple[bool, Any]:
    vals = _lookup_param_values(arguments, path)
    if not vals:
        return False, None
    return True, vals[-1]


def evaluate_param_constraints(
    constraints: Sequence[ParamConstraint],
    arguments: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Evaluate all *constraints* against runtime tool *arguments* (fail-closed)."""
    if not constraints:
        return True, ""
    if not isinstance(arguments, dict):
        return False, "Missing runtime tool arguments for constrained grant"

    for c in constraints:
        try:
            values = _lookup_param_values(arguments, c.param)
        except (ValueError, RecursionError) as exc:
            return False, f"Constraint failed: cannot read '{c.param}' ({exc})"
        if not values or any(v is None for v in values):
            return False, f"Constraint failed: missing parameter '{c.param}' (requires {c.label()})"

        for actual in values:
            if c.op in {"lt", "lte", "gt", "gte"}:
                a_num = _to_decimal(actual)
                t_num = _to_decimal(c.value)
                if a_num is None or t_num is None:
                    return False, f"Constraint failed: non-numeric value for '{c.param}' (requires {c.label()})"
                ok = (
                    (c.op == "lt" and a_num < t_num)
                    or (c.op == "lte" and a_num <= t_num)
                    or (c.op == "gt" and a_num > t_num)
                    or (c.op == "gte" and a_num >= t_num)
                )
                if not ok:
                    return False, f"Constraint failed: {c.label()} (got {actual!r})"
            elif c.op in {"eq", "neq"}:
                a_num = _to_decimal(actual)
                t_num = _to_decimal(c.value)
                if a_num is not None and t_num is not None:
                    equal = a_num == t_num
                else:
                    equal = str(actual) == c.value
                if c.op == "neq" and not equal:
                    # A refused value stays refused in another case or inside a list.
                    equal = any(_fold(s) == _fold(c.value) for s in _string_leaves(actual))
                if (c.op == "eq" and not equal) or (c.op == "neq" and equal):
                    return False, f"Constraint failed: {c.label()} (got {actual!r})"
            else:
                leaves = _string_leaves(actual)
                # A mapping has no single text, so it cannot satisfy a limit on what must match.
                shapeless = c.op != "not_contains" and _holds_mapping(actual)
                if not leaves or shapeless or not all(_string_op_ok(c.op, s, c.value) for s in leaves):
                    return False, f"Constraint failed: {c.label()}"

    return True, ""
