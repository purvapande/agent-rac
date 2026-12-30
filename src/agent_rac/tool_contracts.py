"""Declared tool contracts: which arguments of a tool are resources, and what it does to them.

Without a contract the proxy has to guess from argument names and values. A contract removes
the guess. Every argument must be declared, and a call carrying an undeclared one is refused.

.. code-block:: yaml

    tools:
      copy_report:
        action: write
        arguments:
          from: {kind: file, action: read}
          output: file
          title: ignore
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .vocabulary import normalize_action


class ToolContractError(ValueError):
    """The call does not match the tool's declared contract."""


class ArgumentContract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    # ``ignore``: not a resource. ``resource``: *value* is the name under ``prefix``.
    kind: Literal["file", "url", "sql", "resource", "ignore"]
    action: str | None = None
    prefix: str | None = None

    @field_validator("action")
    @classmethod
    def _action(cls, v: str | None) -> str | None:
        return None if v is None else normalize_action(v).value


# Resource categories that have their own argument kind; every other category is a prefix.
_CATEGORY_KINDS = {"code": "file", "api": "url"}


def _from_text(text: str) -> dict[str, str]:
    """``"ignore"``, ``"file"``, or an action and a resource category: ``"read table"``."""
    action, _, category = text.strip().partition(" ")
    if not category:
        return {"kind": action}
    if category in _CATEGORY_KINDS:
        return {"kind": _CATEGORY_KINDS[category], "action": action}
    return {"kind": "resource", "action": action, "prefix": category}


class ToolContract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: str = "write"
    arguments: dict[str, ArgumentContract] = Field(default_factory=dict)

    @field_validator("action")
    @classmethod
    def _action(cls, v: str) -> str:
        return normalize_action(v).value

    @field_validator("arguments", mode="before")
    @classmethod
    def _short_form(cls, v: Any) -> Any:
        if not isinstance(v, Mapping):
            return v
        return {k: _from_text(a) if isinstance(a, str) else a for k, a in v.items()}

    @field_validator("arguments")
    @classmethod
    def _prefixes(cls, v: dict[str, ArgumentContract]) -> dict[str, ArgumentContract]:
        for name, arg in v.items():
            if (arg.kind == "resource") != bool(arg.prefix):
                msg = f"Argument {name!r}: 'prefix' is required for kind 'resource' and only there"
                raise ValueError(msg)
        return v

    def derive(self, tool_name: str, arguments: Mapping[str, Any]) -> list[tuple[str, str]]:
        """Return the ``(action, resource)`` pairs of a call; raise if it breaks the contract."""
        from .guard import extract_file_resource, extract_http_resource, parse_sql_resources

        out: list[tuple[str, str]] = []
        for name, value in self._flat(arguments):
            arg = self.arguments.get(name)
            if arg is None:
                msg = f"Argument {name!r} is not declared in the contract of tool {tool_name!r}"
                raise ToolContractError(msg)
            if arg.kind == "ignore" or value is None:
                continue
            action = arg.action or self.action
            for item in value if isinstance(value, list) else [value]:
                if not isinstance(item, str) or not item.strip():
                    msg = f"Argument {name!r} of tool {tool_name!r} must be text or a list of texts"
                    raise ToolContractError(msg)
                if arg.kind == "file":
                    out.append(extract_file_resource("v", action=action)((), {"v": item}))
                elif arg.kind == "url":
                    out.append(extract_http_resource("v", action=action)((), {"v": item}))
                elif arg.kind == "sql":
                    out.extend(parse_sql_resources(item))
                else:
                    prefix = (arg.prefix or "").rstrip("/")
                    # Databases read an unquoted table name without regard to letter case.
                    ident = item.strip().lower() if prefix == "table" else item.strip()
                    out.append((action, f"{prefix}/{ident}"))
        return out

    def _flat(self, arguments: Mapping[str, Any], parent: str = "") -> list[tuple[str, Any]]:
        """Arguments as ``name`` or ``order.table``, opening only what the contract describes."""
        out: list[tuple[str, Any]] = []
        for key, value in arguments.items():
            name = f"{parent}{key}"
            if not any(declared.startswith(f"{name}.") for declared in self.arguments):
                out.append((name, value))
                continue
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, Mapping):
                    out.extend(self._flat(item, f"{name}."))
                elif item is not None:
                    raise ToolContractError(f"Argument {name!r} must be an object")
        return out

    def sql_arguments(self, arguments: Mapping[str, Any]) -> list[str]:
        out: list[str] = []
        for name, value in arguments.items():
            arg = self.arguments.get(name)
            if arg is not None and arg.kind == "sql":
                out.extend(v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str))
        return out


# ── Contracts in the permission graph ──────────────────────────────────────
#
#   <resource/mcp/crm/lookup>          perm:hasParameter    <resource/mcp/crm/lookup#dataset> .
#   <resource/mcp/crm/lookup#dataset>  perm:parameterName   "dataset" ;
#                                      perm:needsAction     "read" ;
#                                      perm:namesResourceIn <resource/table> .
#
# GrantStore follows these edges on every decision about the tool. They only ever add a
# requirement, so writing one can never widen access.

_PERM = "urn:agent-rac/permission"
_NODE = "urn:agent-rac/resource"
P_HAS_PARAMETER = f"{_PERM}/hasParameter"
P_PARAMETER_NAME = f"{_PERM}/parameterName"
P_NEEDS_ACTION = f"{_PERM}/needsAction"
P_NAMES_RESOURCE_IN = f"{_PERM}/namesResourceIn"


def read_tool_parameters(store: Any, tool: str) -> dict[str, str]:
    """Declared parameters of *tool*, for example ``{"dataset": "read table", "note": "ignore"}``."""
    from .hierarchy import P_RESOURCE_KEY
    from .invariants import GRAPH_IRI
    from .iri import sparql_literal

    rows = store.query(f"""
        SELECT ?name ?action ?category WHERE {{ GRAPH <{GRAPH_IRI}> {{
          ?tool <{P_HAS_PARAMETER}> ?param ; <{P_RESOURCE_KEY}> ?key .
          FILTER(LCASE(?key) = {sparql_literal(tool.lower())})
          ?param <{P_PARAMETER_NAME}> ?name .
          OPTIONAL {{ ?param <{P_NEEDS_ACTION}> ?action ; <{P_NAMES_RESOURCE_IN}> ?category }}
        }} }}""")
    return {
        r["name"].value: f"{r['action'].value} {r['category'].value.removeprefix(f'{_NODE}/')}"
        if r["category"]
        else "ignore"
        for r in rows
    }


def write_tool_parameters(graph: Any, tool: str, parameters: Mapping[str, str], *, approver_id: str) -> None:
    """Replace the declared parameters of *tool*; an empty mapping removes them."""
    from urllib.parse import quote

    import pyoxigraph as ox

    from .grants import _validate_human_approver
    from .hierarchy import materialize_resource_hierarchy, validate_request_resource
    from .invariants import GRAPH_IRI

    _validate_human_approver(approver_id)
    if validate_request_resource(tool) is None or not tool.startswith("mcp/") or tool.count("/") != 2:
        raise ValueError(f"Expected mcp/<server>/<tool>: {tool!r}")
    for name, arg in ToolContract(arguments=parameters).arguments.items():
        if arg.kind != "ignore" and " " not in parameters[name]:
            raise ValueError(f"Parameter {name!r}: write an action and a category, like 'read table'")

    g, tool_node = ox.NamedNode(GRAPH_IRI), ox.NamedNode(f"{_NODE}/{tool}")
    link = ox.NamedNode(P_HAS_PARAMETER)
    old = list(graph.store.quads_for_pattern(tool_node, link, None, g))
    old += [q for o in old for q in graph.store.quads_for_pattern(o.object, None, None, g)]
    new = []
    for name, text in parameters.items():
        param = ox.NamedNode(f"{tool_node.value}#{quote(name, safe='')}")
        new.append(ox.Quad(tool_node, link, param, g))
        new.append(ox.Quad(param, ox.NamedNode(P_PARAMETER_NAME), ox.Literal(name), g))
        action, _, category = text.strip().partition(" ")
        if category:
            new.append(ox.Quad(param, ox.NamedNode(P_NEEDS_ACTION), ox.Literal(action), g))
            new.append(
                ox.Quad(param, ox.NamedNode(P_NAMES_RESOURCE_IN), ox.NamedNode(f"{_NODE}/{category}"), g)
            )
    materialize_resource_hierarchy(graph.store, tool, declare_tool_mode=False)
    graph._apply_mutation_atomic(add_quads=new, remove_quads=old, check_invariants=False)


def linked_resources(store: Any, tool: str, arguments: Mapping[str, Any]) -> list[tuple[str, str]]:
    """What a call to *tool* opens, by its links in the graph; raise if it breaks them."""
    declared = read_tool_parameters(store, tool)
    return ToolContract(arguments=declared).derive(tool, arguments) if declared else []


_TABLE_WORDS = frozenset({"table", "tables", "tablename", "dataset", "datasets", "collection"})


def suggest_parameter(tool_name: str, parameter: str, *, read_only: bool = False) -> str:
    """A first guess for the person who onboards the tool."""
    from .argument_rules import _tokens, infer_file_action

    if not _TABLE_WORDS & set(_tokens(parameter.rsplit(".", 1)[-1])):
        return "ignore"
    return "read table" if read_only or infer_file_action(tool_name) == "read" else "write table"


def coerce_tool_contracts(raw: Mapping[str, Any] | None) -> dict[str, ToolContract]:
    return {
        str(name): c if isinstance(c, ToolContract) else ToolContract.model_validate(c)
        for name, c in (raw or {}).items()
    }


def load_tool_contracts(path: str | Path) -> dict[str, ToolContract]:
    """Load contracts from a YAML file with a top-level ``tools`` mapping."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"tools"} or not isinstance(data["tools"], dict):
        msg = f"{path}: expected a single top-level 'tools' mapping"
        raise ValueError(msg)
    return coerce_tool_contracts(data["tools"])
