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
        return {k: {"kind": a} if isinstance(a, str) else a for k, a in v.items()}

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
        for name, value in arguments.items():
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
                    out.append((action, f"{(arg.prefix or '').rstrip('/')}/{item.strip()}"))
        return out

    def sql_arguments(self, arguments: Mapping[str, Any]) -> list[str]:
        out: list[str] = []
        for name, value in arguments.items():
            arg = self.arguments.get(name)
            if arg is not None and arg.kind == "sql":
                out.extend(v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str))
        return out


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
