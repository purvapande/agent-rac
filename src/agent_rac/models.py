"""Permission and boundary-scan Pydantic models."""

from __future__ import annotations

from pydantic import BaseModel, Field


class PermissionTriple(BaseModel):
    subject: str
    predicate: str
    object: str


class BoundaryScanResult(BaseModel):
    permitted: bool
    violations: list[str] = Field(default_factory=list)
    dynamic_flags: list[str] = Field(default_factory=list)
