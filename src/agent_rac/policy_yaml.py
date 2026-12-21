"""Declarative ``rac.yaml`` schema, validator, importer, exporter, and diff engine.

Provides a Pydantic v2 schema for ``rac.yaml`` policy definitions validated against
``VOCABULARY`` (including YAML-declared ``custom_categories``) and the 6-tier action
lattice. Importing a YAML policy ALWAYS stages grants as ``status='proposed'`` and
NEVER auto-approves permissions.
"""

from __future__ import annotations

import re
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .grants import GrantNode, GrantStatus, RiskLevel, proposer_for
from .vocabulary import (
    DEFAULT_IRI_BASE,
    VOCABULARY,
    SensitivityLevel,
    get_iri_base,
    normalize_action,
)

if TYPE_CHECKING:
    from .graph import PermissionGraph

_CATEGORY_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
_WILDCARD_RESOURCES = frozenset({"*", "db.*", "http.*"})


class PolicyValidationError(ValueError):
    """Raised when ``rac.yaml`` is malformed or fails schema/vocabulary validation."""

    def __init__(
        self,
        message: str,
        *,
        field: str | None = None,
        line: int | None = None,
        errors: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.field = field
        self.line = line
        self.errors = errors or []


def _normalize_subject(subject: str) -> str:
    s = subject.strip()
    if not s:
        msg = "subject must not be empty"
        raise ValueError(msg)
    if ":" in s:
        return s
    return f"agent:{s}"


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _known_category_prefixes(custom_categories: list[CustomCategorySpec]) -> set[str]:
    """Return all known category names and aliases from VOCABULARY + YAML custom categories."""
    prefixes: set[str] = set()
    for spec in VOCABULARY.list_categories():
        prefixes.add(spec.name)
        prefixes.update(spec.aliases)
    for custom in custom_categories:
        prefixes.add(custom.name)
        prefixes.update(custom.aliases)
    return prefixes


def _validate_resource_key(
    resource: str,
    known_prefixes: set[str],
    *,
    namespace: str = DEFAULT_IRI_BASE,
) -> str:
    """Validate that *resource* uses a known category/alias or supported wildcard."""
    raw = resource.strip()
    if not raw:
        msg = "Resource must not be empty"
        raise ValueError(msg)
    if raw in _WILDCARD_RESOURCES:
        return raw

    iri_prefix = f"{namespace.rstrip('/')}/resource/"
    candidate = raw.removeprefix(iri_prefix) if raw.startswith(iri_prefix) else raw

    if "/" not in candidate:
        msg = (
            f"Invalid resource {resource!r}: expected '<category>/<identifier>' "
            f"(for example 'table/orders')"
        )
        raise ValueError(msg)

    prefix, ident = candidate.split("/", 1)
    norm_prefix = prefix.strip().lower()
    if not ident.strip():
        msg = f"Invalid resource {resource!r}: missing identifier after '{prefix}/'"
        raise ValueError(msg)
    if norm_prefix not in known_prefixes:
        known_sorted = ", ".join(sorted(known_prefixes))
        msg = (
            f"Unknown resource category {prefix!r} in resource {resource!r}. "
            f"Declare it under 'custom_categories' or use a known category/alias ({known_sorted})"
        )
        raise ValueError(msg)
    return raw


# ── Pydantic v2 Schema ─────────────────────────────────────────────────────


class CustomCategorySpec(BaseModel):
    """Enterprise-custom resource category declaration inside ``rac.yaml``."""

    model_config = ConfigDict(extra="forbid")

    name: str
    aliases: list[str] = Field(default_factory=list)
    default_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    description: str = ""

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        norm = v.strip().lower()
        if not _CATEGORY_NAME_RE.match(norm):
            msg = f"Invalid category name: {v!r}"
            raise ValueError(msg)
        return norm

    @field_validator("aliases", mode="before")
    @classmethod
    def _coerce_none_aliases(cls, v: Any) -> Any:
        return [] if v is None else v

    @field_validator("aliases")
    @classmethod
    def _validate_aliases(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for item in v:
            norm = item.strip().lower()
            if not norm:
                continue
            if not _CATEGORY_NAME_RE.match(norm):
                msg = f"Invalid category alias: {item!r}"
                raise ValueError(msg)
            out.append(norm)
        return out

    @field_validator("default_sensitivity", mode="before")
    @classmethod
    def _validate_sensitivity(cls, v: Any) -> SensitivityLevel:
        if isinstance(v, SensitivityLevel):
            return v
        if isinstance(v, str):
            return SensitivityLevel(v.strip().lower())
        msg = f"Invalid sensitivity level: {v!r}"
        raise ValueError(msg)


class GrantSpec(BaseModel):
    """Declarative permission grant entry inside ``rac.yaml``."""

    model_config = ConfigDict(extra="forbid")

    subject: str | None = None
    action: str
    resource: str
    risk_level: RiskLevel = RiskLevel.MEDIUM
    sensitivity: SensitivityLevel | None = None
    evidence: str | None = None
    reasoning: str | None = None
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    status: GrantStatus | None = None
    proposed_by: str | None = None
    approved_by: str | None = None
    # Onboarding screening flags (advisory). They can only make the system's own
    # recommendation stricter: "reject" marks a resource as not to be permitted.
    recommendation: str | None = None
    recommendation_reasons: list[str] | None = None
    # Column scope for a table (see data_scope.DataScope): columns or all_columns.
    # Omitted = whole table.
    data_scope: dict[str, Any] | None = None
    # Activity-graph step conditions (see activity.StepCondition).
    step_conditions: list[dict[str, Any]] | None = None

    @field_validator("step_conditions", mode="before")
    @classmethod
    def _validate_step_conditions(cls, v: Any) -> list[dict[str, Any]] | None:
        if v is None:
            return None
        from .activity import coerce_step_conditions

        conds = coerce_step_conditions(v)
        return [c.model_dump(mode="json", exclude_none=True) for c in conds]

    @field_validator("recommendation", mode="before")
    @classmethod
    def _validate_recommendation(cls, v: Any) -> str | None:
        from .screening import normalize_recommendation

        if v is None:
            return None
        rec = normalize_recommendation(v)
        if rec is None:
            msg = f"Invalid recommendation: {v!r} (expected review, reject or blocked)"
            raise ValueError(msg)
        return rec

    @field_validator("subject")
    @classmethod
    def _clean_subject(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _normalize_subject(v)

    @field_validator("action", mode="before")
    @classmethod
    def _validate_action(cls, v: Any) -> str:
        if not isinstance(v, str) or not v.strip():
            msg = f"Invalid action: {v!r}"
            raise ValueError(msg)
        return normalize_action(v).value

    @field_validator("resource", mode="before")
    @classmethod
    def _clean_resource(cls, v: Any) -> str:
        if not isinstance(v, str) or not v.strip():
            msg = f"Resource must be a non-empty string, got {v!r}"
            raise ValueError(msg)
        return v.strip()

    @field_validator("risk_level", mode="before")
    @classmethod
    def _validate_risk_level(cls, v: Any) -> RiskLevel:
        if isinstance(v, RiskLevel):
            return v
        if isinstance(v, str):
            return RiskLevel(v.strip().lower())
        msg = f"Invalid risk_level: {v!r}"
        raise ValueError(msg)

    @field_validator("sensitivity", mode="before")
    @classmethod
    def _validate_sensitivity(cls, v: Any) -> SensitivityLevel | None:
        if v is None:
            return None
        if isinstance(v, SensitivityLevel):
            return v
        if isinstance(v, str):
            return SensitivityLevel(v.strip().lower())
        msg = f"Invalid sensitivity: {v!r}"
        raise ValueError(msg)

    @field_validator("status", mode="before")
    @classmethod
    def _validate_status(cls, v: Any) -> GrantStatus | None:
        if v is None:
            return None
        if isinstance(v, GrantStatus):
            return v
        if isinstance(v, str):
            return GrantStatus(v.strip().lower())
        msg = f"Invalid status: {v!r}"
        raise ValueError(msg)

    @model_validator(mode="after")
    def _validate_temporal_bounds(self) -> GrantSpec:
        self.effective_from = _ensure_utc(self.effective_from)
        self.effective_until = _ensure_utc(self.effective_until)
        if (
            self.effective_from is not None
            and self.effective_until is not None
            and self.effective_until <= self.effective_from
        ):
            msg = "effective_until must be after effective_from"
            raise ValueError(msg)
        return self


class AgentSpec(BaseModel):
    """Per-agent declaration block inside ``rac.yaml``."""

    model_config = ConfigDict(extra="forbid")

    description: str = ""
    owner: str | None = None
    team: str | None = None
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    grants: list[GrantSpec] = Field(default_factory=list)


class PolicySpec(BaseModel):
    """Top-level Pydantic v2 schema for ``rac.yaml``."""

    model_config = ConfigDict(extra="forbid")

    version: str = "0.2"
    namespace: str = DEFAULT_IRI_BASE
    custom_categories: list[CustomCategorySpec] = Field(default_factory=list)
    invariants: dict[str, bool] = Field(default_factory=dict)
    resource_groups: dict[str, list[str]] = Field(default_factory=dict)
    agents: dict[str, AgentSpec] = Field(default_factory=dict)
    grants: list[GrantSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_against_vocabulary(self) -> PolicySpec:
        known = _known_category_prefixes(self.custom_categories)

        # Validate resource_groups member keys
        for group_name, members in self.resource_groups.items():
            for idx, member in enumerate(members):
                try:
                    _validate_resource_key(member, known, namespace=self.namespace)
                except ValueError as exc:
                    msg = f"resource_groups.{group_name}[{idx}]: {exc}"
                    raise ValueError(msg) from exc

        # Validate top-level grants (must specify subject)
        for idx, grant in enumerate(self.grants):
            if not grant.subject:
                msg = f"grants[{idx}].subject: top-level grant must specify a subject"
                raise ValueError(msg)
            try:
                _validate_resource_key(grant.resource, known, namespace=self.namespace)
            except ValueError as exc:
                msg = f"grants[{idx}].resource: {exc}"
                raise ValueError(msg) from exc

        # Validate per-agent grants (fill default subject from agent key)
        for agent_id, agent_spec in self.agents.items():
            default_subject = _normalize_subject(agent_id)
            for idx, grant in enumerate(agent_spec.grants):
                if grant.subject is None:
                    grant.subject = default_subject
                try:
                    _validate_resource_key(grant.resource, known, namespace=self.namespace)
                except ValueError as exc:
                    msg = f"agents.{agent_id}.grants[{idx}].resource: {exc}"
                    raise ValueError(msg) from exc

        return self

    def all_grants(self) -> list[GrantSpec]:
        """Return all normalized grants from top-level ``grants`` and ``agents.<id>.grants``."""
        combined: list[GrantSpec] = list(self.grants)
        for agent_id, agent_spec in self.agents.items():
            default_subj = _normalize_subject(agent_id)
            for g in agent_spec.grants:
                if g.subject is None:
                    combined.append(g.model_copy(update={"subject": default_subj}))
                else:
                    combined.append(g)
        return combined


# ── Diff Models ────────────────────────────────────────────────────────────


class NormalizedGrant(BaseModel):
    """Canonical normalized grant representation used for diffing."""

    subject: str
    action: str
    resource: str
    risk_level: RiskLevel = RiskLevel.MEDIUM
    sensitivity: str | None = None
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    status: GrantStatus | None = None
    step_conditions: list[dict[str, Any]] = Field(default_factory=list)


class GrantModification(BaseModel):
    """Represents a grant modified on an existing ``(subject, resource)`` pair."""

    subject: str
    resource: str
    before: NormalizedGrant
    after: NormalizedGrant
    changes: dict[str, tuple[Any, Any]] = Field(default_factory=dict)


class PolicyDiff(BaseModel):
    """Structured diff comparing declarative YAML grants against graph grants."""

    added: list[NormalizedGrant] = Field(default_factory=list)
    removed: list[NormalizedGrant] = Field(default_factory=list)
    modified: list[GrantModification] = Field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.modified)


# ── Helpers ────────────────────────────────────────────────────────────────


def _format_pydantic_error(exc: ValidationError, *, source: str | None = None) -> tuple[str, str]:
    parts: list[str] = []
    first_field = ""
    for err in exc.errors():
        loc = ".".join(str(p) for p in err.get("loc", ()))
        if not first_field and loc:
            first_field = loc
        msg = err.get("msg", "validation error")
        parts.append(f"{loc}: {msg}" if loc else msg)
    prefix = f"Invalid policy YAML ({source}): " if source else "Invalid policy YAML: "
    return prefix + "; ".join(parts), first_field


def _register_custom_categories(spec: PolicySpec) -> None:
    for cat in spec.custom_categories:
        VOCABULARY.register_category(
            cat.name,
            aliases=cat.aliases,
            default_sensitivity=cat.default_sensitivity,
            description=cat.description,
        )


def _grant_spec_to_normalized(spec: GrantSpec) -> NormalizedGrant:
    from .grants import _derive_sensitivity

    assert spec.subject is not None
    return NormalizedGrant(
        subject=_normalize_subject(spec.subject),
        action=normalize_action(spec.action).value,
        resource=spec.resource.strip(),
        risk_level=spec.risk_level,
        sensitivity=_derive_sensitivity(spec.resource, spec.sensitivity),
        effective_from=_ensure_utc(spec.effective_from),
        effective_until=_ensure_utc(spec.effective_until),
        status=spec.status,
        step_conditions=list(spec.step_conditions or []),
    )


def _grant_node_to_normalized(node: GrantNode) -> NormalizedGrant:
    return NormalizedGrant(
        subject=_normalize_subject(node.subject),
        action=normalize_action(node.action).value,
        resource=node.resource.strip(),
        risk_level=node.risk_level,
        sensitivity=node.sensitivity,
        effective_from=_ensure_utc(node.effective_from),
        effective_until=_ensure_utc(node.effective_until),
        status=node.status,
        step_conditions=list(node.step_conditions or []),
    )


def _compute_grant_changes(
    before: NormalizedGrant,
    after: NormalizedGrant,
) -> dict[str, tuple[Any, Any]]:
    changes: dict[str, tuple[Any, Any]] = {}
    if before.action != after.action:
        changes["action"] = (before.action, after.action)
    if before.risk_level != after.risk_level:
        changes["risk_level"] = (before.risk_level.value, after.risk_level.value)
    if before.sensitivity != after.sensitivity:
        changes["sensitivity"] = (before.sensitivity, after.sensitivity)
    # Only flag effective_from when YAML explicitly specifies it (approve_grant auto-populates it)
    if after.effective_from is not None and before.effective_from != after.effective_from:
        changes["effective_from"] = (
            before.effective_from.isoformat() if before.effective_from else None,
            after.effective_from.isoformat(),
        )
    if before.effective_until != after.effective_until:
        changes["effective_until"] = (
            before.effective_until.isoformat() if before.effective_until else None,
            after.effective_until.isoformat() if after.effective_until else None,
        )
    if before.step_conditions != after.step_conditions:
        changes["step_conditions"] = (before.step_conditions, after.step_conditions)
    return changes


# ── Public API ─────────────────────────────────────────────────────────────


def parse_policy_yaml(
    yaml_str: str,
    *,
    source: str | None = None,
    register_custom_categories: bool = False,
) -> PolicySpec:
    """Parse and validate a raw ``rac.yaml`` string into a ``PolicySpec``."""
    try:
        raw_data = yaml.safe_load(yaml_str)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        col = mark.column + 1 if mark is not None else None
        loc_info = f" at line {line}, column {col}" if line is not None else ""
        src_info = f" in {source}" if source else ""
        problem = getattr(exc, "problem", None) or str(exc)
        raise PolicyValidationError(
            f"Malformed YAML{src_info}{loc_info}: {problem}",
            line=line,
        ) from exc

    if raw_data is None:
        src_info = f" ({source})" if source else ""
        raise PolicyValidationError(
            f"Empty policy YAML{src_info}: expected a YAML mapping",
            line=1,
        )
    if not isinstance(raw_data, dict):
        src_info = f" ({source})" if source else ""
        raise PolicyValidationError(
            f"Malformed policy YAML{src_info}: root document must be a mapping, "
            f"got {type(raw_data).__name__}",
            line=1,
        )

    try:
        spec = PolicySpec.model_validate(raw_data)
    except ValidationError as exc:
        msg, first_field = _format_pydantic_error(exc, source=source)
        raise PolicyValidationError(
            msg,
            field=first_field or None,
            errors=list(exc.errors()),
        ) from exc

    if register_custom_categories:
        _register_custom_categories(spec)
    return spec


def load_policy_yaml(yaml_path_or_str: str | Path) -> PolicySpec:
    """Load and validate a ``PolicySpec`` from a file ``Path`` or raw YAML string."""
    if isinstance(yaml_path_or_str, Path):
        text = yaml_path_or_str.read_text(encoding="utf-8")
        return parse_policy_yaml(text, source=str(yaml_path_or_str))

    raw = yaml_path_or_str
    if "\n" not in raw and "\r" not in raw:
        candidate = Path(raw)
        if candidate.is_file():
            return parse_policy_yaml(candidate.read_text(encoding="utf-8"), source=raw)
        if raw.endswith((".yaml", ".yml")) and ":" not in raw:
            msg = f"Policy YAML file not found: {raw}"
            raise FileNotFoundError(msg)
    return parse_policy_yaml(raw)


def import_yaml_as_proposals(
    graph: PermissionGraph,
    yaml_path: str | Path,
    proposed_by: str = "rac-yaml",
    *,
    created_by: str | None = None,
) -> list[GrantNode]:
    """Import grant declarations from ``rac.yaml`` as ``status='proposed'`` Grant Nodes.

    Registers any ``custom_categories`` declared in the YAML into ``VOCABULARY``.
    NEVER auto-approves imported grants — every imported grant requires explicit
    human approval before ``can_act`` will evaluate to ``True``.

    When the store requires onboarding runs, one run is opened per agent in the file
    (started by *created_by*) and closed at the end, unless *proposed_by* is a run already.
    """
    spec = load_policy_yaml(yaml_path)
    _register_custom_categories(spec)

    created: list[GrantNode] = []
    with ExitStack() as runs:
        run_for: dict[str, str] = {}
        for grant in spec.all_grants():
            assert grant.subject is not None
            if grant.subject not in run_for:
                run_for[grant.subject] = runs.enter_context(
                    proposer_for(graph, grant.subject, proposed_by, created_by=created_by)
                )
            created.append(_propose_spec(graph, grant, run_for[grant.subject]))
    return created


def _propose_spec(graph: PermissionGraph, grant: GrantSpec, proposer: str) -> GrantNode:
    assert grant.subject is not None
    return graph.propose_grant(
        grant.subject,
        grant.action,
        grant.resource,
        proposed_by=proposer,
        risk_level=grant.risk_level,
        evidence=grant.evidence,
        reasoning=grant.reasoning,
        sensitivity=grant.sensitivity,
        effective_from=grant.effective_from,
        effective_until=grant.effective_until,
        recommendation=grant.recommendation,
        recommendation_reasons=grant.recommendation_reasons,
        data_scope=grant.data_scope,
        step_conditions=grant.step_conditions,
    )


def export_graph_to_yaml(
    graph: PermissionGraph,
    yaml_path: str | Path | None = None,
    *,
    include_history: bool = False,
) -> str:
    """Serialize grants in *graph* to declarative ``rac.yaml`` format.

    By default exports ``approved`` and ``proposed`` grants. Pass
    ``include_history=True`` to also include ``revoked`` and ``rejected`` grants.
    If *yaml_path* is given, writes the YAML to disk and returns the YAML string.
    """
    all_grants = graph.list_grants()
    allowed_statuses = (
        {GrantStatus.APPROVED, GrantStatus.PROPOSED, GrantStatus.REVOKED, GrantStatus.REJECTED}
        if include_history
        else {GrantStatus.APPROVED, GrantStatus.PROPOSED}
    )
    selected = [g for g in all_grants if g.status in allowed_statuses]
    selected.sort(key=lambda g: (g.subject, g.resource, g.action, g.status.value))

    payload: dict[str, Any] = {
        "version": "0.2",
        "namespace": get_iri_base(),
    }

    custom_cats = [c for c in VOCABULARY.list_categories() if c.custom]
    if custom_cats:
        payload["custom_categories"] = [
            {
                "name": c.name,
                **({"aliases": list(c.aliases)} if c.aliases else {}),
                "default_sensitivity": c.default_sensitivity.value,
                **({"description": c.description} if c.description else {}),
            }
            for c in sorted(custom_cats, key=lambda c: c.name)
        ]

    grants_out: list[dict[str, Any]] = []
    for g in selected:
        entry: dict[str, Any] = {
            "subject": g.subject,
            "action": g.action,
            "resource": g.resource,
            "risk_level": g.risk_level.value,
            "status": g.status.value,
        }
        if g.sensitivity is not None:
            entry["sensitivity"] = g.sensitivity
        if g.evidence is not None:
            entry["evidence"] = g.evidence
        if g.reasoning is not None:
            entry["reasoning"] = g.reasoning
        if g.effective_from is not None:
            entry["effective_from"] = _ensure_utc(g.effective_from).isoformat()  # type: ignore[union-attr]
        if g.effective_until is not None:
            entry["effective_until"] = _ensure_utc(g.effective_until).isoformat()  # type: ignore[union-attr]
        if g.status == GrantStatus.PROPOSED and g.recommendation in ("reject", "blocked"):
            entry["recommendation"] = g.recommendation
            if g.recommendation_reasons:
                entry["recommendation_reasons"] = list(g.recommendation_reasons)
        scope = g.data_scope or g.requested_data_scope
        if scope is not None:
            dumped = scope.model_dump(mode="json", exclude_none=True)
            if not dumped.get("all_columns"):
                dumped.pop("all_columns", None)
            entry["data_scope"] = dumped
        if g.step_conditions:
            entry["step_conditions"] = list(g.step_conditions)
        grants_out.append(entry)

    payload["grants"] = grants_out
    yaml_text = yaml.safe_dump(
        payload,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )

    if yaml_path is not None:
        out_path = Path(yaml_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(yaml_text, encoding="utf-8")

    return yaml_text


def diff_yaml_against_graph(
    graph: PermissionGraph,
    yaml_path: str | Path,
) -> PolicyDiff:
    """Compare declarative grants in ``rac.yaml`` against active/proposed grants in *graph*."""
    spec = load_policy_yaml(yaml_path)

    yaml_grants = [_grant_spec_to_normalized(g) for g in spec.all_grants()]
    graph_grants = [
        _grant_node_to_normalized(g)
        for g in graph.list_grants()
        if g.status in (GrantStatus.APPROVED, GrantStatus.PROPOSED)
    ]

    yaml_by_sr: dict[tuple[str, str], list[NormalizedGrant]] = {}
    for yg in yaml_grants:
        yaml_by_sr.setdefault((yg.subject, yg.resource), []).append(yg)

    graph_by_sr: dict[tuple[str, str], list[NormalizedGrant]] = {}
    for gg in graph_grants:
        graph_by_sr.setdefault((gg.subject, gg.resource), []).append(gg)

    added: list[NormalizedGrant] = []
    removed: list[NormalizedGrant] = []
    modified: list[GrantModification] = []

    for key in sorted(set(yaml_by_sr) | set(graph_by_sr)):
        subj, res = key
        y_list = list(yaml_by_sr.get(key, []))
        g_list = list(graph_by_sr.get(key, []))

        if not g_list:
            added.extend(y_list)
            continue
        if not y_list:
            removed.extend(g_list)
            continue

        # 1. Match identical (subject, action, resource) entries first
        unmatched_y: list[NormalizedGrant] = []
        remaining_g = list(g_list)
        for yg in y_list:
            match_idx = next(
                (i for i, gg in enumerate(remaining_g) if gg.action == yg.action),
                None,
            )
            if match_idx is not None:
                gg = remaining_g.pop(match_idx)
                changes = _compute_grant_changes(gg, yg)
                if changes:
                    modified.append(
                        GrantModification(
                            subject=subj,
                            resource=res,
                            before=gg,
                            after=yg,
                            changes=changes,
                        )
                    )
            else:
                unmatched_y.append(yg)

        # 2. Pair remaining unmatched entries on the same (subject, resource) as action modifications
        unmatched_y.sort(key=lambda g: normalize_action(g.action).rank)
        remaining_g.sort(key=lambda g: normalize_action(g.action).rank)
        pair_count = min(len(unmatched_y), len(remaining_g))
        for i in range(pair_count):
            gg = remaining_g[i]
            yg = unmatched_y[i]
            modified.append(
                GrantModification(
                    subject=subj,
                    resource=res,
                    before=gg,
                    after=yg,
                    changes=_compute_grant_changes(gg, yg),
                )
            )

        if len(unmatched_y) > pair_count:
            added.extend(unmatched_y[pair_count:])
        if len(remaining_g) > pair_count:
            removed.extend(remaining_g[pair_count:])

    return PolicyDiff(added=added, removed=removed, modified=modified)


__all__ = [
    "AgentSpec",
    "CustomCategorySpec",
    "GrantModification",
    "GrantSpec",
    "NormalizedGrant",
    "PolicyDiff",
    "PolicySpec",
    "PolicyValidationError",
    "diff_yaml_against_graph",
    "export_graph_to_yaml",
    "import_yaml_as_proposals",
    "load_policy_yaml",
    "parse_policy_yaml",
]
