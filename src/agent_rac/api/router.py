"""Decoupled FastAPI router for reviewing, modifying, and editing permissions."""

from __future__ import annotations

import inspect
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from ..exceptions import PermissionInvariantViolation
from ..grants import _ensure_utc, _normalize_subject, _resource_matches
from ..graph import PermissionGraph
from ..models import PermissionTriple
from ..vocabulary import action_satisfies, normalize_action
from .auth import (
    AuthAdapter,
    AuthPrincipal,
    create_auth_dependency,
    create_caller_id_dependency,
    default_auth_adapter,
)
from .registry import DEFAULT_CATALOG, FeatureCatalog

# ── Request bodies ─────────────────────────────────────────────────────────


class CreateUserTypeBody(BaseModel):
    name: str = Field(..., description="Slug used as role ID, e.g. 'tier1_support'")
    label: str = Field(..., description="Human-readable display name")
    feature_actions: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Map of feature_name -> list of actions",
    )


class UpdateUserTypeBody(BaseModel):
    name: str | None = Field(default=None, description="Optional new role slug (rename).")
    label: str | None = Field(default=None, description="Optional new display label.")
    feature_actions: dict[str, list[str]] = Field(
        ...,
        description="Complete replacement of feature-action assignments",
    )


class CreateResourceGroupBody(BaseModel):
    name: str = Field(..., description="Slug, e.g. 'ml-pipeline'")
    label: str = Field(..., description="Human-readable display name")
    members: list[str] = Field(default_factory=list, description="Resource paths")


class UpdateGroupMembersBody(BaseModel):
    members: list[str] = Field(..., description="Full replacement of member resource paths")


class AgentGroupPermEntry(BaseModel):
    agent: str
    actions: list[str]


class UpdateGroupAgentsBody(BaseModel):
    agent_permissions: list[AgentGroupPermEntry]


class AgentGroupPermissionEntry(BaseModel):
    group: str = Field(..., min_length=1)
    actions: list[str] = Field(default_factory=list)


class UpdateAgentGroupsBody(BaseModel):
    group_permissions: list[AgentGroupPermissionEntry] = Field(default_factory=list)


class AssignUserTypeBody(BaseModel):
    user_id: str
    user_type: str


class RevokeTripleBody(BaseModel):
    subject: str
    predicate: str
    object: str


class ProposeGrantBody(BaseModel):
    subject: str
    action: str
    resource: str
    risk_level: str = "medium"
    evidence: str | None = None
    reasoning: str | None = None
    sensitivity: str | None = None
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    proposed_by: str | None = None


class ApproveGrantBody(BaseModel):
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    ttl_seconds: int | None = None


class EditApproveGrantBody(BaseModel):
    action: str | None = None
    resource: str | None = None
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    ttl_seconds: int | None = None
    risk_level: str | None = None
    reasoning: str | None = None
    sensitivity: str | None = None


class GrantReasonBody(BaseModel):
    reason: str = ""


class SimulateAccessBody(BaseModel):
    agent: str
    action: str
    resource: str
    on_behalf_of: str | None = None
    at: datetime | None = None


# ── Default dependency helpers ─────────────────────────────────────────────


def default_caller_id(
    x_user_id: str | None = Header(default=None, alias="X-User-ID"),
) -> str:
    """Resolve caller identity from ``X-User-ID`` header (or configured local default)."""
    caller = x_user_id or os.getenv("AGENT_RAC_DEFAULT_CALLER_ID")
    if not caller:
        raise HTTPException(
            status_code=401,
            detail="Missing X-User-ID header (or set AGENT_RAC_DEFAULT_CALLER_ID for local dev).",
        )
    return caller


def _default_session() -> Any:
    return None


def _default_discover_resources(
    catalog: FeatureCatalog,
    project_root: Path | None = None,
) -> dict[str, list[str]]:
    root = project_root or Path.cwd()
    code_paths: list[str] = []
    src_root = root / "src"
    if src_root.is_dir():
        for entry in sorted(src_root.iterdir()):
            if entry.is_dir() and not entry.name.startswith(("_", ".")):
                code_paths.append(f"src/{entry.name}/")

    script_names: list[str] = []
    scripts_root = root / "scripts"
    if scripts_root.is_dir():
        for entry in sorted(scripts_root.iterdir()):
            if entry.is_file() and not entry.name.startswith("_"):
                script_names.append(entry.name)

    return {
        "table": [],
        "database": [],
        "code_path": code_paths,
        "script": script_names,
        "tool": sorted(catalog.tool_registry.keys()),
    }


# ── Router factory ─────────────────────────────────────────────────────────


def create_permissions_router(
    *,
    prefix: str = "/permissions",
    catalog: FeatureCatalog | None = None,
    get_graph: Callable[[], PermissionGraph] | None = None,
    get_caller_id: Callable[..., str] | None = None,
    get_session: Callable[..., Any] | None = None,
    discover_resources: Callable[[], dict[str, list[str]] | Awaitable[dict[str, list[str]]]]
    | None = None,
    enforce_feature_guards: bool = True,
    project_root: Path | None = None,
    auth_adapter: AuthAdapter | None = None,
) -> APIRouter:
    """Build a standalone FastAPI router for the Agent RAC admin dashboard."""
    cat = catalog or DEFAULT_CATALOG
    graph_factory = get_graph or PermissionGraph
    if auth_adapter is not None:
        principal_dep = Depends(create_auth_dependency(auth_adapter))
        caller_dep = Depends(get_caller_id or create_caller_id_dependency(auth_adapter))
    elif get_caller_id is not None:
        caller_dep = Depends(get_caller_id)

        async def _principal_from_caller(cid: str = caller_dep) -> AuthPrincipal:
            return AuthPrincipal(user_id=cid, auth_method="custom")

        principal_dep = Depends(_principal_from_caller)
    else:
        adapter = default_auth_adapter()
        principal_dep = Depends(create_auth_dependency(adapter))
        caller_dep = Depends(create_caller_id_dependency(adapter))
    session_dep = Depends(get_session or _default_session)

    router = APIRouter(prefix=prefix, tags=["permissions"])

    def _require_human_approver(principal: AuthPrincipal) -> str:
        uid = principal.user_id.strip()
        if uid.lower().startswith("agent:"):
            raise HTTPException(
                status_code=403,
                detail=f"Agents cannot approve or modify grants: {principal.user_id!r}",
            )
        return uid

    def _require_feature(caller_id: str, feature: str, action: str = "view") -> None:
        if not enforce_feature_guards:
            return
        pg = graph_factory()
        if not pg.can(f"user:{caller_id}", action, f"feature/{feature}"):
            raise HTTPException(
                status_code=403,
                detail=f"Caller '{caller_id}' lacks '{action}' on feature '{feature}'.",
            )

    def _validate_feature_actions(feature_actions: dict[str, list[str]]) -> None:
        for feature, actions in feature_actions.items():
            if feature not in cat.features:
                raise HTTPException(status_code=422, detail=f"Unknown feature '{feature}'.")
            allowed = set(cat.feature_allowed_actions.get(feature, []))
            unknown_actions = [a for a in actions if a not in cat.feature_actions]
            if unknown_actions:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Invalid action(s) for feature '{feature}': "
                        f"{', '.join(sorted(set(unknown_actions)))}."
                    ),
                )
            invalid_for_feature = [a for a in actions if a not in allowed]
            if invalid_for_feature:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Action(s) not allowed on feature '{feature}': "
                        f"{', '.join(sorted(set(invalid_for_feature)))}. "
                        f"Allowed: {', '.join(sorted(allowed)) or '(none)'}."
                    ),
                )

    # ── Graph dump ─────────────────────────────────────────────────────────

    @router.get("/graph")
    async def permission_graph_dump() -> list[dict[str, str]]:
        """Return all non-label triples across agents, users, and roles."""
        try:
            pg = graph_factory()
            subjects = pg.list_all_subjects()
            out: list[dict[str, str]] = []
            seen: set[tuple[str, str, str]] = set()
            for sub in subjects:
                name = sub["name"]
                prefix_str = sub["type"] + ":"
                subject_key = f"{prefix_str}{name}" if sub["type"] != "agent" else name
                for t in pg.get_permissions(subject_key):
                    key = (t.subject, t.predicate, t.object)
                    if key not in seen:
                        seen.add(key)
                        out.append(t.model_dump())
            return out
        except OSError:
            return []

    # ── Features ───────────────────────────────────────────────────────────

    @router.get("/features")
    async def list_features(
        user_id: str | None = Query(None, description="Resolve features for a specific user"),
        action: str | None = Query(None, description="Filter to a specific action"),
    ) -> list[dict[str, Any]]:
        """List all catalog features, optionally resolved for a user."""
        pg = graph_factory()
        base = [
            {
                "name": k,
                "label": v,
                "actions": cat.feature_actions,
                "allowed_actions": cat.feature_allowed_actions.get(k, []),
                "group": cat.feature_groups.get(k, "admin"),
            }
            for k, v in cat.features.items()
        ]
        if not user_id:
            return base
        user_features = pg.get_user_features(f"user:{user_id}", action)
        resolved: dict[str, list[str]] = {}
        for f in user_features:
            resolved.setdefault(f["feature"], []).append(f["action"])
        return [
            {
                "name": k,
                "label": cat.features.get(k, k),
                "available_actions": resolved.get(k, []),
                "group": cat.feature_groups.get(k, "admin"),
            }
            for k in cat.features
        ]

    # ── User types ─────────────────────────────────────────────────────────

    @router.get("/user-types")
    async def list_user_types() -> list[dict[str, Any]]:
        pg = graph_factory()
        rows = pg.list_user_types()
        for row in rows:
            row["is_default"] = row["name"] in cat.default_user_types
        return rows

    @router.post("/user-types", status_code=201)
    async def create_user_type(
        body: CreateUserTypeBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "user_types")
        _validate_feature_actions(body.feature_actions)
        pg = graph_factory()
        try:
            await pg.create_user_type(
                body.name,
                body.label,
                body.feature_actions,
                session,
                approver_id=caller_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        pg.set_managed_by(body.name, "admin")
        return {"status": "created", "name": body.name}

    @router.put("/user-types/{name}")
    async def update_user_type(
        name: str,
        body: UpdateUserTypeBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "user_types")
        _validate_feature_actions(body.feature_actions)
        pg = graph_factory()
        try:
            final_name = await pg.update_user_type(
                name,
                new_name=body.name,
                new_label=body.label,
                feature_actions=body.feature_actions,
                session=session,
                approver_id=caller_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        pg.set_managed_by(final_name, "admin")
        return {"status": "updated", "name": final_name}

    @router.post("/user-types/{name}/reset-to-default")
    async def reset_user_type_to_default(
        name: str,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "user_types")
        default = cat.default_user_types.get(name)
        if default is None:
            raise HTTPException(status_code=404, detail=f"No default for user type '{name}'")
        pg = graph_factory()
        await pg.update_user_type_features(name, default.features, session, approver_id=caller_id)
        pg.set_managed_by(name, "seed")
        return {"status": "reset", "name": name}

    @router.delete("/user-types/{name}", status_code=200)
    async def delete_user_type(
        name: str,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, Any]:
        _require_feature(caller_id, "user_types")
        pg = graph_factory()
        count = pg.count_users_for_role(name)
        if count > 0:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Cannot delete user type '{name}': {count} user(s) still assigned."
                    " Reassign them first."
                ),
            )
        await pg.delete_user_type(name, session, approver_id=caller_id)
        return {"status": "deleted", "name": name}

    # ── Resource member types & discovery ──────────────────────────────────

    @router.get("/resource-member-types")
    async def list_resource_member_types() -> dict[str, Any]:
        return cat.resource_member_types

    @router.get("/available-resources")
    async def list_available_resources(
        caller_id: str = caller_dep,
    ) -> dict[str, list[str]]:
        _require_feature(caller_id, "resource_groups")
        if discover_resources is not None:
            res = discover_resources()
            if inspect.isawaitable(res):
                return await res
            return res
        return _default_discover_resources(cat, project_root=project_root)

    # ── Resource groups ────────────────────────────────────────────────────

    @router.get("/resource-groups")
    async def list_resource_groups(
        caller_id: str = caller_dep,
    ) -> list[dict[str, Any]]:
        _require_feature(caller_id, "resource_groups")
        return graph_factory().list_resource_groups()

    @router.post("/resource-groups", status_code=201)
    async def create_resource_group(
        body: CreateResourceGroupBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "resource_groups")
        pg = graph_factory()
        await pg.create_resource_group(
            body.name,
            body.label,
            body.members,
            session,
            approver_id=caller_id,
        )
        return {"status": "created", "name": body.name}

    @router.put("/resource-groups/{name}/members")
    async def update_group_members(
        name: str,
        body: UpdateGroupMembersBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "resource_groups")
        pg = graph_factory()
        await pg.update_group_members(name, body.members, session, approver_id=caller_id)
        return {"status": "updated", "name": name}

    @router.put("/resource-groups/{name}/agents")
    async def update_group_agents(
        name: str,
        body: UpdateGroupAgentsBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "resource_groups")
        pg = graph_factory()
        await pg.set_agent_group_permissions(
            name,
            [e.model_dump() for e in body.agent_permissions],
            session,
            approver_id=caller_id,
        )
        return {"status": "updated", "name": name}

    @router.delete("/resource-groups/{name}", status_code=200)
    async def delete_resource_group(
        name: str,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "resource_groups")
        pg = graph_factory()
        groups = pg.list_resource_groups()
        group = next((g for g in groups if g["name"] == name), None)
        if group and group.get("agents"):
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Cannot delete group '{name}': agents are still assigned."
                    " Remove agent permissions first."
                ),
            )
        await pg.delete_resource_group(name, session, approver_id=caller_id)
        return {"status": "deleted", "name": name}

    # ── Agent access ───────────────────────────────────────────────────────

    @router.get("/agents")
    async def list_agents(caller_id: str = caller_dep) -> list[str]:
        _require_feature(caller_id, "resource_groups")
        return graph_factory().list_agents()

    @router.get("/agents/{agent_id}/groups")
    async def get_agent_group_permissions(
        agent_id: str,
        caller_id: str = caller_dep,
    ) -> list[dict[str, Any]]:
        _require_feature(caller_id, "resource_groups")
        return graph_factory().list_agent_group_permissions(agent_id)

    @router.put("/agents/{agent_id}/groups")
    async def update_agent_group_permissions(
        agent_id: str,
        body: UpdateAgentGroupsBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, Any]:
        _require_feature(caller_id, "resource_groups")
        pg = graph_factory()
        for entry in body.group_permissions:
            await pg.set_agent_group_permissions(
                entry.group,
                [{"agent": agent_id, "actions": entry.actions}],
                session,
                approver_id=caller_id,
            )
        return {
            "status": "updated",
            "agent": agent_id,
            "groups_updated": len(body.group_permissions),
        }

    # ── User type assignment ───────────────────────────────────────────────

    @router.post("/users/assign-type")
    async def assign_user_type(
        body: AssignUserTypeBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "user_management", "add")
        pg = graph_factory()
        await pg.assign_role(body.user_id, body.user_type, session, approver_id=caller_id)
        return {"status": "assigned", "user_id": body.user_id, "user_type": body.user_type}

    @router.delete("/users/{user_id}/type/{user_type}")
    async def revoke_user_type(
        user_id: str,
        user_type: str,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "user_management", "delete")
        pg = graph_factory()
        await pg.revoke_role(user_id, user_type, session, approver_id=caller_id)
        return {"status": "revoked", "user_id": user_id, "user_type": user_type}

    # ── Triple revoke ──────────────────────────────────────────────────────

    @router.post("/triple/revoke")
    async def revoke_triple(
        body: RevokeTripleBody,
        session: Any = session_dep,
        caller_id: str = caller_dep,
    ) -> dict[str, str]:
        _require_feature(caller_id, "user_types")
        pg = graph_factory()
        triple = PermissionTriple(
            subject=body.subject,
            predicate=body.predicate,
            object=body.object,
        )
        await pg.revoke_triple(triple, session, approver_id=caller_id)
        return {"status": "revoked"}

    # ── Temporal Grants & Approval Lifecycle (v0.2) ────────────────────────

    @router.get("/grants")
    async def list_grants(
        status: str | None = Query(default=None, description="Filter by grant status"),
        subject: str | None = Query(default=None, description="Filter by subject"),
        risk_level: str | None = Query(default=None, description="Filter by risk level"),
        as_of: datetime | None = Query(
            default=None, description="ISO-8601 timestamp for point-in-time view"
        ),
        _principal: AuthPrincipal = principal_dep,
    ) -> list[dict[str, Any]]:
        pg = graph_factory()
        try:
            grants = pg.list_grants(
                status=status,
                subject=subject,
                risk_level=risk_level,
                as_of=as_of,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return [g.model_dump(mode="json") for g in grants]

    @router.post("/grants/propose", status_code=201)
    async def propose_grant(
        body: ProposeGrantBody,
        principal: AuthPrincipal = principal_dep,
    ) -> dict[str, Any]:
        pg = graph_factory()
        proposer = body.proposed_by or principal.user_id
        try:
            node = pg.propose_grant(
                body.subject,
                body.action,
                body.resource,
                proposed_by=proposer,
                risk_level=body.risk_level,
                evidence=body.evidence,
                reasoning=body.reasoning,
                sensitivity=body.sensitivity,
                effective_from=body.effective_from,
                effective_until=body.effective_until,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return node.model_dump(mode="json")

    @router.post("/grants/{grant_id}/approve")
    async def approve_grant(
        grant_id: str,
        body: ApproveGrantBody = Body(default_factory=ApproveGrantBody),
        principal: AuthPrincipal = principal_dep,
    ) -> dict[str, Any]:
        approver_id = _require_human_approver(principal)
        pg = graph_factory()
        try:
            node = pg.approve_grant(
                grant_id,
                approver_id,
                effective_from=body.effective_from,
                effective_until=body.effective_until,
                ttl_seconds=body.ttl_seconds,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (PermissionInvariantViolation, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return node.model_dump(mode="json")

    @router.post("/grants/{grant_id}/edit-approve")
    async def edit_approve_grant(
        grant_id: str,
        body: EditApproveGrantBody = Body(default_factory=EditApproveGrantBody),
        principal: AuthPrincipal = principal_dep,
    ) -> dict[str, Any]:
        approver_id = _require_human_approver(principal)
        pg = graph_factory()
        try:
            node = pg.edit_and_supersede_grant(
                grant_id,
                approver_id,
                action=body.action,
                resource=body.resource,
                effective_from=body.effective_from,
                effective_until=body.effective_until,
                ttl_seconds=body.ttl_seconds,
                risk_level=body.risk_level,
                reasoning=body.reasoning,
                sensitivity=body.sensitivity,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (PermissionInvariantViolation, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return node.model_dump(mode="json")

    @router.post("/grants/{grant_id}/reject")
    async def reject_grant(
        grant_id: str,
        body: GrantReasonBody = Body(default_factory=GrantReasonBody),
        principal: AuthPrincipal = principal_dep,
    ) -> dict[str, Any]:
        reviewer_id = _require_human_approver(principal)
        pg = graph_factory()
        try:
            node = pg.reject_grant(grant_id, reviewer_id, reason=body.reason)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return node.model_dump(mode="json")

    @router.post("/grants/{grant_id}/revoke")
    async def revoke_grant(
        grant_id: str,
        body: GrantReasonBody = Body(default_factory=GrantReasonBody),
        principal: AuthPrincipal = principal_dep,
    ) -> dict[str, Any]:
        revoker_id = _require_human_approver(principal)
        pg = graph_factory()
        try:
            node = pg.revoke_grant(grant_id, revoker_id, reason=body.reason)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return node.model_dump(mode="json")

    @router.get("/grants/{grant_id}/history")
    async def get_grant_history(
        grant_id: str,
        _principal: AuthPrincipal = principal_dep,
    ) -> list[dict[str, Any]]:
        pg = graph_factory()
        chain = pg.get_supersedes_chain(grant_id)
        if not chain:
            raise HTTPException(status_code=404, detail=f"Grant not found: {grant_id!r}")
        return [g.model_dump(mode="json") for g in chain]

    @router.post("/simulate")
    async def simulate_access(
        body: SimulateAccessBody,
        _principal: AuthPrincipal = principal_dep,
    ) -> dict[str, Any]:
        pg = graph_factory()
        eval_time = _ensure_utc(body.at or datetime.now(UTC))
        try:
            allowed = pg.can_act(
                body.agent,
                body.action,
                body.resource,
                on_behalf_of=body.on_behalf_of,
                at=eval_time,
            )
            req_action = normalize_action(body.action)
            norm_agent = _normalize_subject(body.agent)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        matching = [
            g.model_dump(mode="json")
            for g in pg.list_grants(subject=norm_agent)
            if g.is_active_at(eval_time)
            and action_satisfies(g.action, req_action)
            and _resource_matches(g.resource, body.resource)
        ]
        return {
            "allowed": allowed,
            "agent": body.agent,
            "action": body.action,
            "resource": body.resource,
            "on_behalf_of": body.on_behalf_of,
            "at": eval_time.isoformat(),
            "matching_grants": matching,
        }

    return router
