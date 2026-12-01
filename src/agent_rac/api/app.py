"""Standalone FastAPI application for the Agent RAC Admin Dashboard."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from ..graph import PermissionGraph
from ..seeder import seed_user_types_from_defaults
from .auth import AuthAdapter, create_caller_id_dependency, default_auth_adapter
from .registry import DEFAULT_CATALOG, FeatureCatalog
from .router import create_permissions_router


def create_app(
    *,
    catalog: FeatureCatalog | None = None,
    enforce_feature_guards: bool = True,
    auth_adapter: AuthAdapter | None = None,
) -> FastAPI:
    """Create a standalone FastAPI app serving the permissions admin API."""
    cat = catalog or DEFAULT_CATALOG
    adapter = auth_adapter or default_auth_adapter()
    caller_id_dep = create_caller_id_dependency(adapter)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        pg = PermissionGraph()
        await seed_user_types_from_defaults(
            pg.store,
            None,
            pg=pg,
            default_user_types=cat.default_user_types,
            feature_registry=cat.features,
            feature_allowed_actions=cat.feature_allowed_actions,
        )
        yield

    application = FastAPI(
        title="Agent RAC Admin API",
        version="0.1.0",
        lifespan=_lifespan,
    )

    origins = [
        o.strip()
        for o in os.getenv("AGENT_RAC_CORS_ORIGINS", "http://localhost:3000,http://localhost:3002").split(",")
        if o.strip()
    ]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(
        create_permissions_router(
            prefix="/api/permissions",
            catalog=cat,
            enforce_feature_guards=enforce_feature_guards,
            auth_adapter=adapter,
        )
    )

    @application.get("/api/features")
    async def current_user_features(
        caller_id: str = Depends(caller_id_dep),
    ) -> list[dict[str, Any]]:
        """Resolve features for the active caller (used by the dashboard shell)."""
        pg = PermissionGraph()
        user_features = pg.get_user_features(f"user:{caller_id}")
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

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return application


app = create_app()
