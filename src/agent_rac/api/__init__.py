"""Optional FastAPI admin API for Agent RAC."""

from .registry import DEFAULT_CATALOG, FeatureCatalog, UserTypeDefault
from .router import create_permissions_router

__all__ = [
    "DEFAULT_CATALOG",
    "FeatureCatalog",
    "UserTypeDefault",
    "create_permissions_router",
]
