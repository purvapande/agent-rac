"""An admin-managed type that held ``user_management`` keeps user administration.

The guard used to ask only for ``view``; now assign asks for ``add`` and revoke
asks for ``delete``. ``seed_user_types_from_defaults`` skips
``perm:managedBy="admin"`` types on purpose, so without this backfill every
deployment where an administrator edited ``manager`` or ``superadmin`` in the
panel 403s on both routes.
"""

from __future__ import annotations

import pytest

from agent_rac import PermissionGraph
from agent_rac.seeder import backfill_user_management_actions


@pytest.fixture
def _no_invariants(monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_rac import graph as graph_mod

    monkeypatch.setattr(graph_mod, "run_all_invariants", lambda _: None)


async def _admin_managed_view_only(pg: PermissionGraph) -> None:
    """A human-edited type holding ``user_management`` with ``view`` alone."""
    from unittest.mock import MagicMock

    await pg.create_user_type(
        "panel_manager",
        "Panel Manager",
        {"user_management": ["view"]},
        MagicMock(),
        approver_id="admin",
    )
    pg.set_managed_by("panel_manager", "admin")


@pytest.mark.usefixtures("oxigraph_tmp_path", "_no_invariants")
@pytest.mark.asyncio
async def test_admin_managed_view_only_type_gets_all_three_actions() -> None:
    pg = PermissionGraph()
    await _admin_managed_view_only(pg)
    assert pg.can("role:panel_manager", "add", "feature/user_management") is False
    assert pg.can("role:panel_manager", "delete", "feature/user_management") is False

    added = backfill_user_management_actions(pg.store)

    assert added == 2
    for action in ("view", "add", "delete"):
        assert pg.can("role:panel_manager", action, "feature/user_management") is True
    # The backfill restores rights; it does not claim the type back for the seeder.
    assert pg.managed_by("panel_manager") == "admin"


@pytest.mark.usefixtures("oxigraph_tmp_path", "_no_invariants")
@pytest.mark.asyncio
async def test_backfill_is_idempotent() -> None:
    pg = PermissionGraph()
    await _admin_managed_view_only(pg)

    assert backfill_user_management_actions(pg.store) == 2
    assert backfill_user_management_actions(pg.store) == 0


@pytest.mark.usefixtures("oxigraph_tmp_path", "_no_invariants")
@pytest.mark.asyncio
async def test_a_type_without_user_management_is_untouched() -> None:
    """Rights are restored, not handed out — a non-holder stays a non-holder."""
    from unittest.mock import MagicMock

    pg = PermissionGraph()
    await pg.create_user_type(
        "reader",
        "Reader",
        {"audit_view": ["view"]},
        MagicMock(),
        approver_id="admin",
    )

    backfill_user_management_actions(pg.store)

    for action in ("view", "add", "delete"):
        assert pg.can("role:reader", action, "feature/user_management") is False
