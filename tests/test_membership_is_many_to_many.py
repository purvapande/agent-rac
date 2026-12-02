"""A restart must not rewrite team membership from ``users.team``.

``seed_all_users`` re-derived the team edge from that one column on every
application startup. The sync is add-only, so an EXTRA assignment survived
— what did not survive was a REMOVAL: taking a user out of the team their
column still named put them straight back in on the next boot, with nothing
logged and no error. A single column cannot express "belongs to any number
of teams", so anything derived from it is wrong the moment a second team,
or a revocation, exists.
"""

from __future__ import annotations

import inspect
import uuid
from typing import Any

import pyoxigraph
import pytest

from agent_rac import membership_sync
from agent_rac import team_registry as tr


def test_seed_no_longer_takes_a_team() -> None:
    params = inspect.signature(membership_sync.seed_user_membership).parameters
    assert "team" not in params, "the column is gone; the org edge is all this writes"


def test_a_restart_does_not_delete_an_assignment() -> None:
    store = pyoxigraph.Store()
    org, alice = uuid.uuid4(), uuid.uuid4()
    tr.create_team(organisation_id=org, slug=tr.ADMINS_SLUG, name="Admins", store=store)
    tr.create_team(organisation_id=org, slug="research", name="Research", store=store)
    tr.assign_member(organisation_id=org, slug="research", user_id=alice, store=store)

    membership_sync.seed_user_membership(store, str(alice), str(org))

    assert str(alice) in tr.list_members(org, "research", store=store)


def test_a_user_belongs_to_more_than_one_team() -> None:
    """What the single column could not express in the first place."""
    store = pyoxigraph.Store()
    org, alice = uuid.uuid4(), uuid.uuid4()
    for slug in ("research", "platform"):
        tr.create_team(organisation_id=org, slug=slug, name=slug, store=store)
        tr.assign_member(organisation_id=org, slug=slug, user_id=alice, store=store)

    membership_sync.seed_user_membership(store, str(alice), str(org))

    assert str(alice) in tr.list_members(org, "research", store=store)
    assert str(alice) in tr.list_members(org, "platform", store=store)


class _Rows:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    def all(self) -> list[tuple[Any, ...]]:
        return self._rows


class _UsersTable:
    """One ``users`` row, projected to whatever columns the SELECT names.

    Shaped from the statement rather than hardcoded so the test exercises the
    real ``seed_all_users`` before AND after the column is dropped — a stub
    that returned a fixed tuple would fail on arity and prove nothing about
    behaviour.
    """

    def __init__(self, **columns: Any) -> None:
        self._columns = columns

    async def execute(self, stmt: Any) -> _Rows:
        names = [d["name"] for d in stmt.column_descriptions]
        return _Rows([tuple(self._columns[name] for name in names)])


@pytest.mark.asyncio
async def test_a_restart_does_not_resurrect_a_removed_assignment() -> None:
    """The startup sync must not put back someone an admin took out.

    ``users.team`` still names ``research`` — it is the only team it can name.
    Re-deriving the edge from it undoes the revocation on every boot.
    """
    store = pyoxigraph.Store()
    org, alice = uuid.uuid4(), uuid.uuid4()
    tr.create_team(organisation_id=org, slug="research", name="Research", store=store)
    tr.assign_member(organisation_id=org, slug="research", user_id=alice, store=store)
    tr.remove_member(organisation_id=org, slug="research", user_id=alice, store=store)

    await membership_sync.seed_all_users(
        store, _UsersTable(id=alice, organisation_id=org, team="research")
    )

    assert str(alice) not in tr.list_members(org, "research", store=store)
