from __future__ import annotations

import uuid

import pyoxigraph
import pytest

from agent_rac import team_registry as tr
from agent_rac.access_check import has_access
from agent_rac.iri import corpus_iri, team_iri
from agent_rac.relations import Relation


@pytest.fixture
def store() -> pyoxigraph.Store:
    return pyoxigraph.Store()


def test_create_is_idempotent(store: pyoxigraph.Store) -> None:
    org = uuid.uuid4()
    assert tr.create_team(organisation_id=org, slug="research", name="Research", store=store) is True
    assert tr.create_team(organisation_id=org, slug="research", name="Research", store=store) is False
    assert tr.team_exists(org, "research", store=store) is True


def test_list_returns_slug_and_label(store: pyoxigraph.Store) -> None:
    org = uuid.uuid4()
    tr.create_team(organisation_id=org, slug="research", name="Research", store=store)
    assert ("research", "Research") in tr.list_teams(org, store=store)


def test_a_bad_slug_is_rejected(store: pyoxigraph.Store) -> None:
    with pytest.raises(ValueError, match="slug"):
        tr.create_team(
            organisation_id=uuid.uuid4(), slug="Research Team", name="x", store=store
        )


def test_a_user_belongs_to_two_teams_at_once(store: pyoxigraph.Store) -> None:
    org, alice = uuid.uuid4(), uuid.uuid4()
    for slug in ("research", "risk"):
        tr.create_team(organisation_id=org, slug=slug, name=slug, store=store)
        tr.assign_member(organisation_id=org, slug=slug, user_id=alice, store=store)
    assert set(tr.list_members(org, "research", store=store)) == {str(alice)}
    assert set(tr.list_members(org, "risk", store=store)) == {str(alice)}


def test_a_member_reaches_their_team_and_not_a_sibling(store: pyoxigraph.Store) -> None:
    org, alice = uuid.uuid4(), uuid.uuid4()
    for slug in ("research", "risk"):
        tr.create_team(organisation_id=org, slug=slug, name=slug, store=store)
    tr.assign_member(organisation_id=org, slug="research", user_id=alice, store=store)

    mine, theirs = uuid.uuid4(), uuid.uuid4()
    store.add(_editor(corpus_iri(mine), team_iri(org, "research")))
    store.add(_editor(corpus_iri(theirs), team_iri(org, "risk")))

    assert has_access(store, user_id=alice, object_iri=corpus_iri(mine), required=Relation.VIEWER)
    assert not has_access(
        store, user_id=alice, object_iri=corpus_iri(theirs), required=Relation.VIEWER
    )


def test_an_admin_reaches_every_team(store: pyoxigraph.Store) -> None:
    org, admin = uuid.uuid4(), uuid.uuid4()
    tr.create_team(organisation_id=org, slug=tr.ADMINS_SLUG, name="Administrators", store=store)
    tr.assign_member(organisation_id=org, slug=tr.ADMINS_SLUG, user_id=admin, store=store)
    tr.create_team(organisation_id=org, slug="research", name="Research", store=store)

    theirs = uuid.uuid4()
    store.add(_editor(corpus_iri(theirs), team_iri(org, "research")))
    assert has_access(store, user_id=admin, object_iri=corpus_iri(theirs), required=Relation.VIEWER)


def test_removing_admin_status_leaves_a_real_membership_intact(store: pyoxigraph.Store) -> None:
    """The case that rules out one edge per admin per team."""
    org, alice = uuid.uuid4(), uuid.uuid4()
    tr.create_team(organisation_id=org, slug=tr.ADMINS_SLUG, name="Administrators", store=store)
    tr.create_team(organisation_id=org, slug="research", name="Research", store=store)
    tr.assign_member(organisation_id=org, slug=tr.ADMINS_SLUG, user_id=alice, store=store)
    tr.assign_member(organisation_id=org, slug="research", user_id=alice, store=store)

    tr.remove_member(organisation_id=org, slug=tr.ADMINS_SLUG, user_id=alice, store=store)

    mine, theirs = uuid.uuid4(), uuid.uuid4()
    store.add(_editor(corpus_iri(mine), team_iri(org, "research")))
    tr.create_team(organisation_id=org, slug="risk", name="Risk", store=store)
    store.add(_editor(corpus_iri(theirs), team_iri(org, "risk")))

    assert has_access(store, user_id=alice, object_iri=corpus_iri(mine), required=Relation.VIEWER)
    assert not has_access(
        store, user_id=alice, object_iri=corpus_iri(theirs), required=Relation.VIEWER
    )


def _editor(object_iri: str, subject_iri: str) -> pyoxigraph.Quad:
    from agent_rac.invariants import GRAPH_IRI
    from agent_rac.iri import relation_iri

    return pyoxigraph.Quad(
        pyoxigraph.NamedNode(object_iri),
        pyoxigraph.NamedNode(relation_iri(Relation.EDITOR)),
        pyoxigraph.NamedNode(subject_iri),
        pyoxigraph.NamedNode(GRAPH_IRI),
    )
