"""D-149 — three property paths decide every access question."""

from __future__ import annotations

import uuid

import pytest

from agent_rac import access_tuples, iri
from agent_rac.graph import PermissionGraph
from agent_rac.relations import Relation


@pytest.fixture
def store(tmp_path):
    PermissionGraph.reset_store_for_tests()
    pg = PermissionGraph(store_path=tmp_path / "oxi")
    yield pg.store
    PermissionGraph.reset_store_for_tests()


def _member_of(store, user_id, org_id) -> None:
    import pyoxigraph

    from agent_rac.invariants import GRAPH_IRI

    store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(iri.user_iri(user_id)),
            pyoxigraph.NamedNode(iri.member_of_iri()),
            pyoxigraph.NamedNode(iri.org_iri(org_id)),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )


@pytest.mark.asyncio
async def test_org_grant_reaches_every_member(store) -> None:
    """THE change request: a corpus granted to the org is reachable by an
    org member who did not create it."""
    from agent_rac.access_check import has_access

    user, org, corpus = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    _member_of(store, user, org)
    await access_tuples.grant(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.EDITOR,
        subject_iri=iri.org_iri(org),
        store=store,
    )
    assert has_access(
        store, user_id=user, object_iri=iri.corpus_iri(corpus), required=Relation.EDITOR
    )


@pytest.mark.asyncio
async def test_a_stranger_is_denied(store) -> None:
    from agent_rac.access_check import has_access

    outsider, org, corpus = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await access_tuples.grant(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.EDITOR,
        subject_iri=iri.org_iri(org),
        store=store,
    )
    denied = has_access(
        store, user_id=outsider, object_iri=iri.corpus_iri(corpus), required=Relation.VIEWER
    )
    assert denied is False, (
        f"has_access returned {denied!r} for a stranger. A truthy wrapper object "
        "(pyoxigraph.QueryBoolean) that was never converted would read as 'allowed'."
    )


@pytest.mark.asyncio
async def test_direct_user_grant_needs_no_membership(store) -> None:
    from agent_rac.access_check import has_access

    user, corpus = uuid.uuid4(), uuid.uuid4()
    await access_tuples.grant(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.OWNER,
        subject_iri=iri.user_iri(user),
        store=store,
    )
    assert has_access(
        store, user_id=user, object_iri=iri.corpus_iri(corpus), required=Relation.EDITOR
    )


@pytest.mark.asyncio
async def test_viewer_cannot_edit(store) -> None:
    from agent_rac.access_check import has_access

    user, corpus = uuid.uuid4(), uuid.uuid4()
    await access_tuples.grant(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.VIEWER,
        subject_iri=iri.user_iri(user),
        store=store,
    )
    assert has_access(
        store, user_id=user, object_iri=iri.corpus_iri(corpus), required=Relation.VIEWER
    )
    assert not has_access(
        store, user_id=user, object_iri=iri.corpus_iri(corpus), required=Relation.EDITOR
    )


@pytest.mark.asyncio
async def test_extraction_inherits_its_corpus(store) -> None:
    from agent_rac.access_check import has_access

    user, org, corpus, extraction = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    _member_of(store, user, org)
    await access_tuples.grant(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.EDITOR,
        subject_iri=iri.org_iri(org),
        store=store,
    )
    await access_tuples.set_parent(
        child_iri=iri.extraction_iri(extraction), parent=iri.corpus_iri(corpus), store=store
    )
    assert has_access(
        store, user_id=user, object_iri=iri.extraction_iri(extraction), required=Relation.EDITOR
    )


@pytest.mark.asyncio
async def test_public_grant_reaches_anyone(store) -> None:
    from agent_rac.access_check import has_access

    # D-149 — publishing is for graphs and dictionaries; ``grant`` now refuses
    # a public grant on a corpus (its documents would become cross-tenant
    # readable). The property under test is the public BRANCH of the check, so
    # it moves to a publishable object rather than being deleted.
    stranger, dictionary = uuid.uuid4(), uuid.uuid4()
    await access_tuples.grant(
        object_iri=iri.dictionary_iri(dictionary),
        relation=Relation.VIEWER,
        subject_iri=iri.public_iri(),
        store=store,
    )
    assert has_access(
        store,
        user_id=stranger,
        object_iri=iri.dictionary_iri(dictionary),
        required=Relation.VIEWER,
    )


@pytest.mark.asyncio
async def test_assert_access_raises_lookup_error_not_permission_error(store) -> None:
    """404, never 403 — existence must not leak across tenants."""
    from agent_rac.access_check import assert_access

    with pytest.raises(LookupError):
        assert_access(
            user_id=uuid.uuid4(),
            object_iri=iri.corpus_iri(uuid.uuid4()),
            required=Relation.VIEWER,
            store=store,
        )


@pytest.mark.asyncio
async def test_a_store_failure_denies_rather_than_admits(store) -> None:
    """No fail-soft. An unavailable store must not answer 'yes', and must not
    silently answer 'no' either — it raises, so the surface 5xxs honestly."""
    from agent_rac import access_check

    class _Broken:
        def query(self, *_a, **_k):
            raise RuntimeError("store down")

    with pytest.raises(RuntimeError):
        access_check.has_access(
            _Broken(),
            user_id=uuid.uuid4(),
            object_iri=iri.corpus_iri(uuid.uuid4()),
            required=Relation.VIEWER,
        )
