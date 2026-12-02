"""D-149 — the relation closure and the sole writer of access tuples."""

from __future__ import annotations

import uuid

import pytest


def test_closure_is_derived_from_the_enum_order() -> None:
    """viewer admits owner+editor+viewer; owner admits only owner.

    Derived from ``Relation``'s declaration order, so adding a relation cannot
    leave a hand-kept closure table behind.
    """
    from agent_rac.relations import Relation

    assert Relation.closure(Relation.VIEWER) == (Relation.OWNER, Relation.EDITOR, Relation.VIEWER)
    assert Relation.closure(Relation.EDITOR) == (Relation.OWNER, Relation.EDITOR)
    assert Relation.closure(Relation.OWNER) == (Relation.OWNER,)


def test_closure_covers_every_member() -> None:
    from agent_rac.relations import Relation

    for member in Relation:
        assert Relation.closure(member)[-1] == member


def test_iris_are_distinct_per_object_type() -> None:
    from agent_rac import iri

    same = uuid.uuid4()
    assert iri.corpus_iri(same) != iri.extraction_iri(same)
    assert iri.corpus_iri(same).endswith(f"/corpus/{same}")


@pytest.mark.asyncio
async def test_grant_then_check_round_trips(tmp_path) -> None:
    from agent_rac import access_tuples, iri
    from agent_rac.graph import PermissionGraph
    from agent_rac.relations import Relation

    PermissionGraph.reset_store_for_tests()
    pg = PermissionGraph(store_path=tmp_path / "oxi")

    corpus, org = uuid.uuid4(), uuid.uuid4()
    await access_tuples.grant(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.EDITOR,
        subject_iri=iri.org_iri(org),
        store=pg.store,
    )
    assert access_tuples.has_tuple(
        pg.store, iri.corpus_iri(corpus), Relation.EDITOR, iri.org_iri(org)
    )

    await access_tuples.revoke(
        object_iri=iri.corpus_iri(corpus),
        relation=Relation.EDITOR,
        subject_iri=iri.org_iri(org),
        store=pg.store,
    )
    assert not access_tuples.has_tuple(
        pg.store, iri.corpus_iri(corpus), Relation.EDITOR, iri.org_iri(org)
    )
    PermissionGraph.reset_store_for_tests()


@pytest.mark.asyncio
async def test_set_parent_writes_the_inheritance_edge(tmp_path) -> None:
    """``perm:parent`` is written by the same gate, not by a bespoke helper."""
    import pyoxigraph

    from agent_rac import access_tuples, iri
    from agent_rac.graph import PermissionGraph
    from agent_rac.invariants import GRAPH_IRI

    PermissionGraph.reset_store_for_tests()
    pg = PermissionGraph(store_path=tmp_path / "oxi")

    corpus, extraction = uuid.uuid4(), uuid.uuid4()
    await access_tuples.set_parent(
        child_iri=iri.extraction_iri(extraction),
        parent=iri.corpus_iri(corpus),
        store=pg.store,
    )
    assert any(
        pg.store.quads_for_pattern(
            pyoxigraph.NamedNode(iri.extraction_iri(extraction)),
            pyoxigraph.NamedNode(iri.parent_iri()),
            pyoxigraph.NamedNode(iri.corpus_iri(corpus)),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )
    PermissionGraph.reset_store_for_tests()


# ==========================================================================
# D-40's ``access_id`` → the D-149 subject it names
#
# Asserted by REACHABILITY, not by string equality. A mapping that returns a
# well-formed IRI no ``perm:memberOf*`` walk arrives at reads correct and
# grants nobody anything — which is the same failure mode as a gate with no
# tuples at all, only harder to see. Each case below grants through the real
# helper and then asks ``has_access`` the question the router asks.
# ==========================================================================


class _OrganisationTable:
    """Stands in for ``organisations``.

    ``grant_for_access_id`` asks the table whether a bare-UUID ``access_id`` is
    an organisation rather than guessing, because a wrong answer in EITHER
    direction is a lockout: the grant lands on a subject nobody reaches.
    """

    def __init__(self, org_ids: set[uuid.UUID]) -> None:
        self._org_ids = org_ids

    async def execute(self, statement, *_a: object, **_k: object):
        from types import SimpleNamespace

        wanted = statement.whereclause.right.value
        rows = [(wanted,)] if wanted in self._org_ids else []
        return SimpleNamespace(first=lambda: rows[0] if rows else None)


@pytest.fixture
def store(tmp_path):
    from agent_rac.graph import PermissionGraph

    # Restore the cached store rather than leaving it None: the next
    # consumer would otherwise reopen the session-wide embedded store
    # path, and RocksDB refuses ("lock hold by current process")
    # because this process still holds it.
    previous = PermissionGraph._store
    PermissionGraph._store = None
    yield PermissionGraph(store_path=tmp_path / "oxi").store
    PermissionGraph._store = previous


async def _grant_owner(session, store, *, dictionary_id, access_id: str) -> str:
    from agent_rac import access_tuples, iri
    from agent_rac.relations import Relation

    async def _is_org(sess: _OrganisationTable, raw_id: str) -> bool:
        try:
            return uuid.UUID(raw_id) in sess._org_ids
        except (ValueError, AttributeError, TypeError):
            return False

    return await access_tuples.grant_for_access_id(
        session,
        object_iri=iri.dictionary_iri(dictionary_id),
        relation=Relation.OWNER,
        access_id=access_id,
        store=store,
        is_organisation_fn=_is_org,
    )


def _can_read(store, *, user_id, dictionary_id) -> bool:
    from agent_rac import iri
    from agent_rac.access_check import has_access
    from agent_rac.relations import Relation

    return has_access(
        store,
        user_id=user_id,
        object_iri=iri.dictionary_iri(dictionary_id),
        required=Relation.VIEWER,
    )


@pytest.mark.asyncio
async def test_a_user_access_id_reaches_that_user_and_nobody_else(store) -> None:
    owner, stranger, dictionary = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await _grant_owner(
        _OrganisationTable(set()), store, dictionary_id=dictionary, access_id=str(owner)
    )

    assert _can_read(store, user_id=owner, dictionary_id=dictionary)
    assert not _can_read(store, user_id=stranger, dictionary_id=dictionary)


@pytest.mark.asyncio
async def test_an_org_access_id_reaches_every_member_of_that_org(store) -> None:
    """The bare-UUID branch that the string alone cannot decide.

    Same shape as the test above — a bare UUID — and the opposite subject. If
    ``grant_for_access_id`` guessed ``user`` here, the org's members would all
    be denied a dictionary scoped to their own organisation.
    """
    from agent_rac.membership_sync import seed_user_membership

    member, outsider = uuid.uuid4(), uuid.uuid4()
    org, other_org, dictionary = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    seed_user_membership(store, str(member), str(org))
    seed_user_membership(store, str(outsider), str(other_org))

    await _grant_owner(
        _OrganisationTable({org}), store, dictionary_id=dictionary, access_id=str(org)
    )

    assert _can_read(store, user_id=member, dictionary_id=dictionary)
    assert not _can_read(store, user_id=outsider, dictionary_id=dictionary)


@pytest.mark.asyncio
async def test_a_team_access_id_reaches_that_team(store) -> None:
    """``{org_uuid}__{slug}`` — the composite key ``team_registry`` writes."""
    from agent_rac import team_registry

    member, outsider = uuid.uuid4(), uuid.uuid4()
    org, dictionary = uuid.uuid4(), uuid.uuid4()
    for slug, user_id in (("default", member), ("other", outsider)):
        team_registry.create_team(
            organisation_id=org, slug=slug, name=slug, store=store
        )
        team_registry.assign_member(
            organisation_id=org, slug=slug, user_id=user_id, store=store
        )

    await _grant_owner(
        _OrganisationTable(set()),
        store,
        dictionary_id=dictionary,
        access_id=f"{org}__default",
    )

    assert _can_read(store, user_id=member, dictionary_id=dictionary)
    assert not _can_read(store, user_id=outsider, dictionary_id=dictionary)


@pytest.mark.asyncio
async def test_community_reaches_anyone(store) -> None:
    """D-149 replaces the ``'COMMUNITY'`` sentinel with ``public_iri``.

    A starter seed is community-scoped, so getting this wrong makes every
    fresh clone's seed picker empty for every user.
    """
    from agent_rac import iri

    dictionary = uuid.uuid4()
    subject = await _grant_owner(
        _OrganisationTable(set()),
        store,
        dictionary_id=dictionary,
        access_id="COMMUNITY",
    )

    assert subject == iri.public_iri()
    assert _can_read(store, user_id=uuid.uuid4(), dictionary_id=dictionary)


@pytest.mark.asyncio
async def test_the_community_literal_is_not_a_second_copy() -> None:
    """One spelling of the sentinel, shared with ``build_accessible_ids``."""
    from agent_rac import access_query, iri

    assert iri.subject_iri_for_access_id(access_query.COMMUNITY) == iri.public_iri()


def test_a_team_access_id_names_the_team_it_spells() -> None:
    """The team branch of ``subject_iri_for_access_id``, asserted literally.

    Only the ``COMMUNITY`` branch was covered, so the rewrite that added this
    one shipped untested — and it is the branch where a wrong answer is
    invisible: the grant lands on an IRI no ``perm:memberOf`` walk reaches, and
    "nobody can see this corpus" is indistinguishable from "nobody was granted
    it". The expected strings are spelled out rather than built from
    ``team_iri``, which would only assert the function equals itself.
    """
    from agent_rac import iri

    org = "8f14e45f-ceea-467a-9c2b-1e5d7f6a3b21"

    assert (
        iri.subject_iri_for_access_id(f"{org}__research")
        == f"urn:agent-rac/team/{org}__research"
    )
    # The implicit team every org has had since D-40 — same shape, no special case.
    assert (
        iri.subject_iri_for_access_id(f"{org}__default")
        == f"urn:agent-rac/team/{org}__default"
    )
    # Split once: a separator inside the slug belongs to the slug. Splitting
    # greedily would drop "__eu" and silently name a different team.
    assert (
        iri.subject_iri_for_access_id(f"{org}__research__eu")
        == f"urn:agent-rac/team/{org}__research__eu"
    )
    # A team key is decidable from the string, so the caller's organisation
    # lookup — which only disambiguates a BARE uuid — must not reach it.
    assert iri.subject_iri_for_access_id(
        f"{org}__research", is_organisation=True
    ) == f"urn:agent-rac/team/{org}__research"


@pytest.mark.asyncio
async def test_revoke_of_an_absent_grant_is_a_no_op(tmp_path) -> None:
    from agent_rac import access_tuples, iri
    from agent_rac.graph import PermissionGraph
    from agent_rac.relations import Relation

    PermissionGraph.reset_store_for_tests()
    pg = PermissionGraph(store_path=tmp_path / "oxi")

    await access_tuples.revoke(
        object_iri=iri.corpus_iri(uuid.uuid4()),
        relation=Relation.VIEWER,
        subject_iri=iri.user_iri(uuid.uuid4()),
        store=pg.store,
    )
    PermissionGraph.reset_store_for_tests()


def test_default_team_key_has_one_derivation() -> None:
    """D-149 plan 5 — nobody may hand-format the default team key.

    Corpus creation, corpus re-scoping and the backfill each built
    ``f"{org}__default"`` themselves. They agreed, but nothing made them agree:
    change the convention in one and a corpus granted by that path becomes
    unreachable through the others — grant and lookup both looking correct in
    isolation. Population is the source tree, so a fourth site fails on arrival.
    """
    import re
    from pathlib import Path

    src = Path(__file__).resolve().parents[2] / "src"
    scripts = Path(__file__).resolve().parents[2] / "scripts"
    allowed = {"agent_framework/permissions/iri.py"}

    offenders: list[str] = []
    for root in (src, scripts):
        for path in root.rglob("*.py"):
            try:
                rel = path.relative_to(src).as_posix()
            except ValueError:
                rel = f"scripts/{path.name}"
            if rel in allowed:
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                if re.search(r'f"[^"]*__default|\'[^\']*__default', line):
                    offenders.append(f"{rel}:{lineno}")
    assert offenders == [], (
        "these build the default team key by hand; call "
        f"iri.default_team_iri(organisation_id): {offenders}"
    )


@pytest.mark.asyncio
async def test_public_may_not_be_granted_on_a_corpus(tmp_path) -> None:
    """D-149 — publishing is for graphs and dictionaries, not corpora.

    A public corpus makes every document underneath it cross-tenant readable.
    Refused at the writer rather than left representable: nothing downstream
    would flag it, because a public grant is a perfectly valid tuple and every
    access assertion would keep passing.
    """
    import uuid as _uuid

    from agent_rac import access_tuples, iri
    from agent_rac.graph import PermissionGraph
    from agent_rac.relations import Relation

    PermissionGraph.reset_store_for_tests()
    store = PermissionGraph(store_path=tmp_path / "oxi").store

    with pytest.raises(ValueError, match="only graphs and dictionaries"):
        await access_tuples.grant(
            object_iri=iri.corpus_iri(_uuid.uuid4()),
            relation=Relation.VIEWER,
            subject_iri=iri.public_iri(),
            store=store,
        )

    # …and the kinds that ARE publishable still are, or the guard is too wide.
    for object_iri in (
        iri.dictionary_iri(_uuid.uuid4()),
        f"http://graph-weaver.io/kg/graph/{_uuid.uuid4()}",
    ):
        await access_tuples.grant(
            object_iri=object_iri,
            relation=Relation.VIEWER,
            subject_iri=iri.public_iri(),
            store=store,
        )
    PermissionGraph.reset_store_for_tests()
