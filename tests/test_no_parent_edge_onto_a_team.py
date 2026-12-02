"""No ``perm:parent`` triple may name a team as its object.

The team object carries ``perm:owner <org/O>`` so the organisation can delete
it. ``has_access`` walks ``<object> perm:parent* ?anc`` BEFORE reading grants,
so a corpus pointing at its team would reach that org grant — and every member
of the organisation would read every team's data, with every assertion still
passing. Isolation would be gone and no test would notice.
"""

from __future__ import annotations

import uuid

import pyoxigraph

from agent_rac import team_registry as tr
from agent_rac.access_check import has_access
from agent_rac.invariants import GRAPH_IRI
from agent_rac.iri import (
    corpus_iri,
    member_of_iri,
    org_iri,
    parent_iri,
    relation_iri,
    team_iri,
    user_iri,
)
from agent_rac.relations import Relation


def test_no_module_sets_a_team_as_a_parent() -> None:
    from pathlib import Path

    src = Path(__file__).resolve().parents[2] / "src"
    offenders = [
        f"{p.relative_to(src).as_posix()}:{n}"
        for p in src.rglob("*.py")
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if "set_parent" in line and "team" in line
    ]
    assert offenders == [], f"perm:parent pointed at a team: {offenders}"


def test_the_shape_it_forbids_would_actually_leak() -> None:
    """Demonstrates the leak, so the rule above is evidence and not folklore."""
    store = pyoxigraph.Store()
    org, outsider = uuid.uuid4(), uuid.uuid4()
    tr.create_team(organisation_id=org, slug=tr.ADMINS_SLUG, name="Admins", store=store)
    tr.create_team(organisation_id=org, slug="research", name="Research", store=store)

    store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(user_iri(outsider)),
            pyoxigraph.NamedNode(member_of_iri()),
            pyoxigraph.NamedNode(org_iri(org)),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )
    secret = corpus_iri(uuid.uuid4())
    store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(secret),
            pyoxigraph.NamedNode(relation_iri(Relation.EDITOR)),
            pyoxigraph.NamedNode(team_iri(org, "research")),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )
    assert not has_access(store, user_id=outsider, object_iri=secret, required=Relation.VIEWER)

    store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(secret),
            pyoxigraph.NamedNode(parent_iri()),
            pyoxigraph.NamedNode(team_iri(org, "research")),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )
    assert has_access(store, user_id=outsider, object_iri=secret, required=Relation.VIEWER), (
        "if this fails the leak is gone and the rule above can be relaxed"
    )
