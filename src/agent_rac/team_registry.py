"""The sole writer of team nodes, their labels and their membership.

A team is a node in the permission graph and nothing else — no Postgres row.
A table would give an authorisable object two identities, which is the drift
D-149 removed when it dropped the ``access_id`` columns.

``access_tuples.py`` is the sole writer of ``perm:owner|editor|viewer|parent``
(D-149), so this module's ONE relation triple — the team's ``perm:owner`` edge
onto its organisation — and every relation edge ``delete_team`` tears down go
through that gate, via its synchronous half (this module is called from a
synchronous alembic migration body and cannot await).

``perm:memberOf`` and ``perm:label`` are NOT relation triples and stay here:
the gate writes ``NamedNode`` objects only and is not the home for a literal.

**Nothing ``perm:parent``s onto a team.** The team object carries
``perm:owner <org/O>`` so the organisation can manage and delete it — and
``has_access`` walks ``<object> perm:parent* ?anc`` before reading grants, so a
corpus pointing at its team would reach that org grant and hand every org
member every team's data. Corpora take a DIRECT ``perm:editor <team/T>`` grant.
Guardrail: ``test_no_parent_edge_onto_a_team.py``.

Administrators reach every team through the reserved ``admins`` team, nested
into each team at creation. One edge per team and one edge per administrator,
instead of one per pair — and, decisively, revoking admin status removes ONE
edge, leaving a genuine membership of the same team intact. Written out per
pair, the two edges are the same triple and the demote has no correct answer.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

import pyoxigraph

from . import access_tuples
from .invariants import GRAPH_IRI
from .iri import label_iri, member_of_iri, org_iri, relation_iri, team_iri
from .iri import user_iri as _user_iri
from .relations import Relation

#: The grammar ``membership_sync`` has always used. A value outside it is a
#: hard error, never silently rewritten — a silently-slugged name is how two
#: teams collide on one node.
SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]+$")

#: The org's implicit team since D-40, and the administrators' team.
DEFAULT_SLUG = "default"
ADMINS_SLUG = "admins"
RESERVED_SLUGS = frozenset({DEFAULT_SLUG, ADMINS_SLUG})

_GRAPH = pyoxigraph.NamedNode(GRAPH_IRI)


def _store(store: Any | None) -> Any:
    if store is not None:
        return store
    from .graph import PermissionGraph  # noqa: PLC0415

    return PermissionGraph().store


def _validate(slug: str) -> str:
    if not SLUG_RE.match(slug or ""):
        msg = f"team slug {slug!r} must match {SLUG_RE.pattern}"
        raise ValueError(msg)
    return slug


def _quad(s: str, p: str, o: Any) -> pyoxigraph.Quad:
    obj = o if isinstance(o, pyoxigraph.Literal) else pyoxigraph.NamedNode(o)
    return pyoxigraph.Quad(pyoxigraph.NamedNode(s), pyoxigraph.NamedNode(p), obj, _GRAPH)


def _has(store: Any, s: str, p: str, o: Any) -> bool:
    obj = o if isinstance(o, pyoxigraph.Literal) else pyoxigraph.NamedNode(o)
    return any(
        store.quads_for_pattern(
            pyoxigraph.NamedNode(s), pyoxigraph.NamedNode(p), obj, _GRAPH
        )
    )


def team_exists(
    organisation_id: uuid.UUID | str, slug: str, *, store: Any | None = None
) -> bool:
    return _has(
        _store(store),
        team_iri(organisation_id, slug),
        member_of_iri(),
        org_iri(organisation_id),
    )


def create_team(
    *,
    organisation_id: uuid.UUID | str,
    slug: str,
    name: str,
    store: Any | None = None,
) -> bool:
    """Mint a team. Returns False when it already existed.

    Idempotent because a provisioning script that runs twice must not fail the
    second time — and because the graph is a set, so the writes are no-ops.
    """
    _validate(slug)
    target = _store(store)
    if team_exists(organisation_id, slug, store=target):
        return False

    node = team_iri(organisation_id, slug)
    org = org_iri(organisation_id)
    target.add(_quad(node, member_of_iri(), org))
    access_tuples.grant_sync(
        object_iri=node, relation=Relation.OWNER, subject_iri=org, store=target
    )
    target.add(_quad(node, label_iri(), pyoxigraph.Literal(name)))

    # Administrators reach every team. Not written for the admins team itself,
    # which would be a self-loop.
    if slug != ADMINS_SLUG:
        target.add(_quad(team_iri(organisation_id, ADMINS_SLUG), member_of_iri(), node))
    return True


def list_teams(
    organisation_id: uuid.UUID | str, *, store: Any | None = None
) -> list[tuple[str, str]]:
    """``(slug, label)`` for every team in the organisation, slug-ordered."""
    query = f"""
    SELECT ?team ?label WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?team <{member_of_iri()}> <{org_iri(organisation_id)}> .
        OPTIONAL {{ ?team <{label_iri()}> ?label }}
      }}
    }} ORDER BY ?team
    """
    prefix = team_iri(organisation_id, "")
    out: list[tuple[str, str]] = []
    for row in _store(store).query(query):
        node = _value(row["team"])
        if not node.startswith(prefix):
            continue
        slug = node[len(prefix) :]
        out.append((slug, _value(row["label"]) if row["label"] else slug))
    return out


def assign_member(
    *,
    organisation_id: uuid.UUID | str,
    slug: str,
    user_id: uuid.UUID | str,
    store: Any | None = None,
) -> bool:
    """Add a user to a team. Returns False when they were already in it.

    ADDS; never replaces. A user belongs to any number of teams.
    """
    _validate(slug)
    target = _store(store)
    subject, node = _user_iri(user_id), team_iri(organisation_id, slug)
    if _has(target, subject, member_of_iri(), node):
        return False
    target.add(_quad(subject, member_of_iri(), node))
    return True


def ensure_default_membership(
    *,
    organisation_id: uuid.UUID | str,
    user_id: uuid.UUID | str,
    store: Any | None = None,
) -> None:
    """Put a newly-provisioned identity in D-40's implicit ``default`` team.

    ``scope="team"`` on a corpus grants EDITOR to ``team_iri(org)`` — the
    default slug — so an identity outside that team reaches nothing shared
    with it. Until membership moved into this module, the org mirror wrote
    that edge for every user as a side effect; the mirror no longer writes
    team edges at all, so the provisioning sites write it here instead. What
    changed is WHO writes the edge, not whether it exists.
    """
    target = _store(store)
    create_team(
        organisation_id=organisation_id,
        slug=DEFAULT_SLUG,
        name="Default",
        store=target,
    )
    assign_member(
        organisation_id=organisation_id,
        slug=DEFAULT_SLUG,
        user_id=user_id,
        store=target,
    )


def remove_member(
    *,
    organisation_id: uuid.UUID | str,
    slug: str,
    user_id: uuid.UUID | str,
    store: Any | None = None,
) -> bool:
    """Remove one membership. Returns False when there was none."""
    _validate(slug)
    target = _store(store)
    subject, node = _user_iri(user_id), team_iri(organisation_id, slug)
    if not _has(target, subject, member_of_iri(), node):
        return False
    target.remove(_quad(subject, member_of_iri(), node))
    return True


def list_members(
    organisation_id: uuid.UUID | str, slug: str, *, store: Any | None = None
) -> list[str]:
    """Direct members only — the nested admins team is not expanded here."""
    node = team_iri(organisation_id, slug)
    prefix = _user_iri("")
    query = f"""
    SELECT ?s WHERE {{
      GRAPH <{GRAPH_IRI}> {{ ?s <{member_of_iri()}> <{node}> . }}
    }} ORDER BY ?s
    """
    return [
        value[len(prefix) :]
        for row in _store(store).query(query)
        if (value := _value(row["s"])).startswith(prefix)
    ]


def delete_team(
    *,
    organisation_id: uuid.UUID | str,
    slug: str,
    store: Any | None = None,
) -> None:
    """Remove the team node: its own triples and every edge pointing at it.

    Relation edges go through the D-149 gate in BOTH directions — the team's
    own ``perm:owner`` on its organisation, and every ``perm:editor <team/T>``
    a corpus was granted. What is swept here is the non-relation remainder
    (``perm:memberOf``, ``perm:label``), named predicate by predicate: a
    blanket ``(node, None, None)`` would delete the relation triples too,
    which would leave the gate calls above decorative — the guardrail would
    stay green with them removed.
    """
    _validate(slug)
    target = _store(store)
    node = team_iri(organisation_id, slug)
    named = pyoxigraph.NamedNode(node)

    access_tuples.revoke_all_sync(object_iri=node, store=target)
    for relation in Relation:
        for quad in list(
            target.quads_for_pattern(
                None, pyoxigraph.NamedNode(relation_iri(relation)), named, _GRAPH
            )
        ):
            access_tuples.revoke_sync(
                object_iri=quad.subject.value,
                relation=relation,
                subject_iri=node,
                store=target,
            )

    member_of, label = (
        pyoxigraph.NamedNode(member_of_iri()),
        pyoxigraph.NamedNode(label_iri()),
    )
    for pattern in (
        (named, member_of, None),
        (None, member_of, named),
        (named, label, None),
    ):
        for quad in list(target.quads_for_pattern(*pattern, _GRAPH)):
            target.remove(quad)


def _value(node: Any) -> str:
    return getattr(node, "value", None) or str(node).strip("<>")


__all__ = [
    "ADMINS_SLUG",
    "DEFAULT_SLUG",
    "RESERVED_SLUGS",
    "SLUG_RE",
    "assign_member",
    "create_team",
    "delete_team",
    "ensure_default_membership",
    "list_members",
    "list_teams",
    "remove_member",
    "team_exists",
]
