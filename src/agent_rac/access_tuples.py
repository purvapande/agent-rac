"""D-149 — the SOLE writer of access tuples.

``perm:owner`` / ``perm:editor`` / ``perm:viewer`` / ``perm:parent`` triples
are written here and nowhere else. Guardrail:
``test_access_tuples_sole_writer.py``.

Separate from ``PermissionGraph.write_triple``, which requires a human
``approver_id`` because a role or feature grant is a governance decision.
Creating a corpus is not: the grant is a consequence of the create, and
requiring an approver would make every corpus creation impossible.
"""

from __future__ import annotations

import uuid
from typing import Any

import pyoxigraph

from .invariants import GRAPH_IRI
from .iri import parent_iri, public_iri, relation_iri, subject_iri_for_access_id
from .relations import Relation


def _quad(subject: str, predicate: str, obj: str) -> pyoxigraph.Quad:
    return pyoxigraph.Quad(
        pyoxigraph.NamedNode(subject),
        pyoxigraph.NamedNode(predicate),
        pyoxigraph.NamedNode(obj),
        pyoxigraph.NamedNode(GRAPH_IRI),
    )


def _store(store: Any | None) -> Any:
    if store is not None:
        return store
    from .graph import PermissionGraph  # noqa: PLC0415

    return PermissionGraph().store


#: D-149 — object kinds a `<…/public>` grant may name. Graphs and dictionaries
#: are publishable; a corpus is not, because the documents underneath it would
#: become cross-tenant readable and nothing asks for that. Decided rather than
#: left representable: an accidental public corpus is a data exposure that no
#: test would flag, since every access assertion would still pass.
_PUBLICLY_GRANTABLE = ("/kg/graph/", "/dictionary/")


#: Every writer below comes in a pair: a synchronous implementation and an
#: ``async def`` of the same name without the suffix, which does nothing but
#: call it. There is no I/O to await — pyoxigraph is synchronous — so the
#: async shape exists to compose with ``grant_for_access_id`` (which awaits a
#: DB lookup) and with the ``await``-ing callers that already exist.
#:
#: The synchronous half is not an optimisation, it is what makes the gate
#: reachable. ``team_registry`` writes a team's ``perm:owner`` edge and is
#: called from a synchronous alembic migration body, which cannot await
#: anything. A sole-writer gate a caller cannot reach is a gate that gets
#: bypassed — which is exactly how the raw ``store.add(_quad(...))`` in
#: ``team_registry.create_team`` came to exist.


def grant_sync(
    *, object_iri: str, relation: Relation, subject_iri: str, store: Any | None = None
) -> None:
    """``<object> perm:<relation> <subject>``. Idempotent.

    Refuses a public grant on anything but a graph or a dictionary — see
    ``_PUBLICLY_GRANTABLE``. Guardrail:
    ``test_public_may_not_be_granted_on_a_corpus``.
    """
    if subject_iri == public_iri() and not any(
        kind in object_iri for kind in _PUBLICLY_GRANTABLE
    ):
        msg = (
            f"refusing a public grant on {object_iri!r}: only graphs and "
            "dictionaries are publishable (D-149). A public corpus would make "
            "its documents cross-tenant readable."
        )
        raise ValueError(msg)
    _store(store).add(_quad(object_iri, relation_iri(relation), subject_iri))


async def grant(
    *, object_iri: str, relation: Relation, subject_iri: str, store: Any | None = None
) -> None:
    """:func:`grant_sync` with an ``async`` façade."""
    grant_sync(
        object_iri=object_iri,
        relation=relation,
        subject_iri=subject_iri,
        store=store,
    )


def revoke_sync(
    *, object_iri: str, relation: Relation, subject_iri: str, store: Any | None = None
) -> None:
    """Remove one grant. A no-op when it was not present."""
    _store(store).remove(_quad(object_iri, relation_iri(relation), subject_iri))


async def revoke(
    *, object_iri: str, relation: Relation, subject_iri: str, store: Any | None = None
) -> None:
    """:func:`revoke_sync` with an ``async`` façade."""
    revoke_sync(
        object_iri=object_iri,
        relation=relation,
        subject_iri=subject_iri,
        store=store,
    )


def revoke_all_sync(*, object_iri: str, store: Any | None = None) -> None:
    """Remove every grant written ON *object_iri*. For destroying the object.

    D-149 made the permission graph the sole record of who may see a corpus,
    which also makes it the only place a destroyed corpus can leave a trace.
    A grant that outlives its row is not harmless bookkeeping: the corpus list
    counts grants, so an unrevoked one reports a corpus the caller can neither
    see nor open, and an id that ever came back would come back pre-shared.

    ``perm:parent`` edges POINTING AT this object are left alone — they belong
    to the children, and each child revokes its own when it is destroyed.

    Guardrail: ``test_delete_corpus_revokes_its_grants``.
    """
    target = _store(store)
    for relation in Relation:
        for quad in list(
            target.quads_for_pattern(
                pyoxigraph.NamedNode(object_iri),
                pyoxigraph.NamedNode(relation_iri(relation)),
                None,
                pyoxigraph.NamedNode(GRAPH_IRI),
            )
        ):
            target.remove(quad)
    for quad in list(
        target.quads_for_pattern(
            pyoxigraph.NamedNode(object_iri),
            pyoxigraph.NamedNode(parent_iri()),
            None,
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    ):
        target.remove(quad)


async def revoke_all(*, object_iri: str, store: Any | None = None) -> None:
    """:func:`revoke_all_sync` with an ``async`` façade."""
    revoke_all_sync(object_iri=object_iri, store=store)


async def _is_organisation(
    session: Any,
    access_id: str,
    *,
    organisation_model: type[Any] | None = None,
) -> bool:
    """Is this bare id an ``organisations`` row?

    The one question ``subject_iri_for_access_id`` cannot answer from the
    string. Answered against the table rather than guessed, because both wrong
    answers produce an object nobody can reach. A non-UUID ``access_id``
    (``'COMMUNITY'``, a team key) never reaches the table — those shapes are
    decided in the pure mapping.
    """
    if organisation_model is None or session is None:
        return False
    try:
        organisation_id = uuid.UUID(access_id)
    except (ValueError, AttributeError, TypeError):
        return False
    from sqlalchemy import select  # noqa: PLC0415

    row = await session.execute(
        select(organisation_model.id).where(organisation_model.id == organisation_id)
    )
    return row.first() is not None


async def grant_for_access_id(
    session: Any,
    *,
    object_iri: str,
    relation: Relation,
    access_id: str,
    store: Any | None = None,
    organisation_model: type[Any] | None = None,
    is_organisation_fn: Any | None = None,
) -> str:
    """Grant *relation* on *object_iri* to whoever ``access_id`` names.

    The one call every ``access_id``-scoped creation site makes, so the subject
    mapping is derived once instead of hand-written per site. Returns the
    subject IRI it granted, so a caller can log or assert what it wrote.
    """
    if is_organisation_fn is not None:
        is_org = bool(await is_organisation_fn(session, access_id))
    else:
        is_org = await _is_organisation(
            session, access_id, organisation_model=organisation_model
        )
    subject = subject_iri_for_access_id(access_id, is_organisation=is_org)
    await grant(
        object_iri=object_iri, relation=relation, subject_iri=subject, store=store
    )
    return subject


async def set_parent(*, child_iri: str, parent: str, store: Any | None = None) -> None:
    """``<child> perm:parent <parent>`` — inheritance instead of re-granting."""
    _store(store).add(_quad(child_iri, parent_iri(), parent))


def has_tuple(store: Any, object_iri: str, relation: Relation, subject_iri: str) -> bool:
    """Direct-triple existence. For tests and the reconciler — not a gate."""
    return any(
        store.quads_for_pattern(
            pyoxigraph.NamedNode(object_iri),
            pyoxigraph.NamedNode(relation_iri(relation)),
            pyoxigraph.NamedNode(subject_iri),
            pyoxigraph.NamedNode(GRAPH_IRI),
        )
    )


__all__ = [
    "grant",
    "grant_for_access_id",
    "grant_sync",
    "has_tuple",
    "revoke",
    "revoke_all",
    "revoke_all_sync",
    "revoke_sync",
    "set_parent",
]
