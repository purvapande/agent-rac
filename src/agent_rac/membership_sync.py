"""User → org membership mirror in Oxigraph.

Writes ``perm:memberOf`` triples that give the picker SPARQL property path
``perm:memberOf+`` something to traverse. Identity-only — never stores
resource IDs (ontology dicts, runs, graphs); those are the OBJECTS of the
grants in the same graph, and their rows live in Postgres.

One triple per user (idempotent):

  <user/{u}>  perm:memberOf  <org/{o}>

Team edges are NOT written here — ``team_registry`` is their sole writer.
This module mirrors a Postgres column, and a mirror can only ever assert
what the column can hold. ``users.team`` held ONE value while a user belongs
to any number of teams, so rebuilding the team edge from it on every startup
deleted every assignment the column could not express.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import pyoxigraph

from .invariants import _BASE, GRAPH_IRI

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

_MEMBER_OF = f"{_BASE}/permission/memberOf"
_GRAPH_NODE = pyoxigraph.NamedNode(GRAPH_IRI)


def _user_iri(user_id: str) -> str:
    return f"{_BASE}/user/{user_id}"


def _org_iri(org_id: str) -> str:
    return f"{_BASE}/org/{org_id}"


def _exists(store: pyoxigraph.Store, s: str, p: str, o: str) -> bool:
    q = f"""
    ASK WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        <{s}> <{p}> <{o}> .
      }}
    }}
    """
    result = store.query(q)
    val = getattr(result, "value", None)
    if val is not None:
        return bool(val)
    try:
        return bool(next(iter(result)))
    except TypeError:
        return bool(result)


def _add(store: pyoxigraph.Store, s: str, p: str, o: str) -> bool:
    """Add a triple to the named graph; return True if it was new."""
    if _exists(store, s, p, o):
        return False
    store.add(
        pyoxigraph.Quad(
            pyoxigraph.NamedNode(s),
            pyoxigraph.NamedNode(p),
            pyoxigraph.NamedNode(o),
            _GRAPH_NODE,
        )
    )
    return True


def seed_user_membership(store: pyoxigraph.Store, user_id: str, org_id: str) -> int:
    """Mirror one user's ORG membership. Idempotent. Returns triples added.

    Team edges are NOT written here. They are written by ``team_registry`` and
    are the only record of who is in a team — a user belongs to any number, and
    ``users.team`` held one value. Deriving the team edge here on every startup
    would rebuild that single value over an assignment and delete it silently.
    """
    added = 0
    if _add(store, _user_iri(str(user_id)), _MEMBER_OF, _org_iri(str(org_id))):
        added += 1
    return added


async def seed_all_users(
    store: pyoxigraph.Store,
    session: AsyncSession,
    *,
    user_model: type[Any] | None = None,
) -> int:
    """Mirror every user row's org membership into Oxigraph.

    Pass a SQLAlchemy model class via *user_model* that exposes ``id`` and
    ``organisation_id`` columns. Returns ``0`` if *user_model* is ``None``.
    """
    if user_model is None:
        return 0
    from sqlalchemy import select  # noqa: PLC0415

    rows = (await session.execute(select(user_model.id, user_model.organisation_id))).all()
    added = sum(
        seed_user_membership(store, str(user_id), str(organisation_id))
        for user_id, organisation_id in rows
    )
    if added:
        logger.info(
            "Membership sync added %d triple(s) for %d user(s).", added, len(rows)
        )
    return added


async def seed_runtime_data(
    store: pyoxigraph.Store,
    session: AsyncSession,
    *,
    user_model: type[Any] | None = None,
) -> int:
    """Startup hook for membership data that requires the application DB.

    Currently mirrors all users via :func:`seed_all_users`. Distinct from the
    sync ``seed_missing_triples`` (which has no DB dependency) so that test
    harnesses without a DB can still call the sync seeder.
    """
    return await seed_all_users(store, session, user_model=user_model)
