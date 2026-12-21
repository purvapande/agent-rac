"""D-149 — the one access question, asked in SPARQL.

Three property paths do all the work:

* ``perm:parent*``   — an extraction inherits its corpus's grants (zero-or-more,
  so a direct grant on the extraction matches too).
* ``perm:memberOf*`` — user → team → org (zero-or-more, so a grant to the user
  themselves matches without a special case).
* ``VALUES ?rel``    — the relation closure, DERIVED from ``Relation``'s order.

Deliberately NOT fail-soft. ``build_accessible_ids`` (D-40,
``access_query.py``) catches every exception, returns ``{self, COMMUNITY}``
and logs a warning, which turns a store blip into a stream of 404s a customer
cannot distinguish from their data having been deleted. Here the exception
propagates and the surface answers 5xx honestly. Guardrail:
``test_a_store_failure_denies_rather_than_admits``.

The public branch of the UNION is ``VALUES ?subject { <public> }``, NEVER
``FILTER(?subject = <public>)``. A group holding only a FILTER has no BGP, so
``?subject`` is out of scope inside it, the comparison evaluates to an error,
and the branch silently matches nothing — a public grant that reads correct
and grants no one anything. ``VALUES`` binds ``?subject`` inside the branch
and joins outward. Guardrail: ``test_public_grant_reaches_anyone``.

``store.query`` on an ASK returns ``pyoxigraph.QueryBoolean`` (not a ``bool``,
and with no ``.value`` attribute on pyoxigraph 0.5). It implements
``__bool__`` correctly in both directions, so ``bool(result)`` is the whole
conversion — pinned by ``test_a_stranger_is_denied``, which asserts
``is False`` rather than falsiness so a bare truthy wrapper cannot pass.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from .invariants import GRAPH_IRI
from .iri import (
    member_of_iri,
    parent_iri,
    public_iri,
    relation_iri,
    sparql_iri,
    sparql_literal,
    user_iri,
)
from .relations import Relation


def _relation_values(required: Relation) -> str:
    return " ".join(sparql_iri(relation_iri(r)) for r in Relation.closure(required))


def _store(store: Any | None) -> Any:
    if store is not None:
        return store
    from .graph import PermissionGraph

    return PermissionGraph().store


def has_access(
    store: Any, *, user_id: uuid.UUID | str, object_iri: str, required: Relation
) -> bool:
    """True when *user_id* holds *required* (or stronger) on *object_iri*."""
    obj_term = sparql_iri(object_iri)
    user_term = sparql_iri(user_iri(user_id))
    query = f"""
    ASK {{
      GRAPH <{GRAPH_IRI}> {{
        {obj_term} <{parent_iri()}>* ?anc .
        ?anc ?rel ?subject .
        VALUES ?rel {{ {_relation_values(required)} }}
        {{ {user_term} <{member_of_iri()}>* ?subject }}
        UNION
        {{ VALUES ?subject {{ <{public_iri()}> }} }}
      }}
    }}
    """
    return bool(store.query(query))


def assert_access(
    *,
    user_id: uuid.UUID | str,
    object_iri: str,
    required: Relation,
    store: Any | None = None,
) -> None:
    """Raise ``LookupError`` unless *user_id* holds *required* on *object_iri*.

    ``LookupError`` — mapped to 404 by ``operations/errors.py`` — not
    ``PermissionError``/403: a 403 confirms the object exists, which leaks
    existence across tenants. Same rule the deleted ``load_owned_corpus`` had.
    """
    if not has_access(_store(store), user_id=user_id, object_iri=object_iri, required=required):
        raise LookupError("Not found")


def _subject_clause(user_id: uuid.UUID | str, subject_iri: str | None) -> str:
    """Who the grant must name for the object to count as reachable.

    ``subject_iri=None`` is the access question itself — anyone the user's
    ``perm:memberOf*`` closure reaches, plus ``<…/public>``. Naming a subject
    narrows to grants held by THAT subject and drops the public branch: it
    answers "which objects are shared with my organisation", not "which
    objects can I see", and folding public into that would put every published
    object in an organisation's bucket.

    The narrowed form is still bounded by access — every caller passes a
    subject it is itself a member of — but the boundedness is the caller's to
    establish, which is why it is a separate argument rather than a mode.
    """
    if subject_iri is None:
        user_term = sparql_iri(user_iri(user_id))
        return (
            f"{{ {user_term} <{member_of_iri()}>* ?subject }}\n"
            f"        UNION\n"
            f"        {{ VALUES ?subject {{ <{public_iri()}> }} }}"
        )
    return f"VALUES ?subject {{ {sparql_iri(subject_iri)} }}"


def _reachable_objects_body(
    *,
    user_id: uuid.UUID | str,
    prefix: str,
    required: Relation,
    subject_iri: str | None,
) -> str:
    prefix_lit = sparql_literal(prefix)
    return f"""
      GRAPH <{GRAPH_IRI}> {{
        ?object <{parent_iri()}>* ?anc .
        ?anc ?rel ?subject .
        VALUES ?rel {{ {_relation_values(required)} }}
        {_subject_clause(user_id, subject_iri)}
        FILTER(STRSTARTS(STR(?object), {prefix_lit}))
      }}
    """


def accessible_object_ids(
    store: Any,
    *,
    user_id: uuid.UUID | str,
    prefix: str,
    required: Relation = Relation.VIEWER,
    limit: int | None = 200,
    offset: int = 0,
    subject_iri: str | None = None,
) -> list[str]:
    """Every object IRI under *prefix* the user reaches.

    ``limit=None`` returns the whole set, unpaged. That is a real cost — the
    set grows with the tenant's data (spec §4.3) — and it exists because
    SPARQL paging and SQL paging cannot be mixed: the permission graph knows
    nothing about a row's ``updated_at``, so the only order it can page in is
    ``?object`` (UUID order). Take a page here and the caller's page is "the
    next N by UUID", which is not the next N of anything a user asked for. A
    caller that must page by a column asks for the whole reachable set and
    pages in SQL, where the column lives.

    ``ORDER BY ?object`` is kept in both modes so a paged caller's pages are
    at least stable across calls.
    """
    page = "" if limit is None else f" LIMIT {int(limit)} OFFSET {int(offset)}"
    query = f"""
    SELECT DISTINCT ?object WHERE {{
      {_reachable_objects_body(
        user_id=user_id, prefix=prefix, required=required, subject_iri=subject_iri
      )}
    }} ORDER BY ?object{page}
    """
    out: list[str] = []
    for row in store.query(query):
        node = row["object"]
        out.append(getattr(node, "value", None) or str(node).strip("<>"))
    return out


def direct_grants(
    store: Any, object_iris: Sequence[str]
) -> dict[str, set[tuple[Relation, str]]]:
    """The grants written ON each object, verbatim — NOT an access answer.

    No ``perm:parent`` walk and no ``perm:memberOf`` closure: this reports the
    triples, so a projection can say "shared with the organisation" without
    re-deriving it from a boolean the access query already collapsed. Ask
    :func:`has_access` whether someone may do something; ask this what the
    object's own row says.

    One query for the whole page. Per-object queries would make a 20-row list
    twenty round trips to the permission store.
    """
    if not object_iris:
        return {}
    values = " ".join(sparql_iri(o) for o in object_iris)
    relations = " ".join(sparql_iri(relation_iri(r)) for r in Relation)
    query = f"""
    SELECT ?object ?rel ?subject WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        VALUES ?object {{ {values} }}
        VALUES ?rel {{ {relations} }}
        ?object ?rel ?subject .
      }}
    }}
    """
    by_relation_iri = {relation_iri(r): r for r in Relation}
    out: dict[str, set[tuple[Relation, str]]] = {o: set() for o in object_iris}
    for row in store.query(query):
        obj = _iri_of(row["object"])
        rel = by_relation_iri.get(_iri_of(row["rel"]))
        if rel is None:
            continue
        out.setdefault(obj, set()).add((rel, _iri_of(row["subject"])))
    return out


def objects_granted_to(store: Any, subject_iri: str) -> list[str]:
    """Every object IRI carrying a relation grant that names *subject_iri*.

    The mirror image of :func:`direct_grants` — that one asks "what does this
    object's row say", this one asks "which rows name this subject" — and
    direct for the same reason: no ``perm:parent*`` walk and no
    ``perm:memberOf*`` closure.

    That is the whole difference from :func:`accessible_object_ids`, and it is
    the point. The walk answers "everything this subject can REACH", which
    folds in every child of every granted object: an extraction under a granted
    corpus is reachable, but it holds no grant of its own and was never given
    to anybody. A caller deciding what a subject OWNS needs the objects it was
    handed, not the objects those objects lead to.

    No kind filter, deliberately. The set of things that can be granted to a
    subject is whatever has been granted to it — a prefix argument here would
    be a caller-side list of the kinds it happens to know about, and a kind
    missing from that list is an object the caller never sees.
    """
    relations = " ".join(sparql_iri(relation_iri(r)) for r in Relation)
    subj_term = sparql_iri(subject_iri)
    query = f"""
    SELECT DISTINCT ?object WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        VALUES ?rel {{ {relations} }}
        ?object ?rel {subj_term} .
      }}
    }} ORDER BY ?object
    """
    return [_iri_of(row["object"]) for row in store.query(query)]


def _iri_of(node: Any) -> str:
    return getattr(node, "value", None) or str(node).strip("<>")


__all__ = [
    "accessible_object_ids",
    "assert_access",
    "direct_grants",
    "has_access",
    "objects_granted_to",
]
