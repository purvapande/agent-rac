"""D-149 — IRI construction for authorisation subjects and objects.

Pure string functions, no store access, so every caller builds the same IRI
for the same row. ``_BASE`` and the permissions graph IRI are reused from
``invariants`` rather than re-declared.

The subject shapes here MUST stay byte-identical to the ones
``access_query.build_accessible_ids`` walks (``{_BASE}/user/…``,
``{_BASE}/team/…``, ``{_BASE}/org/…``, ``{_BASE}/permission/memberOf``) — a
grant to an org whose IRI differs by one character matches no membership
triple and looks exactly like "the user has no access". Guardrail:
``test_subject_iris_match_the_access_query_traversal``.
"""

from __future__ import annotations

import re
import uuid

import pyoxigraph

from .access_query import COMMUNITY
from .invariants import _BASE
from .relations import Relation

_PERMISSION_NS = f"{_BASE}/permission"
_FORBIDDEN_IRI_CHARS_RE = re.compile(r'[\x00-\x20\x7f<>"{}|^`\\]')


def validate_iri(iri: str) -> str:
    """Validate that *iri* is a well-formed RFC 3987 IRI safe for SPARQL ``<...>``."""
    if not isinstance(iri, str) or not iri:
        msg = "IRI must be a non-empty string"
        raise ValueError(msg)
    if _FORBIDDEN_IRI_CHARS_RE.search(iri):
        msg = f"Invalid IRI characters in {iri!r}"
        raise ValueError(msg)
    # Delegate full RFC 3987 IRI validation to pyoxigraph's Rust parser.
    pyoxigraph.NamedNode(iri)
    return iri


def sparql_iri(iri: str) -> str:
    """Return a validated SPARQL ``<iri>`` term."""
    return str(pyoxigraph.NamedNode(validate_iri(iri)))


def sparql_literal(value: str) -> str:
    """Return a safely N-Triples/SPARQL-escaped string literal."""
    if not isinstance(value, str):
        msg = "SPARQL literal value must be a string"
        raise TypeError(msg)
    return str(pyoxigraph.Literal(value))


def _validate_iri_segment(raw: uuid.UUID | str, label: str) -> str:
    s = str(raw)
    if not s or _FORBIDDEN_IRI_CHARS_RE.search(s) or "/" in s or "#" in s or "?" in s:
        msg = f"Invalid {label} for IRI: {raw!r}"
        raise ValueError(msg)
    return s


def user_iri(user_id: uuid.UUID | str) -> str:
    return validate_iri(f"{_BASE}/user/{_validate_iri_segment(user_id, 'user_id')}")


def org_iri(organisation_id: uuid.UUID | str) -> str:
    return validate_iri(f"{_BASE}/org/{_validate_iri_segment(organisation_id, 'organisation_id')}")


#: D-40's team composite key is ``{org_uuid}__{slug}``. ONE derivation, because
#: three sites were formatting it by hand — corpus creation, corpus re-scoping
#: and the backfill. They agreed, but nothing made them agree: change the
#: convention in one and a corpus granted by that path becomes unreachable
#: through the others, with both the grant and the lookup looking correct in
#: isolation. Guardrail: ``test_scope_subject_has_one_derivation.py``.
_TEAM_SEPARATOR = "__"


def team_iri(organisation_id: uuid.UUID | str, slug: str = "default") -> str:
    """The subject a team-scoped grant names.

    ``slug`` defaults to ``"default"`` — the implicit team every organisation
    has had since D-40, and where everything created before named teams lives.
    """
    org_seg = _validate_iri_segment(organisation_id, "organisation_id")
    slug_seg = _validate_iri_segment(slug, "slug")
    return validate_iri(f"{_BASE}/team/{org_seg}{_TEAM_SEPARATOR}{slug_seg}")


def team_iri_prefix() -> str:
    """The prefix every team IRI starts with, for reachability scans."""
    return f"{_BASE}/team/"


def public_iri() -> str:
    """Replaces D-40's ``'COMMUNITY'`` string sentinel with a real node."""
    return f"{_BASE}/public"


def corpus_iri(corpus_id: uuid.UUID | str) -> str:
    return validate_iri(f"{_BASE}/corpus/{_validate_iri_segment(corpus_id, 'corpus_id')}")


def extraction_iri(extraction_id: uuid.UUID | str) -> str:
    return validate_iri(f"{_BASE}/extraction/{_validate_iri_segment(extraction_id, 'extraction_id')}")


def dictionary_iri(dictionary_id: uuid.UUID | str) -> str:
    """A ``kg_dictionary``'s authorisation identity.

    Unlike a graph, a dictionary had no IRI anywhere in the tree, so this is
    the first one. It lives here rather than beside its first caller because
    an object-IRI builder outside this module is how a second, differently
    shaped one gets minted for the same row later.
    """
    return validate_iri(f"{_BASE}/dictionary/{_validate_iri_segment(dictionary_id, 'dictionary_id')}")


def subject_iri_for_access_id(access_id: str, *, is_organisation: bool = False) -> str:
    """D-40's bare ``access_id`` → the D-149 subject it names.

    ONE mapping for every row that carries an ``access_id``. Three call sites
    each writing their own is how the three come to disagree about who owns a
    dictionary, and a wrong subject here is a lockout in both directions: the
    grant lands on an IRI no ``perm:memberOf*`` walk reaches, so the row is
    invisible to everyone including its owner.

    Four shapes, three of them decidable from the string alone:

    * ``'COMMUNITY'``        → :func:`public_iri` (D-149 replaces the sentinel)
    * ``{org_uuid}__{slug}`` → :func:`team_iri`
    * a bare UUID            → :func:`user_iri` **or** :func:`org_iri`

    The last is genuinely ambiguous — users and organisations are both bare
    UUIDs and the string cannot tell you which — so ``is_organisation`` is a
    fact the caller looked up, not a guess it made.
    ``access_tuples.grant_for_access_id`` is where that lookup lives, because
    that is where a session already is.
    """
    if access_id == COMMUNITY:
        return public_iri()
    if _TEAM_SEPARATOR in access_id:
        team_org, slug = access_id.split(_TEAM_SEPARATOR, 1)
        return team_iri(team_org, slug)
    return org_iri(access_id) if is_organisation else user_iri(access_id)


def relation_iri(relation: Relation) -> str:
    return f"{_PERMISSION_NS}/{relation.value}"


def parent_iri() -> str:
    """``perm:parent`` — object → object inheritance (extraction → corpus)."""
    return f"{_PERMISSION_NS}/parent"


def member_of_iri() -> str:
    return f"{_PERMISSION_NS}/memberOf"


def label_iri() -> str:
    """``perm:label`` — the LITERAL display name written on a team node."""
    return f"{_PERMISSION_NS}/label"


__all__ = [
    "corpus_iri",
    "dictionary_iri",
    "extraction_iri",
    "label_iri",
    "member_of_iri",
    "org_iri",
    "parent_iri",
    "public_iri",
    "relation_iri",
    "sparql_iri",
    "sparql_literal",
    "subject_iri_for_access_id",
    "team_iri",
    "team_iri_prefix",
    "user_iri",
    "validate_iri",
]
