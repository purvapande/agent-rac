"""RFC 3987 IRI validation and safe SPARQL term formatting."""

from __future__ import annotations

import re

import pyoxigraph

from .invariants import _BASE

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


def parent_iri() -> str:
    return f"{_PERMISSION_NS}/parent"


__all__ = [
    "parent_iri",
    "sparql_iri",
    "sparql_literal",
    "validate_iri",
]
