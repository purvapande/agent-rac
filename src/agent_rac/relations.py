"""D-149 — the relation lattice.

ONE ordering, declared once. ``closure`` is computed from the declaration
order, so a fourth relation cannot leave a stale per-relation table behind —
which is what a hand-written ``{viewer: [owner, editor, viewer], …}`` dict
would become the day someone adds one.

When inference arrives (GraphDB), ``closure`` is replaced by
``rdfs:subPropertyOf`` axioms and the SPARQL VALUES clause disappears. The
enum and its ordering do not change.
"""

from __future__ import annotations

from enum import StrEnum


class Relation(StrEnum):
    """Strongest first. Order IS the lattice."""

    OWNER = "owner"
    EDITOR = "editor"
    VIEWER = "viewer"

    @classmethod
    def closure(cls, required: Relation) -> tuple[Relation, ...]:
        """Every relation that satisfies *required* — itself and all stronger."""
        members = list(cls)
        return tuple(members[: members.index(required) + 1])


__all__ = ["Relation"]
