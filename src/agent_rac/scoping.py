"""Org level versus team level, in full.

``team_id`` present → the call is scoped to that team; absent → to the
organisation. Both functions feed the ``subject_iri`` argument that
``access_tuples.grant`` and ``access_check.accessible_object_ids`` already
take, so there is no second query, no new gate and no per-team branch in any
implementation.

The two differ only in the absent case, and deliberately: narrowing an absent
``team_id`` to the org on a READ would drop every ``scope='own'`` corpus out of
the default listing, which is today's behaviour and must not change.
"""

from __future__ import annotations

import uuid

from .iri import org_iri, team_iri


def grant_subject_iri(
    organisation_id: uuid.UUID | str, team_id: str | None
) -> str:
    """Who a scoped grant names. ``team_id`` → that team; ``None`` → the org."""
    return team_iri(organisation_id, team_id) if team_id else org_iri(organisation_id)


def list_subject_iri(
    organisation_id: uuid.UUID | str, team_id: str | None
) -> str | None:
    """What to narrow a listing to. ``None`` → unnarrowed: everything reached."""
    return team_iri(organisation_id, team_id) if team_id else None


__all__ = ["grant_subject_iri", "list_subject_iri"]
