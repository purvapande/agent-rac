"""D-40's community sentinel.

``build_accessible_ids`` (D-40's picker: turn a user's membership chain into
a flat ``access_id`` list, then ``WHERE access_id = ANY(:ids)``) is retired —
D-149 plan 6 Task 3 moved its last callers to ``assert_access`` /
``accessible_object_ids`` (``access_check.py``), which ask the same question
directly against the permission graph instead of pre-computing a subject-id
list. Its fail-soft (catch every exception, return ``{self, COMMUNITY}``,
log a warning) is D-40 behaviour D-149 forbids — the exception now
propagates and the surface answers honestly instead of masking a store blip
as "you only have your own data".

``COMMUNITY`` survives the columns, as an INPUT word only. Plan 6 Task 5
dropped ``kg_dictionary.access_id`` / ``kg_graph.access_id``, so nothing
stores the literal any more; what still spells it is a caller naming the
audience of a grant it is about to write (promote-to-community, the
starter-seed seeder), which ``subject_iri_for_access_id`` (``iri.py``) maps
to :func:`agent_rac.iri.public_iri`.
"""

from __future__ import annotations

COMMUNITY = "COMMUNITY"
