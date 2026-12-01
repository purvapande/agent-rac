"""Permission graph seeder.

Called at application startup to append any missing feature, resource-group,
and user-type triples to an existing Oxigraph store without wiping it.

This is the safe upgrade path for existing deployments where the store was
already seeded from a previous version of initial_graph.ttl.
"""

from __future__ import annotations

import logging

import pyoxigraph

from .invariants import _BASE, GRAPH_IRI

logger = logging.getLogger(__name__)

_RDFS_LABEL = "http://www.w3.org/2000/01/rdf-schema#label"
_RDFS_COMMENT = "http://www.w3.org/2000/01/rdf-schema#comment"
_GRAPH_NODE = pyoxigraph.NamedNode(GRAPH_IRI)


def _iri(path: str) -> pyoxigraph.NamedNode:
    return pyoxigraph.NamedNode(f"{_BASE}/{path}")


def _add(store: pyoxigraph.Store, s: str, p: str, o: str) -> bool:
    """Add a triple to the named graph; return True if it was new."""
    quad = pyoxigraph.Quad(
        pyoxigraph.NamedNode(s),
        pyoxigraph.NamedNode(p),
        pyoxigraph.NamedNode(o),
        _GRAPH_NODE,
    )
    before = _count(store)
    store.add(quad)
    return _count(store) > before


def _add_label(store: pyoxigraph.Store, s: str, label: str) -> bool:
    quad = pyoxigraph.Quad(
        pyoxigraph.NamedNode(s),
        pyoxigraph.NamedNode(_RDFS_LABEL),
        pyoxigraph.Literal(label),
        _GRAPH_NODE,
    )
    before = _count(store)
    store.add(quad)
    return _count(store) > before


def _add_comment(store: pyoxigraph.Store, s: str, comment: str) -> bool:
    quad = pyoxigraph.Quad(
        pyoxigraph.NamedNode(s),
        pyoxigraph.NamedNode(_RDFS_COMMENT),
        pyoxigraph.Literal(comment),
        _GRAPH_NODE,
    )
    before = _count(store)
    store.add(quad)
    return _count(store) > before


def _count(store: pyoxigraph.Store) -> int:
    q = f"SELECT (COUNT(*) AS ?c) WHERE {{ GRAPH <{GRAPH_IRI}> {{ ?s ?p ?o }} }}"
    for row in store.query(q):
        t = row["c"]
        return int(t.value) if hasattr(t, "value") else int(str(t))
    return 0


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


def _remove_matching(store: pyoxigraph.Store, query: str) -> int:
    """Remove quads returned by a SELECT ?s ?p ?o query."""
    removed = 0
    for row in store.query(query):
        s = row["s"]
        p = row["p"]
        o = row["o"]
        quad = pyoxigraph.Quad(s, p, o, _GRAPH_NODE)
        before = _count(store)
        store.remove(quad)
        if _count(store) < before:
            removed += 1
    return removed


def _term_iri(term: object) -> str:
    """Return raw IRI value for pyoxigraph terms."""
    value = getattr(term, "value", None)
    if isinstance(value, str):
        return value
    return str(term).strip("<>")


def seed_can_access_foundation(store: pyoxigraph.Store) -> int:
    """Declare the can_access foundation predicates (idempotent).

    Adds rdfs:label + rdfs:comment for ``perm:memberOf`` and ``perm:can_access``.
    These declarations let dev tooling (e.g. SPARQL explorers) discover and
    document the predicates; the actual query semantics are supplied by
    ``access_query.build_accessible_ids`` at runtime.

    Returns the number of triples added (0 on a re-run).
    """
    added = 0
    for s_iri, label, comment in (
        (
            f"{_BASE}/permission/memberOf",
            "is member of",
            (
                "User → team, user → org, team → org. "
                "Transitive via SPARQL path 'perm:memberOf+'."
            ),
        ),
        (
            f"{_BASE}/permission/can_access",
            "can access (derived view)",
            (
                "Contract: U can_access S iff <user/U> perm:memberOf+ <S> "
                "OR S = 'COMMUNITY'."
            ),
        ),
    ):
        if _add_label(store, s_iri, label):
            added += 1
        if _add_comment(store, s_iri, comment):
            added += 1
    return added


def seed_missing_triples(
    store: pyoxigraph.Store,
    *,
    feature_registry: dict[str, str] | None = None,
) -> int:
    """Append any missing feature/group/user-type triples.

    Pass a ``{feature_name: label}`` mapping via *feature_registry* to seed
    feature labels. Returns the number of triples added.
    """
    added = 0
    feature_iri_base = f"{_BASE}/resource/feature/"

    # 0. Cleanup deprecated product feature triples from older seeds.
    # These were replaced by the minimal GraphPulse model:
    # team_documents, org_documents, personal_api_key.
    deprecated_product_features = [
        "document_upload",
        "change_request",
        "segment_merge",
        "segment_delete",
        "bulk_delete",
    ]
    for old in deprecated_product_features:
        old_feat_iri = f"{feature_iri_base}{old}"
        rm_q = f"""
        SELECT ?s ?p ?o WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?s ?p ?o .
            FILTER(?s = <{old_feat_iri}> || ?o = <{old_feat_iri}>)
          }}
        }}
        """
        removed = _remove_matching(store, rm_q)
        if removed:
            logger.info("Removed %d deprecated triple(s) for feature '%s'.", removed, old)

    # 0b. Remap and prune legacy admin feature aliases to canonical names.
    legacy_feature_aliases = {
        "permissions": "user_types",
        "resource_group_management": "resource_groups",
    }
    for legacy_name, canonical_name in legacy_feature_aliases.items():
        legacy_feat_iri = f"{feature_iri_base}{legacy_name}"
        canonical_feat_iri = f"{feature_iri_base}{canonical_name}"

        alias_link_q = f"""
        SELECT ?s ?p WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?s ?p <{legacy_feat_iri}> .
          }}
        }}
        """
        remapped = 0
        for row in store.query(alias_link_q):
            s = _term_iri(row["s"])
            p = _term_iri(row["p"])
            if not _exists(store, s, p, canonical_feat_iri):
                _add(store, s, p, canonical_feat_iri)
                added += 1
                remapped += 1

        # Remove all remaining references and labels for the legacy feature node.
        rm_legacy_q = f"""
        SELECT ?s ?p ?o WHERE {{
          GRAPH <{GRAPH_IRI}> {{
            ?s ?p ?o .
            FILTER(?s = <{legacy_feat_iri}> || ?o = <{legacy_feat_iri}>)
          }}
        }}
        """
        removed = _remove_matching(store, rm_legacy_q)
        if remapped or removed:
            logger.info(
                "Remapped legacy feature '%s' -> '%s' (added=%d, removed=%d).",
                legacy_name,
                canonical_name,
                remapped,
                removed,
            )

    # 0c. Default API-key admin identity → superadmin (same triple as initial_graph.ttl).
    # Access control is enforced only via Oxigraph ``has_role`` and role permissions; the API
    # key only gates HTTP. Existing deployments that never loaded the full TTL may miss
    # this link — append it idempotently here.
    #
    # TECH DEBT: Replace with identity-provider–driven user↔role sync when JWT/OAuth replaces
    # the shared key; keep all capability grants in the RDF graph, not in auth middleware.
    user_admin = f"{_BASE}/user/admin"
    has_role_iri = f"{_BASE}/permission/has_role"
    role_superadmin = f"{_BASE}/role/superadmin"
    if not _exists(store, user_admin, has_role_iri, role_superadmin):
        if _add(store, user_admin, has_role_iri, role_superadmin):
            added += 1
            logger.info("Seeded missing has_role(superadmin) for default API-key admin user.")

    # 1. Feature definitions
    for name, label in (feature_registry or {}).items():
        feat_iri = f"{feature_iri_base}{name}"
        if _add_label(store, feat_iri, label):
            added += 1
            logger.debug("Seeded feature label: %s", name)

    # 2. can_access foundation (perm:memberOf, perm:can_access predicate decls).
    # Idempotent — re-runs on existing dev stores are no-ops.
    added += seed_can_access_foundation(store)

    if added:
        logger.info("Permission graph seeder added %d missing triple(s).", added)
    return added


#: The actions that holding ``user_management`` at all used to include.
#:
#: ``user_has_feature`` hardcoded ``"view"`` until the action argument landed,
#: so a role holding ``user_management`` could assign AND revoke user types —
#: "view-only user management" was not a grant anybody could choose, because
#: the guard never asked the question. Asking for ``add``/``delete`` therefore
#: does not narrow an existing grant; it names what that grant already meant.
_USER_MANAGEMENT_IMPLIED_ACTIONS = ("add", "delete")


def backfill_user_management_actions(store: pyoxigraph.Store) -> int:
    """Grant ``add``/``delete`` to every existing ``user_management`` holder.

    Deliberately unconditional on ``perm:managedBy``, unlike
    :func:`seed_user_types_from_defaults`, which skips ``"admin"`` types so a
    human's panel edits survive a redeploy. That skip is exactly what strands
    them here: a deployment where an administrator edited ``manager`` or
    ``superadmin`` still holds ``user_management: ["view"]``, and the moment
    the guard starts asking for ``add``/``delete`` those administrators get
    403 on assign and revoke — they lose user administration outright.

    Adding the two actions restores the rights they already exercised, so it
    overrides no administrator's intent: nobody ever chose to withhold them
    (see :data:`_USER_MANAGEMENT_IMPLIED_ACTIONS`). A type that does not hold
    ``user_management`` is untouched — this grants nothing new to anyone.

    Idempotent: only missing triples are written. Returns the number added.
    """
    feature_iri = f"{_BASE}/resource/feature/user_management"
    role_base = f"{_BASE}/role/"
    q = f"""
    SELECT DISTINCT ?role WHERE {{
      GRAPH <{GRAPH_IRI}> {{
        ?role ?action <{feature_iri}> .
        FILTER(STRSTARTS(STR(?role), "{role_base}"))
      }}
    }}
    """
    # Materialise before writing — the loop below mutates the store the query
    # is reading from.
    role_iris = [_term_iri(row["role"]) for row in store.query(q)]

    added = 0
    for role_iri in role_iris:
        for action in _USER_MANAGEMENT_IMPLIED_ACTIONS:
            action_iri = f"{_BASE}/permission/{action}"
            if _exists(store, role_iri, action_iri, feature_iri):
                continue
            if _add(store, role_iri, action_iri, feature_iri):
                added += 1
                logger.info(
                    "Backfilled user_management '%s' for %s.",
                    action,
                    role_iri.removeprefix(role_base),
                )
    return added


async def seed_user_types_from_defaults(
    store: pyoxigraph.Store,
    session,  # noqa: ANN001
    *,
    pg=None,  # noqa: ANN001
    default_user_types: dict[str, object] | None = None,
    feature_registry: dict[str, str] | None = None,
    feature_allowed_actions: dict[str, set[str] | tuple[str, ...] | list[str]] | None = None,
) -> int:
    """Idempotently apply *default_user_types* into the permission graph.

    Three-branch per type, keyed on the ``perm:managedBy`` provenance marker:
      - absent (no role node)      -> create, then stamp managedBy=seed.
      - marker in (None, "seed")   -> reconcile features to the defaults
                                       (also the one-time adoption of a
                                       pre-existing, unmarked role), then
                                       stamp managedBy=seed.
      - marker == "admin"          -> skip; admin edits are authoritative.

    When *feature_registry* and *feature_allowed_actions* are provided, every
    feature/action in *default_user_types* is validated before any write
    (fail-fast). Returns the count of types created or reconciled.
    """
    if not default_user_types:
        return 0

    from .graph import PermissionGraph  # noqa: PLC0415

    if feature_registry is not None:
        for name, default in default_user_types.items():
            for feature, actions in default.features.items():  # type: ignore[attr-defined]
                if feature not in feature_registry:
                    raise ValueError(f"{name}: unknown feature {feature!r}")
                if feature_allowed_actions is not None:
                    for action in actions:
                        if action not in feature_allowed_actions[feature]:
                            raise ValueError(f"{name}.{feature}: bad action {action!r}")

    pg = pg or PermissionGraph()
    # Snapshot once: names are distinct, so a single pre-loop set is correct
    # (a type we create this run is a new distinct name, never re-checked).
    existing = {r["name"] for r in pg.list_user_types()}
    applied = 0
    for name, default in default_user_types.items():
        marker = pg.managed_by(name)
        if name not in existing:
            await pg.create_user_type(
                name,
                default.label,  # type: ignore[attr-defined]
                default.features,  # type: ignore[attr-defined]
                session,
                approver_id="system",
            )
            pg.set_managed_by(name, "seed")
            applied += 1
        elif marker in (None, "seed"):  # unmarked existing = one-time adopt
            await pg.update_user_type_features(
                name,
                default.features,  # type: ignore[attr-defined]
                session,
                approver_id="system",
            )
            pg.set_managed_by(name, "seed")
            applied += 1
        # marker == "admin": skip
    return applied
