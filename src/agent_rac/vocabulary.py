"""Enterprise resource categories, normalized action lattice, and sensitivity vocabulary.

Provides a generic, extensible 10-category resource taxonomy, a 6-tier normalized
action lattice, 5 sensitivity levels, and canonical IRI round-trip helpers with
a registration API for enterprise-custom categories and action aliases.
"""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from enum import StrEnum

DEFAULT_IRI_BASE = "urn:agent-rac"

_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


def get_iri_base() -> str:
    """Return the configured IRI base (defaults to ``urn:agent-rac``)."""
    return os.getenv("IRI_BASE_URL", DEFAULT_IRI_BASE).rstrip("/")


class SensitivityLevel(StrEnum):
    """Data / control-plane sensitivity tiers (lowest to highest)."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    CONTROL_PLANE = "control_plane"

    @property
    def rank(self) -> int:
        return _SENSITIVITY_RANKS[self]


_SENSITIVITY_RANKS: dict[SensitivityLevel, int] = {
    SensitivityLevel.PUBLIC: 1,
    SensitivityLevel.INTERNAL: 2,
    SensitivityLevel.CONFIDENTIAL: 3,
    SensitivityLevel.RESTRICTED: 4,
    SensitivityLevel.CONTROL_PLANE: 5,
}


class ActionTier(StrEnum):
    """6-tier normalized action lattice (weakest to strongest)."""

    READ = "read"
    PROPOSE = "propose"
    EXECUTE = "execute"
    WRITE = "write"
    DELETE = "delete"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return _ACTION_RANKS[self]

    @classmethod
    def closure(cls, required: ActionTier) -> tuple[ActionTier, ...]:
        """Return *required* and every stronger tier that satisfies it."""
        members = list(cls)
        return tuple(members[members.index(required) :])


_ACTION_RANKS: dict[ActionTier, int] = {
    ActionTier.READ: 1,
    ActionTier.PROPOSE: 2,
    ActionTier.EXECUTE: 3,
    ActionTier.WRITE: 4,
    ActionTier.DELETE: 5,
    ActionTier.ADMIN: 6,
}


DEFAULT_ACTION_ALIASES: dict[str, ActionTier] = {
    # read
    "read": ActionTier.READ,
    "select": ActionTier.READ,
    "view": ActionTier.READ,
    "get": ActionTier.READ,
    "list": ActionTier.READ,
    "search": ActionTier.READ,
    "query": ActionTier.READ,
    "inspect": ActionTier.READ,
    # propose
    "propose": ActionTier.PROPOSE,
    "draft": ActionTier.PROPOSE,
    "suggest": ActionTier.PROPOSE,
    "submit": ActionTier.PROPOSE,
    # execute
    "execute": ActionTier.EXECUTE,
    "call": ActionTier.EXECUTE,
    "invoke": ActionTier.EXECUTE,
    "run": ActionTier.EXECUTE,
    "trigger": ActionTier.EXECUTE,
    # write
    "write": ActionTier.WRITE,
    "insert": ActionTier.WRITE,
    "update": ActionTier.WRITE,
    "create": ActionTier.WRITE,
    "add": ActionTier.WRITE,
    "edit": ActionTier.WRITE,
    "put": ActionTier.WRITE,
    "post": ActionTier.WRITE,
    "patch": ActionTier.WRITE,
    "publish": ActionTier.WRITE,
    "send": ActionTier.WRITE,
    # delete
    "delete": ActionTier.DELETE,
    "remove": ActionTier.DELETE,
    "drop": ActionTier.DELETE,
    "destroy": ActionTier.DELETE,
    "purge": ActionTier.DELETE,
    # admin
    "admin": ActionTier.ADMIN,
    "manage": ActionTier.ADMIN,
    "approve": ActionTier.ADMIN,
    "grant": ActionTier.ADMIN,
    "revoke": ActionTier.ADMIN,
    "owner": ActionTier.ADMIN,
}


class ResourceCategory(StrEnum):
    """The 10 canonical enterprise resource categories."""

    CODE = "code"
    TABLE = "table"
    DOC = "doc"
    MCP = "mcp"
    API = "api"
    QUEUE = "queue"
    SECRET = "secret"
    INFRA = "infra"
    USER = "user"
    AGENT = "agent"


@dataclass(frozen=True)
class CategorySpec:
    """Metadata and alias definition for a canonical or custom resource category."""

    name: str
    aliases: tuple[str, ...] = ()
    default_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    description: str = ""
    custom: bool = False


BUILTIN_CATEGORIES: tuple[CategorySpec, ...] = (
    CategorySpec(
        name=ResourceCategory.CODE.value,
        aliases=("file", "src", "module"),
        default_sensitivity=SensitivityLevel.INTERNAL,
        description="Source files, repositories, modules, and filesystem paths.",
    ),
    CategorySpec(
        name=ResourceCategory.TABLE.value,
        aliases=("db", "database"),
        default_sensitivity=SensitivityLevel.CONFIDENTIAL,
        description="Relational tables, schemas, and named databases.",
    ),
    CategorySpec(
        name=ResourceCategory.DOC.value,
        aliases=("corpus", "vector", "extraction", "dictionary"),
        default_sensitivity=SensitivityLevel.INTERNAL,
        description="Documents, corpora, vector stores, and knowledge artifacts.",
    ),
    CategorySpec(
        name=ResourceCategory.MCP.value,
        aliases=("tool",),
        default_sensitivity=SensitivityLevel.INTERNAL,
        description="MCP servers, tools, and callable agent capabilities.",
    ),
    CategorySpec(
        name=ResourceCategory.API.value,
        aliases=("http", "endpoint"),
        default_sensitivity=SensitivityLevel.INTERNAL,
        description="Outbound or internal HTTP/REST/GraphQL APIs and hosts.",
    ),
    CategorySpec(
        name=ResourceCategory.QUEUE.value,
        aliases=("channel", "topic"),
        default_sensitivity=SensitivityLevel.INTERNAL,
        description="Message queues, event topics, and external messaging channels.",
    ),
    CategorySpec(
        name=ResourceCategory.SECRET.value,
        aliases=("cred", "credential"),
        default_sensitivity=SensitivityLevel.RESTRICTED,
        description="Secrets, API keys, tokens, and credential vaults.",
    ),
    CategorySpec(
        name=ResourceCategory.INFRA.value,
        aliases=("script", "shell", "command"),
        default_sensitivity=SensitivityLevel.RESTRICTED,
        description="Shell commands, scripts, containers, and cloud infrastructure.",
    ),
    CategorySpec(
        name=ResourceCategory.USER.value,
        aliases=("team", "org", "role", "feature", "group"),
        default_sensitivity=SensitivityLevel.CONTROL_PLANE,
        description="Users, teams, organizations, roles, features, and resource groups.",
    ),
    CategorySpec(
        name=ResourceCategory.AGENT.value,
        aliases=(),
        default_sensitivity=SensitivityLevel.CONTROL_PLANE,
        description="AI agents and sub-agents subject to governance.",
    ),
)


@dataclass
class VocabularyRegistry:
    """Extensible registry for resource categories and action aliases."""

    _categories: dict[str, CategorySpec] = field(default_factory=dict)
    _category_aliases: dict[str, str] = field(default_factory=dict)
    _action_aliases: dict[str, ActionTier] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Reset registry to built-in 10 categories and default action aliases."""
        self._categories.clear()
        self._category_aliases.clear()
        self._action_aliases = dict(DEFAULT_ACTION_ALIASES)
        for spec in BUILTIN_CATEGORIES:
            self._categories[spec.name] = spec
            self._category_aliases[spec.name] = spec.name
            for alias in spec.aliases:
                self._category_aliases[alias] = spec.name

    # ── Category registration & lookup ─────────────────────────────────────

    def register_category(
        self,
        name: str,
        *,
        aliases: tuple[str, ...] | list[str] = (),
        default_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
        description: str = "",
    ) -> CategorySpec:
        """Register an enterprise-custom resource category.

        B27: built-in category names and aliases (``cred``, ``secret``, ``table``,
        ``code``, ``mcp``, ``api``...) can never be redefined, in any case or with
        surrounding whitespace or Unicode look-alikes, and an existing custom category
        can never be re-registered with a lower sensitivity or have its aliases taken.
        """
        if not isinstance(name, str):
            msg = f"Invalid category name: {name!r}"
            raise TypeError(msg)
        norm = unicodedata.normalize("NFKC", name).strip().casefold()
        if not _NAME_RE.match(norm) or not norm.isascii():
            msg = f"Invalid category name: {name!r}"
            raise ValueError(msg)
        if not isinstance(default_sensitivity, SensitivityLevel):
            default_sensitivity = SensitivityLevel(str(default_sensitivity).strip().lower())
        builtin_names = {c.name for c in BUILTIN_CATEGORIES}
        builtin_aliases = {a for c in BUILTIN_CATEGORIES for a in c.aliases} | builtin_names
        reserved_control = {"rac", "schema", "permissions"}
        if norm in builtin_aliases or norm in reserved_control:
            msg = f"Cannot override built-in or reserved resource category or alias: {norm!r}"
            raise ValueError(msg)
        existing = self._categories.get(norm)
        owner = self._category_aliases.get(norm)
        if owner is not None and owner != norm:
            msg = f"Category name {norm!r} is already an alias of {owner!r}"
            raise ValueError(msg)
        if existing is not None and default_sensitivity.rank < existing.default_sensitivity.rank:
            msg = (
                f"Cannot lower sensitivity of registered category {norm!r} "
                f"({existing.default_sensitivity.value} -> {default_sensitivity.value})"
            )
            raise ValueError(msg)
        norm_aliases = tuple(
            unicodedata.normalize("NFKC", a).strip().casefold() for a in aliases if a.strip()
        )
        for alias in norm_aliases:
            if not _NAME_RE.match(alias) or not alias.isascii():
                msg = f"Invalid category alias: {alias!r}"
                raise ValueError(msg)
            if alias in builtin_aliases:
                msg = f"Cannot hijack built-in resource category or alias: {alias!r}"
                raise ValueError(msg)
            alias_owner = self._category_aliases.get(alias)
            if alias_owner is not None and alias_owner != norm:
                msg = f"Alias {alias!r} already belongs to category {alias_owner!r}"
                raise ValueError(msg)
        spec = CategorySpec(
            name=norm,
            aliases=norm_aliases,
            default_sensitivity=default_sensitivity,
            description=description,
            custom=True,
        )
        self._categories[norm] = spec
        self._category_aliases[norm] = norm
        for alias in norm_aliases:
            self._category_aliases[alias] = norm
        return spec

    def list_categories(self) -> list[CategorySpec]:
        return list(self._categories.values())

    def resolve_category(self, prefix: str) -> CategorySpec:
        """Resolve a canonical category name or alias to its ``CategorySpec``."""
        key = prefix.strip().lower()
        canonical = self._category_aliases.get(key)
        if canonical is None:
            msg = f"Unknown resource category: {prefix!r}"
            raise ValueError(msg)
        return self._categories[canonical]

    def is_known_prefix(self, prefix: str) -> bool:
        return prefix.strip().lower() in self._category_aliases

    # ── Action lattice & alias registration ────────────────────────────────

    def register_action_alias(self, alias: str, tier: ActionTier | str) -> ActionTier:
        """Map an enterprise-custom action name onto one of the 6 ActionTier levels."""
        norm = alias.strip().lower()
        if not _NAME_RE.match(norm):
            msg = f"Invalid action alias: {alias!r}"
            raise ValueError(msg)
        resolved = tier if isinstance(tier, ActionTier) else ActionTier(tier.strip().lower())
        self._action_aliases[norm] = resolved
        return resolved

    def normalize_action(self, action: str | ActionTier) -> ActionTier:
        """Normalize an action name or alias to its canonical ``ActionTier``."""
        if isinstance(action, ActionTier):
            return action
        key = action.strip().lower()
        tier = self._action_aliases.get(key)
        if tier is None:
            msg = f"Unknown action: {action!r}"
            raise ValueError(msg)
        return tier

    def action_satisfies(self, held: str | ActionTier, required: str | ActionTier) -> bool:
        """Return True iff *held* action tier is >= *required* in the 6-tier lattice."""
        return self.normalize_action(held).rank >= self.normalize_action(required).rank

    def satisfying_actions(self, required: str | ActionTier) -> tuple[ActionTier, ...]:
        """Return all ActionTiers that satisfy *required*."""
        return ActionTier.closure(self.normalize_action(required))

    # ── Canonical IRI round-trip ───────────────────────────────────────────

    def resource_to_iri(self, resource: str, *, base: str | None = None) -> str:
        """Convert a canonical resource key (``<category>/<id>``) to a full IRI.

        Examples:
            ``table/orders``     -> ``urn:agent-rac/resource/table/orders``
            ``db/analytics``     -> ``urn:agent-rac/resource/table/db/analytics``
            ``code/src/app.py``  -> ``urn:agent-rac/resource/code/src/app.py``
            ``mcp/github/pr``    -> ``urn:agent-rac/resource/mcp/github/pr``
            ``secret/STRIPE_KEY``-> ``urn:agent-rac/resource/secret/STRIPE_KEY``
        """
        iri_base = (base or get_iri_base()).rstrip("/")
        raw = resource.strip()
        if not raw:
            msg = "Resource key must not be empty"
            raise ValueError(msg)
        if raw.startswith(f"{iri_base}/resource/"):
            return raw
        if "/" not in raw:
            msg = f"Resource key must be '<category>/<identifier>', got {resource!r}"
            raise ValueError(msg)
        prefix, ident = raw.split("/", 1)
        if not ident:
            msg = f"Resource identifier must not be empty in {resource!r}"
            raise ValueError(msg)
        spec = self.resolve_category(prefix)
        norm_prefix = prefix.strip().lower()
        if norm_prefix == spec.name:
            return f"{iri_base}/resource/{spec.name}/{ident}"
        # Preserve alias sub-namespace when alias != canonical (e.g. db/foo -> table/db/foo)
        return f"{iri_base}/resource/{spec.name}/{norm_prefix}/{ident}"

    def iri_to_resource(self, iri: str, *, base: str | None = None) -> tuple[str, str]:
        """Parse a canonical resource IRI back into ``(canonical_category, identifier)``."""
        iri_base = (base or get_iri_base()).rstrip("/")
        prefix = f"{iri_base}/resource/"
        if not iri.startswith(prefix):
            msg = f"IRI {iri!r} does not start with {prefix!r}"
            raise ValueError(msg)
        tail = iri.removeprefix(prefix)
        if "/" not in tail:
            msg = f"Resource IRI missing identifier: {iri!r}"
            raise ValueError(msg)
        cat, ident = tail.split("/", 1)
        spec = self.resolve_category(cat)
        return spec.name, ident

    def classify_resource(self, resource: str) -> CategorySpec:
        """Infer the ``CategorySpec`` for a resource key or IRI."""
        raw = resource.strip()
        base = get_iri_base()
        res_prefix = f"{base}/resource/"
        if raw.startswith(res_prefix):
            raw = raw.removeprefix(res_prefix)
        if raw.startswith("res:"):
            raw = raw.removeprefix("res:")
        if raw in ("db.*", "dbwildcard"):
            return self._categories[ResourceCategory.TABLE.value]
        if raw in ("http.*", "httpwildcard"):
            return self._categories[ResourceCategory.API.value]
        if "/" in raw:
            head = raw.split("/", 1)[0].lower()
            if self.is_known_prefix(head):
                return self.resolve_category(head)
            return self._categories[ResourceCategory.CODE.value]
        return self._categories[ResourceCategory.CODE.value]


# Default process-wide vocabulary registry
VOCABULARY = VocabularyRegistry()


def register_category(
    name: str,
    *,
    aliases: tuple[str, ...] | list[str] = (),
    default_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
    description: str = "",
) -> CategorySpec:
    return VOCABULARY.register_category(
        name,
        aliases=aliases,
        default_sensitivity=default_sensitivity,
        description=description,
    )


def register_action_alias(alias: str, tier: ActionTier | str) -> ActionTier:
    return VOCABULARY.register_action_alias(alias, tier)


def normalize_action(action: str | ActionTier) -> ActionTier:
    return VOCABULARY.normalize_action(action)


def action_satisfies(held: str | ActionTier, required: str | ActionTier) -> bool:
    return VOCABULARY.action_satisfies(held, required)


def satisfying_actions(required: str | ActionTier) -> tuple[ActionTier, ...]:
    return VOCABULARY.satisfying_actions(required)


def resource_to_iri(resource: str, *, base: str | None = None) -> str:
    return VOCABULARY.resource_to_iri(resource, base=base)


def iri_to_resource(iri: str, *, base: str | None = None) -> tuple[str, str]:
    return VOCABULARY.iri_to_resource(iri, base=base)


def classify_resource(resource: str) -> CategorySpec:
    return VOCABULARY.classify_resource(resource)


__all__ = [
    "BUILTIN_CATEGORIES",
    "DEFAULT_ACTION_ALIASES",
    "DEFAULT_IRI_BASE",
    "VOCABULARY",
    "ActionTier",
    "CategorySpec",
    "ResourceCategory",
    "SensitivityLevel",
    "VocabularyRegistry",
    "action_satisfies",
    "classify_resource",
    "get_iri_base",
    "iri_to_resource",
    "normalize_action",
    "register_action_alias",
    "register_category",
    "resource_to_iri",
    "satisfying_actions",
]
