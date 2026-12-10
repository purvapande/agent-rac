"""Unit tests for US-01: Namespace cleanup & enterprise resource/action vocabulary."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_rac.vocabulary import (
    BUILTIN_CATEGORIES,
    DEFAULT_IRI_BASE,
    ActionTier,
    ResourceCategory,
    SensitivityLevel,
    VocabularyRegistry,
    action_satisfies,
    classify_resource,
    iri_to_resource,
    normalize_action,
    resource_to_iri,
    satisfying_actions,
)


def test_default_iri_base_is_urn_agent_rac() -> None:
    assert DEFAULT_IRI_BASE == "urn:agent-rac"


def test_zero_legacy_references_in_src_agent_rac() -> None:
    src_dir = Path(__file__).resolve().parent.parent / "src" / "agent_rac"
    forbidden = ("graph-weaver", "agent1", "agent2", "segmentation")
    offenders: list[str] = []
    for path in src_dir.rglob("*"):
        if path.is_file() and path.suffix in {".py", ".ttl", ".yaml", ".yml", ".md"}:
            text = path.read_text(encoding="utf-8")
            for token in forbidden:
                if token in text:
                    offenders.append(f"{path.name}: {token}")
    assert offenders == []


def test_ten_canonical_categories_exist() -> None:
    assert len(BUILTIN_CATEGORIES) == 10
    names = {c.name for c in BUILTIN_CATEGORIES}
    assert names == {c.value for c in ResourceCategory}


@pytest.mark.parametrize(
    ("key", "expected_cat", "expected_ident"),
    [
        ("code/src/app.py", "code", "src/app.py"),
        ("file/README.md", "code", "file/README.md"),
        ("table/orders", "table", "orders"),
        ("db/analytics", "table", "db/analytics"),
        ("doc/handbook/v1", "doc", "handbook/v1"),
        ("corpus/legal-2026", "doc", "corpus/legal-2026"),
        ("vector/embeddings", "doc", "vector/embeddings"),
        ("mcp/github/create_pr", "mcp", "github/create_pr"),
        ("tool/search", "mcp", "tool/search"),
        ("api/api.stripe.com/v1", "api", "api.stripe.com/v1"),
        ("http/example.com", "api", "http/example.com"),
        ("queue/billing-events", "queue", "billing-events"),
        ("channel/slack-alerts", "queue", "channel/slack-alerts"),
        ("secret/OPENAI_API_KEY", "secret", "OPENAI_API_KEY"),
        ("cred/aws-prod", "secret", "cred/aws-prod"),
        ("infra/deploy.sh", "infra", "deploy.sh"),
        ("script/migrate.py", "infra", "script/migrate.py"),
        ("user/alice", "user", "alice"),
        ("team/platform", "user", "team/platform"),
        ("org/acme", "user", "org/acme"),
        ("role/admin", "user", "role/admin"),
        ("agent/triage-bot", "agent", "triage-bot"),
    ],
)
def test_canonical_iri_round_trip_all_categories(
    key: str,
    expected_cat: str,
    expected_ident: str,
) -> None:
    iri = resource_to_iri(key)
    assert iri.startswith("urn:agent-rac/resource/")
    cat, ident = iri_to_resource(iri)
    assert cat == expected_cat
    assert ident == expected_ident


def test_custom_category_registration_and_round_trip() -> None:
    reg = VocabularyRegistry()
    spec = reg.register_category(
        "warehouse",
        aliases=("snowflake", "bigquery"),
        default_sensitivity=SensitivityLevel.CONFIDENTIAL,
        description="Cloud data warehouses",
    )
    assert spec.custom is True
    assert spec.default_sensitivity == SensitivityLevel.CONFIDENTIAL

    iri1 = reg.resource_to_iri("warehouse/finance_prod")
    assert iri1 == "urn:agent-rac/resource/warehouse/finance_prod"
    assert reg.iri_to_resource(iri1) == ("warehouse", "finance_prod")

    iri2 = reg.resource_to_iri("snowflake/marketing")
    assert reg.iri_to_resource(iri2) == ("warehouse", "snowflake/marketing")

    with pytest.raises(ValueError, match="Unknown resource category"):
        reg.resource_to_iri("nonexistent/foo")


def test_action_lattice_ordering_and_aliases() -> None:
    tiers = [
        ActionTier.READ,
        ActionTier.PROPOSE,
        ActionTier.EXECUTE,
        ActionTier.WRITE,
        ActionTier.DELETE,
        ActionTier.ADMIN,
    ]
    for i in range(len(tiers) - 1):
        assert tiers[i].rank < tiers[i + 1].rank
        assert action_satisfies(tiers[i + 1], tiers[i]) is True
        assert action_satisfies(tiers[i], tiers[i + 1]) is False

    assert normalize_action("select") == ActionTier.READ
    assert normalize_action("call") == ActionTier.EXECUTE
    assert normalize_action("insert") == ActionTier.WRITE
    assert normalize_action("update") == ActionTier.WRITE
    assert normalize_action("drop") == ActionTier.DELETE
    assert normalize_action("approve") == ActionTier.ADMIN

    assert satisfying_actions("write") == (
        ActionTier.WRITE,
        ActionTier.DELETE,
        ActionTier.ADMIN,
    )

    with pytest.raises(ValueError, match="Unknown action"):
        normalize_action("teleport")


def test_custom_action_alias_registration() -> None:
    reg = VocabularyRegistry()
    reg.register_action_alias("deploy", ActionTier.EXECUTE)
    assert reg.normalize_action("deploy") == ActionTier.EXECUTE
    assert reg.action_satisfies("write", "deploy") is True
    assert reg.action_satisfies("read", "deploy") is False


def test_sensitivity_levels_and_classify_resource() -> None:
    levels = list(SensitivityLevel)
    assert [s.value for s in levels] == [
        "public",
        "internal",
        "confidential",
        "restricted",
        "control_plane",
    ]
    for i in range(len(levels) - 1):
        assert levels[i].rank < levels[i + 1].rank

    assert classify_resource("secret/DB_PASS").default_sensitivity == SensitivityLevel.RESTRICTED
    assert classify_resource("table/users").name == "table"
    assert classify_resource("db.*").name == "table"
    assert classify_resource("http.*").name == "api"
