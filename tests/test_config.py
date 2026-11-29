from __future__ import annotations

from core.config import VersionManager, get_guild_config


def test_guild_config_persists_values_and_versions() -> None:
    gc = get_guild_config(10)
    gc.set("score_alert", 60)
    gc.set("score_alert", 70)

    reloaded = get_guild_config(10)
    assert reloaded.get("score_alert") == 70

    versions = VersionManager(gc).list()
    assert [entry["version"] for entry in versions] == [0, 1]

    assert VersionManager(gc).revert(1) is True
    assert get_guild_config(10).get("score_alert") == 60


def test_guild_config_falls_back_to_global_defaults() -> None:
    gc = get_guild_config(10)
    assert gc.get("ui_language", "fr") == "fr"


def test_actions_can_be_added_removed_and_cleared() -> None:
    gc = get_guild_config(10)
    gc.add_action("scam", {"type": "delete"})
    gc.add_action("scam", {"type": "ban"})

    assert gc.get_actions("scam") == [{"type": "delete"}, {"type": "ban"}]
    assert gc.remove_action("scam", 0) is True
    assert gc.get_actions("scam") == [{"type": "ban"}]

    gc.clear_actions("scam")
    assert gc.get_actions("scam") == []
