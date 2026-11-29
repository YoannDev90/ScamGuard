from __future__ import annotations

from core.stats import StatsManager, get_stats


class GuildConfigStub:
    def __init__(self, language: str) -> None:
        self.language = language

    def get(self, key: str, default=None):
        if key == "ui_language":
            return self.language
        return default


def test_summary_uses_guild_language() -> None:
    stats = StatsManager(10)
    stats.increment_scanned()
    stats.increment_scam()
    stats.increment_feedback_false_positive()

    english = stats.summary(GuildConfigStub("en"))
    french = stats.summary(GuildConfigStub("fr"))

    assert "Total scanned:** 1" in english
    assert "Scams detected:** 1" in english
    assert "False positives:** 1" in english
    assert "Messages analysés" in french


def test_stats_are_cached_per_guild() -> None:
    first = get_stats(10)
    second = get_stats(10)

    assert first is second
    first.increment_scanned()
    assert second.data["total_scanned"] == 1
