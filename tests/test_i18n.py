from __future__ import annotations

from discord import Locale, app_commands

from core.i18n import _STRINGS, t
from core.translator import ScamGuardTranslator


class GuildConfigStub:
    def __init__(self, language: str | None) -> None:
        self.language = language

    def get(self, key: str, default=None):
        if key == "ui_language":
            return self.language
        return default


def test_french_and_english_have_the_same_keys() -> None:
    assert set(_STRINGS["fr"]) == set(_STRINGS["en"])


def test_default_language_is_french() -> None:
    assert t(None, "stats.scams") == "Scams détectés"


def test_english_guild_uses_english() -> None:
    assert t(GuildConfigStub("en"), "stats.scams") == "Scams detected"


def test_unknown_language_falls_back_to_french() -> None:
    assert t(GuildConfigStub("de"), "stats.scams") == "Scams détectés"


def test_missing_key_is_returned_as_is() -> None:
    assert t(None, "does.not.exist") == "does.not.exist"


def test_placeholders_are_formatted() -> None:
    assert "test" in t(GuildConfigStub("en"), "alert.generic", trigger="test")


async def test_command_descriptions_are_translated_in_french() -> None:
    translator = ScamGuardTranslator()
    description = app_commands.locale_str("Show a case")

    assert await translator.translate(description, Locale.french, None) == "Afficher un dossier"
    assert await translator.translate(description, Locale.american_english, None) is None
    assert await translator.translate(app_commands.locale_str("Unknown"), Locale.french, None) is None


async def test_parameter_descriptions_are_translated_in_french() -> None:
    translator = ScamGuardTranslator()
    description = app_commands.locale_str("Case number")

    assert await translator.translate(description, Locale.french, None) == "Numéro du dossier"
    assert await translator.translate(description, Locale.american_english, None) is None
