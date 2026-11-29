"""Shared command group — all commands under /config."""

from discord import app_commands

config = app_commands.Group(name="config", description=app_commands.locale_str("ScamGuard configuration"))
