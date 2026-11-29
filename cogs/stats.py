"""Stats commands — per-guild and global detection statistics."""

from __future__ import annotations

import logging

import discord
from discord import app_commands
from discord.ext import commands
from core.config import get_guild_config
from core.i18n import t
from core.stats import get_stats

log = logging.getLogger("cogs.stats")


class Stats(commands.Cog, name="Stats"):
    """Detection statistics."""

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="stats", description=app_commands.locale_str("Show detection statistics for this server"))
    @app_commands.guild_only()
    async def stats(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        sm = get_stats(interaction.guild_id)
        first = sm.get("first_seen", 0)
        embed = discord.Embed(
            title=t(gc, "stats.title", guild=interaction.guild.name),
            colour=discord.Colour.blue(),
            timestamp=discord.utils.utcnow(),
        )
        embed.add_field(name=t(gc, "stats.summary"), value=sm.summary(gc), inline=False)
        embed.add_field(
            name=t(gc, "stats.first_tracked"),
            value=f"<t:{first}:R>" if first else t(gc, "stats.na"),
            inline=True,
        )
        embed.set_footer(text=f"ID: {interaction.guild_id}")
        await interaction.followup.send(embed=embed, ephemeral=True)

    @app_commands.command(name="stats-reset", description=app_commands.locale_str("Reset detection statistics for this server"))
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_guild=True)
    async def stats_reset(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        sm = get_stats(interaction.guild_id)
        sm.reset()
        await interaction.followup.send(t(gc, "stats.reset"), ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Stats(bot))
