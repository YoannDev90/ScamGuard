"""Core commands — ping and test-detect."""

from __future__ import annotations

import logging
import time

import discord
from discord import app_commands
from discord.ext import commands
from core.config import get_guild_config
from core.i18n import t

log = logging.getLogger("bot.core")


class Core(commands.Cog, name="Core"):
    """Essential bot commands."""

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="ping", description=app_commands.locale_str("Show bot latency"))
    async def ping(self, interaction: discord.Interaction) -> None:
        gc = get_guild_config(interaction.guild_id) if interaction.guild_id else None
        start = time.perf_counter()
        await interaction.response.send_message(t(gc, "core.ping"), ephemeral=True)
        end = time.perf_counter()
        api_ms = round(self.bot.latency * 1000)
        response_ms = round((end - start) * 1000)
        embed = discord.Embed(title=t(gc, "core.pong"), colour=discord.Colour.green())
        embed.add_field(name=t(gc, "core.api_latency"), value=f"**{api_ms}** ms")
        embed.add_field(name=t(gc, "core.response_time"), value=f"**{response_ms}** ms")
        await interaction.edit_original_response(content=None, embed=embed)

    @app_commands.command(name="test-detect", description=app_commands.locale_str("Analyze a message against keywords"))
    @app_commands.guild_only()
    @app_commands.describe(
        message_id=app_commands.locale_str("Message ID"),
        channel=app_commands.locale_str("Channel (default: current)"),
    )
    async def test_detect(
        self,
        interaction: discord.Interaction,
        message_id: str,
        channel: discord.TextChannel = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        has_perm = interaction.permissions.manage_guild or interaction.permissions.manage_messages
        whitelisted = interaction.user.id in gc.get_whitelisted_users()
        if not has_perm and not whitelisted:
            await interaction.followup.send(t(gc, "core.perm_denied"), ephemeral=True)
            return
        channel = channel or interaction.channel
        try:
            msg = await channel.fetch_message(int(message_id))
        except ValueError:
            await interaction.followup.send(t(gc, "core.invalid_id"), ephemeral=True)
            return
        except discord.NotFound:
            await interaction.followup.send(t(gc, "core.message_not_found", channel=channel.mention), ephemeral=True)
            return
        except discord.Forbidden:
            await interaction.followup.send(t(gc, "core.access_denied"), ephemeral=True)
            return

        monitor = self.bot.get_cog("Monitor")
        if not monitor:
            await interaction.followup.send(t(gc, "core.monitor_unavailable"), ephemeral=True)
            return

        gc = get_guild_config(interaction.guild_id)
        result = await monitor.detector.analyze_message(msg, gc, event="manual")
        score = result["score"]
        is_scam = result["is_scam"]

        ec = gc.get("embed_colors", {})
        if is_scam:
            colour = discord.Colour(ec.get("scam", 0xE74C3C))
            status = t(gc, "core.status.scam", score=score)
        elif score >= gc.get("score_warn", 30):
            colour = discord.Colour(ec.get("suspicious", 0xE67E22))
            status = t(gc, "core.status.suspicious", score=score)
        else:
            colour = discord.Colour(ec.get("ok", 0x2ECC71))
            status = t(gc, "core.status.ok", score=score)

        embed = discord.Embed(title=t(gc, "core.analysis_title"), colour=colour, timestamp=discord.utils.utcnow())
        embed.add_field(name=t(gc, "core.status"), value=status, inline=False)
        embed.add_field(
            name=t(gc, "core.score"),
            value=t(gc, "core.score_value", score=score, threshold=gc.get("score_alert", 50)),
            inline=True,
        )
        embed.add_field(
            name=t(gc, "core.keywords"),
            value=t(gc, "core.keywords_value", warn=gc.get("score_warn", 30), alert=gc.get("score_alert", 50)),
            inline=True,
        )
        factors = result.get("factors", [])
        if factors:
            embed.add_field(name=t(gc, "core.factors"), value="```\n" + "\n".join(factors[:15]) + "\n```", inline=False)
        embed.add_field(name=t(gc, "core.message"), value=f"[Jump]({msg.jump_url}) | {msg.author.mention}", inline=False)
        if result.get("ocr_text"):
            embed.add_field(name=t(gc, "core.ocr"), value=f"```{result['ocr_text'][:500]}```", inline=False)
        details = result.get("details", "")
        if details:
            embed.add_field(name=t(gc, "core.details"), value=f"```{details[:500]}```", inline=False)
        embed.set_footer(text=f"ID: {msg.id}")
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Scan ─────────────────────────────────────────────────────────

    @app_commands.command(name="scan", description=app_commands.locale_str("Scan recent messages in a channel"))
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        channel=app_commands.locale_str("Channel to scan (default: current)"),
        limit=app_commands.locale_str("Number of messages to scan (max 200, default 50)"),
    )
    async def scan(
        self,
        interaction: discord.Interaction,
        channel: discord.TextChannel = None,
        limit: int = 50,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        channel = channel or interaction.channel

        monitor = self.bot.get_cog("Monitor")
        gc = get_guild_config(interaction.guild_id)
        if not monitor:
            await interaction.followup.send(t(gc, "core.monitor_unavailable"), ephemeral=True)
            return

        limit = min(limit, 200)

        status = await interaction.followup.send(
            t(gc, "core.scanning", limit=limit, channel=channel.mention),
            ephemeral=True,
        )

        total = 0
        scanned = 0
        scam_count = 0
        suspicious_count = 0
        banned_count = 0
        errors = 0

        async for msg in channel.history(limit=limit):
            total += 1
            if msg.author.bot:
                continue
            ignored_roles = gc.get_ignored("role_ids")
            if msg.author.id in gc.get_ignored("user_ids") or msg.channel.id in gc.get_ignored("channel_ids"):
                continue
            if any(r.id in ignored_roles for r in msg.author.roles):
                continue

            try:
                result = await monitor.detector.analyze_message(msg, gc, event="manual")
                scanned += 1
                if result.get("image_flag"):
                    banned_count += 1
                elif result["is_scam"]:
                    scam_count += 1
                elif result["score"] >= gc.get("score_warn", 30):
                    suspicious_count += 1
            except Exception:
                errors += 1

            if total % 25 == 0:
                await status.edit(content=t(gc, "core.scan_progress", total=total, limit=limit, scanned=scanned))

        embed = discord.Embed(
            title=t(gc, "core.scan_title", channel=channel.name),
            colour=discord.Colour.blue(),
            timestamp=discord.utils.utcnow(),
        )
        embed.add_field(name=t(gc, "core.scan_checked"), value=str(total), inline=True)
        if scanned != total:
            embed.add_field(name=t(gc, "core.scan_skipped"), value=str(total - scanned), inline=True)
        embed.add_field(name=t(gc, "core.scan_scams"), value=str(scam_count), inline=True)
        embed.add_field(name=t(gc, "core.scan_suspicious"), value=str(suspicious_count), inline=True)
        embed.add_field(name=t(gc, "core.scan_banned"), value=str(banned_count), inline=True)
        if errors:
            embed.add_field(name=t(gc, "core.scan_errors"), value=str(errors), inline=True)
        embed.set_footer(text=t(gc, "core.scan_footer", limit=limit))
        await status.edit(content=None, embed=embed)


    # ── Welcome ──────────────────────────────────────────────────────

    @commands.Cog.listener()
    async def on_guild_join(self, guild: discord.Guild) -> None:
        from core.config import config
        gc = get_guild_config(guild.id)
        desc = config.get("welcome_message") or t(gc, "core.welcome.desc", bot=self.bot.user.name)
        embed = discord.Embed(
            title=t(gc, "core.welcome.title", bot=self.bot.user.name),
            description=desc,
            colour=discord.Colour.blue(),
        )
        embed.add_field(name=t(gc, "core.welcome.quick_start"), value=t(gc, "core.welcome.quick_start_value"), inline=False)
        embed.add_field(name=t(gc, "core.welcome.guide"), value=t(gc, "core.welcome.guide_value"), inline=True)
        embed.add_field(name=t(gc, "core.welcome.config"), value=t(gc, "core.welcome.config_value"), inline=True)
        embed.add_field(name=t(gc, "core.welcome.protection"), value=t(gc, "core.welcome.protection_value"), inline=False)
        embed.set_footer(text=t(gc, "core.welcome.footer"))
        target = guild.system_channel or next(
            (ch for ch in guild.text_channels if ch.permissions_for(guild.me).send_messages), None
        )
        if target:
            try:
                await target.send(embed=embed)
            except discord.Forbidden:
                pass


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Core(bot))
