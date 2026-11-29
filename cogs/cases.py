"""Case records, moderator notes and user appeals."""

from __future__ import annotations

import datetime as dt
import logging
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands
from core.cases import add_note, get_case, list_cases, set_status
from core.config import get_guild_config
from core.i18n import t
from core.quarantine import restore_quarantine

log = logging.getLogger("cogs.cases")

STATUS_CHOICES = [
    app_commands.Choice(name="Open", value="open"),
    app_commands.Choice(name="Confirmed", value="confirmed"),
    app_commands.Choice(name="False positive", value="false_positive"),
    app_commands.Choice(name="Released", value="released"),
    app_commands.Choice(name="Closed", value="closed"),
]

_STATUS_COLOURS = {
    "open": 0x3498DB,
    "confirmed": 0x2ECC71,
    "false_positive": 0xE67E22,
    "released": 0x1ABC9C,
    "closed": 0x95A5A6,
}


def _can_moderate(interaction: discord.Interaction) -> bool:
    perms = getattr(interaction.user, "guild_permissions", None)
    return bool(perms and (perms.manage_messages or perms.manage_guild))


def _case_embed(record: dict, gc) -> discord.Embed:
    embed = discord.Embed(
        title=f"#{record['id']} — {record['status']}",
        colour=_STATUS_COLOURS.get(record["status"], 0x95A5A6),
        timestamp=dt.datetime.fromtimestamp(record["created_at"], tz=dt.timezone.utc),
    )
    embed.add_field(name=t(gc, "case.user"), value=f"<@{record['user_id']}>\n`{record['user_id']}`", inline=True)
    embed.add_field(name=t(gc, "case.status"), value=record["status"], inline=True)
    embed.add_field(name=t(gc, "case.score"), value=str(record["score"]), inline=True)
    if record.get("channel_id"):
        embed.add_field(name=t(gc, "case.channel"), value=f"<#{record['channel_id']}>", inline=True)
    if record.get("message_id"):
        embed.add_field(name=t(gc, "case.message"), value=f"`{record['message_id']}`", inline=True)
    embed.add_field(name=t(gc, "case.reason"), value=(record.get("reason") or "—")[:1024], inline=False)
    embed.add_field(name=t(gc, "case.actions"), value=(record.get("actions") or "—")[:1024], inline=False)
    if record.get("notes"):
        embed.add_field(name=t(gc, "case.notes"), value=record["notes"][:1024], inline=False)
    if record.get("expires_at"):
        embed.add_field(name=t(gc, "case.expires"), value=f"<t:{int(record['expires_at'])}:R>", inline=True)
    embed.set_footer(text=t(gc, "case.footer", case_id=record["id"]))
    return embed


class Cases(commands.Cog, name="Cases"):
    """Case management and appeals."""

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    case = app_commands.Group(name="case", description=app_commands.locale_str("ScamGuard cases and appeals"))

    @case.command(name="view", description=app_commands.locale_str("Show a case"))
    @app_commands.guild_only()
    @app_commands.describe(
        case_id=app_commands.locale_str("Case number")
    )
    async def case_view(self, interaction: discord.Interaction, case_id: int) -> None:
        gc = get_guild_config(interaction.guild_id)
        if not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.no_perm"), ephemeral=True)
            return
        record = get_case(case_id)
        if not record or record["guild_id"] != interaction.guild_id:
            await interaction.response.send_message(t(gc, "case.not_found"), ephemeral=True)
            return
        await interaction.response.send_message(embed=_case_embed(record, gc), ephemeral=True)

    @case.command(name="list", description=app_commands.locale_str("List recent cases"))
    @app_commands.guild_only()
    @app_commands.choices(status=STATUS_CHOICES)
    @app_commands.describe(
        status=app_commands.locale_str("Filter by status")
    )
    async def case_list(self, interaction: discord.Interaction, status: Optional[str] = None) -> None:
        gc = get_guild_config(interaction.guild_id)
        if not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.no_perm"), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        records = list_cases(interaction.guild_id, status, 15)
        if not records:
            await interaction.followup.send(t(gc, "case.none"), ephemeral=True)
            return
        lines = [f"`#{r['id']}` <@{r['user_id']}> — **{r['status']}** — {r['score']}" for r in records]
        embed = discord.Embed(title=t(gc, "case.list_title"), description="\n".join(lines), colour=0x3498DB)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @case.command(name="note", description=app_commands.locale_str("Add a moderator note to a case"))
    @app_commands.guild_only()
    @app_commands.describe(
        case_id=app_commands.locale_str("Case number"),
        note=app_commands.locale_str("Note text"),
    )
    async def case_note(self, interaction: discord.Interaction, case_id: int, note: str) -> None:
        gc = get_guild_config(interaction.guild_id)
        if not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.no_perm"), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        record = get_case(case_id)
        if not record or record["guild_id"] != interaction.guild_id:
            await interaction.followup.send(t(gc, "case.not_found"), ephemeral=True)
            return
        add_note(case_id, interaction.user.id, note)
        await interaction.followup.send(t(gc, "case.note_added", case_id=case_id), ephemeral=True)

    @case.command(name="close", description=app_commands.locale_str("Close a case"))
    @app_commands.guild_only()
    @app_commands.describe(
        case_id=app_commands.locale_str("Case number")
    )
    async def case_close(self, interaction: discord.Interaction, case_id: int) -> None:
        gc = get_guild_config(interaction.guild_id)
        if not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.no_perm"), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        record = get_case(case_id)
        if not record or record["guild_id"] != interaction.guild_id:
            await interaction.followup.send(t(gc, "case.not_found"), ephemeral=True)
            return
        set_status(case_id, "closed")
        await interaction.followup.send(t(gc, "case.closed", case_id=case_id), ephemeral=True)

    @case.command(name="release", description=app_commands.locale_str("Lift quarantine and restore roles"))
    @app_commands.guild_only()
    @app_commands.describe(
        case_id=app_commands.locale_str("Case number"),
        reason=app_commands.locale_str("Optional audit reason"),
    )
    async def case_release(
        self,
        interaction: discord.Interaction,
        case_id: int,
        reason: Optional[str] = None,
    ) -> None:
        gc = get_guild_config(interaction.guild_id)
        if not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.no_perm"), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        record = get_case(case_id)
        if not record or record["guild_id"] != interaction.guild_id:
            await interaction.followup.send(t(gc, "case.not_found"), ephemeral=True)
            return
        guild = interaction.guild
        if guild is None:
            return
        member = guild.get_member(record["user_id"])
        if member is None:
            try:
                member = await guild.fetch_member(record["user_id"])
            except discord.HTTPException:
                member = None
        if member is None:
            await interaction.followup.send(t(gc, "case.release_no_member"), ephemeral=True)
            return
        audit_reason = f"ScamGuard release by {interaction.user} ({reason or 'manual'})"
        restored = await restore_quarantine(guild, member, reason=audit_reason, gc=gc)
        if restored is not True:
            await interaction.followup.send(t(gc, "case.release_nothing"), ephemeral=True)
            return
        set_status(case_id, "released")
        await interaction.followup.send(t(gc, "case.released", case_id=case_id), ephemeral=True)

    @case.command(name="reopen", description=app_commands.locale_str("Reopen a closed case"))
    @app_commands.guild_only()
    @app_commands.describe(
        case_id=app_commands.locale_str("Case number")
    )
    async def case_reopen(self, interaction: discord.Interaction, case_id: int) -> None:
        gc = get_guild_config(interaction.guild_id)
        if not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.no_perm"), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        record = get_case(case_id)
        if not record or record["guild_id"] != interaction.guild_id:
            await interaction.followup.send(t(gc, "case.not_found"), ephemeral=True)
            return
        set_status(case_id, "open")
        await interaction.followup.send(t(gc, "case.reopened", case_id=case_id), ephemeral=True)

    @case.command(name="appeal", description=app_commands.locale_str("Appeal a case you own"))
    @app_commands.describe(
        case_id=app_commands.locale_str("Case number"),
        message=app_commands.locale_str("Why should this case be reviewed?"),
    )
    async def case_appeal(self, interaction: discord.Interaction, case_id: int, message: str) -> None:
        gc = get_guild_config(interaction.guild_id) if interaction.guild_id else None
        record = get_case(case_id)
        if not record or (interaction.guild_id is not None and record["guild_id"] != interaction.guild_id):
            await interaction.response.send_message(t(gc, "case.not_found"), ephemeral=True)
            return
        gc = get_guild_config(record["guild_id"])
        if record["user_id"] != interaction.user.id and not _can_moderate(interaction):
            await interaction.response.send_message(t(gc, "case.appeal_denied"), ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        add_note(case_id, interaction.user.id, f"APPEAL: {message}")
        channel_id = gc.get("alert_channel_id")
        guild = interaction.guild or self.bot.get_guild(record["guild_id"])
        channel = guild.get_channel(channel_id) if guild and channel_id else None
        if channel is not None:
            try:
                await channel.send(
                    t(gc, "case.appeal_notice", case_id=case_id, user=interaction.user.mention, message=message[:500])
                )
            except discord.HTTPException:
                log.debug("Cannot post appeal for case #%d", case_id)
        await interaction.followup.send(t(gc, "case.appeal_added", case_id=case_id), ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Cases(bot))
