"""Persistent feedback buttons attached to alerts."""

from __future__ import annotations

import logging
import re

import discord
from core.cases import delete_quarantine_snapshot, get_quarantine_snapshot, set_status
from core.config import get_guild_config
from core.i18n import t
from core.stats import get_stats

log = logging.getLogger("cogs.feedback")

_FOOTER_RE = re.compile(r"user:(\d+) \| actions:([a-z_,]*)(?: \| case:(\d+))?")


class FeedbackView(discord.ui.View):
    """Confirm or reject an alert; the footer carries the target user and actions."""

    def __init__(self, disabled: bool = False) -> None:
        super().__init__(timeout=None)
        if disabled:
            for child in self.children:
                child.disabled = True

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        perms = interaction.user.guild_permissions
        if not (perms.manage_messages or perms.manage_guild):
            gc = get_guild_config(interaction.guild_id)
            await interaction.response.send_message(t(gc, "feedback.no_perm"), ephemeral=True)
            return False
        return True

    @discord.ui.button(
        label="✅ Confirmer / Confirm",
        style=discord.ButtonStyle.success,
        custom_id="scamguard:fb:confirm",
    )
    async def confirm(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        gc = get_guild_config(interaction.guild_id)
        stats = get_stats(interaction.guild_id)
        stats.increment_feedback_confirmed()
        stats.flush()
        case_id = self._case_id(interaction)
        if case_id:
            set_status(case_id, "confirmed")
        log.info("Feedback confirmed guild=%d alert=%d by=%d", interaction.guild_id, interaction.message.id, interaction.user.id)
        await interaction.response.edit_message(view=FeedbackView(disabled=True))
        await interaction.followup.send(t(gc, "feedback.confirmed"), ephemeral=True)

    @discord.ui.button(
        label="❌ Faux positif / False positive",
        style=discord.ButtonStyle.danger,
        custom_id="scamguard:fb:false_positive",
    )
    async def false_positive(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        gc = get_guild_config(interaction.guild_id)
        stats = get_stats(interaction.guild_id)
        stats.increment_feedback_false_positive()
        stats.flush()
        case_id = self._case_id(interaction)
        if case_id:
            set_status(case_id, "false_positive")
        await self._undo(interaction, gc)
        log.info("Feedback false positive guild=%d alert=%d by=%d", interaction.guild_id, interaction.message.id, interaction.user.id)
        await interaction.response.edit_message(view=FeedbackView(disabled=True))
        await interaction.followup.send(t(gc, "feedback.false_positive_done"), ephemeral=True)

    def _case_id(self, interaction: discord.Interaction) -> int | None:
        if not interaction.message.embeds:
            return None
        match = _FOOTER_RE.search(interaction.message.embeds[0].footer.text or "")
        if not match or not match.group(3):
            return None
        return int(match.group(3))

    async def _undo(self, interaction: discord.Interaction, gc) -> None:
        if not interaction.guild or not interaction.message.embeds:
            return
        footer = interaction.message.embeds[0].footer.text or ""
        match = _FOOTER_RE.search(footer)
        if not match:
            return
        user_id = int(match.group(1))
        actions = {a for a in match.group(2).split(",") if a}
        guild = interaction.guild
        member = guild.get_member(user_id)
        if member is None:
            try:
                member = await guild.fetch_member(user_id)
            except discord.HTTPException:
                member = None
        if actions & {"ban", "tempban", "softban"}:
            try:
                await guild.unban(discord.Object(id=user_id), reason="ScamGuard false positive")
            except discord.HTTPException:
                pass
        if "timeout" in actions and member is not None:
            try:
                await member.timeout(None, reason="ScamGuard false positive")
            except discord.HTTPException:
                pass
        if "quarantine" in actions and member is not None:
            snapshot = get_quarantine_snapshot(guild.id, user_id)
            if snapshot:
                quarantine_role = guild.get_role(snapshot["quarantine_role_id"]) if snapshot["quarantine_role_id"] else None
                target_ids = set(snapshot["role_ids"]) | {r.id for r in member.roles if r != guild.default_role}
                if quarantine_role is not None:
                    target_ids.discard(quarantine_role.id)
                me = guild.me
                roles = [
                    role for role_id in target_ids
                    if (role := guild.get_role(role_id)) is not None
                    and not role.is_default()
                    and not role.managed
                    and (me is None or me.top_role > role)
                ]
                try:
                    await member.edit(roles=roles, reason="ScamGuard false positive")
                except discord.HTTPException:
                    pass
                delete_quarantine_snapshot(guild.id, user_id)
            else:
                role_id = gc.get("quarantine_role_id")
                role = guild.get_role(role_id) if role_id else None
                if role is not None:
                    try:
                        await member.remove_roles(role, reason="ScamGuard false positive")
                    except discord.HTTPException:
                        pass
