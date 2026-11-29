"""Message surveillance — one detection, one embed, fast actions."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import time
from collections import OrderedDict

import discord
from discord import app_commands
from discord.ext import commands, tasks
from core.cases import create_case, delete_temp_action, due_temp_actions
from core.config import get_guild_config
from core.i18n import t
from core.quarantine import restore_quarantine
from core.stats import get_stats
from cogs._detection import Detector, record_deleted_message, record_member_join, urls_in_text
from cogs._runtime_signals import record_status_risk, record_typing, status_scan_allowed
from cogs._actions import execute_actions, _build_alert_embed
from cogs._feedback import FeedbackView

log = logging.getLogger("cogs.monitor")

_COOLDOWN_CLEANUP_INTERVAL = 600
_REPORTED_MAX = 10000
_ACTIONED_MAX = 10000
_reported: OrderedDict[int, None] = OrderedDict()
_VERIFICATION_LEVELS = {
    "none": discord.VerificationLevel.none,
    "low": discord.VerificationLevel.low,
    "medium": discord.VerificationLevel.medium,
    "high": discord.VerificationLevel.high,
    "highest": discord.VerificationLevel.highest,
}


class Monitor(commands.Cog, name="Monitor"):
    """Listens to messages, detects scams, executes actions, sends one alert."""

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.detector = Detector(bot)
        self._cooldowns: dict[int, float] = {}
        self._last_cooldown_cleanup = 0.0
        self._actioned: OrderedDict[int, None] = OrderedDict()
        self._joins: dict[int, list[float]] = {}
        self._last_raid: dict[int, float] = {}
        self._invite_uses: dict[int, dict[str, int]] = {}

    async def cog_load(self) -> None:
        self._temp_sweep.start()

    async def cog_unload(self) -> None:
        self._temp_sweep.cancel()
        await self.detector.close()

    @tasks.loop(seconds=60)
    async def _temp_sweep(self) -> None:
        for row in due_temp_actions(time.time()):
            guild = self.bot.get_guild(row["guild_id"])
            if guild is None:
                # Keep the row so the unban is retried if the bot rejoins.
                continue
            if row["action"] == "ban":
                try:
                    await guild.unban(discord.Object(id=row["user_id"]), reason="ScamGuard temporary ban expired")
                    log.info("Tempban expired user=%d guild=%d", row["user_id"], guild.id)
                except discord.HTTPException:
                    pass
            elif row["action"] == "quarantine":
                member = guild.get_member(row["user_id"])
                if member is None:
                    try:
                        member = await guild.fetch_member(row["user_id"])
                    except discord.HTTPException:
                        member = None
                if member is not None:
                    restored = await restore_quarantine(
                        guild,
                        member,
                        reason="ScamGuard temporary quarantine expired",
                    )
                    if restored is False:
                        log.warning("Temporary quarantine restore failed user=%d guild=%d", row["user_id"], guild.id)
                        continue
                    log.info("Temporary quarantine expired user=%d guild=%d", row["user_id"], guild.id)
            delete_temp_action(row["id"])

    @_temp_sweep.before_loop
    async def _before_temp_sweep(self) -> None:
        await self.bot.wait_until_ready()

    def _clean_cooldowns(self) -> None:
        now = time.time()
        if now - self._last_cooldown_cleanup < _COOLDOWN_CLEANUP_INTERVAL:
            return
        cutoff = now - 3600
        self._cooldowns = {k: v for k, v in self._cooldowns.items() if v >= cutoff}
        self._last_cooldown_cleanup = now

    async def _batch_cleanup(self, message: discord.Message) -> None:
        """Delete recent messages from the same author across visible channels (max 10)."""
        uid = message.author.id
        total = 0
        ch_count = 0
        for channel in message.guild.text_channels:
            if ch_count >= 10:
                break
            if not channel.permissions_for(message.guild.me).manage_messages:
                continue
            ch_count += 1
            try:
                found = []
                async for msg in channel.history(limit=30):
                    if msg.author.id == uid:
                        found.append(msg)
                if not found:
                    continue
                for i in range(0, len(found), 100):
                    batch = found[i:i + 100]
                    if len(batch) == 1:
                        await batch[0].delete()
                    else:
                        await channel.delete_messages(batch)
                    await asyncio.sleep(0.5)
                total += len(found)
            except (discord.Forbidden, discord.HTTPException):
                pass
            await asyncio.sleep(1)
        if total:
            log.info("Batch cleanup: deleted %d msgs from user %d in %d channels", total, uid, ch_count)

    # ── Alert embed ──────────────────────────────────────────────────

    def _alert_target(self, guild: discord.Guild, gc):
        ch_id = gc.get("alert_channel_id")
        target = self.bot.get_channel(ch_id) if ch_id else None
        if not target:
            names = gc.get("log_channel_names", ["logs", "admin", "alerts", "anti-scam"])
            target = next((c for c in guild.text_channels if c.name in names), None)
        return target

    async def _send_alert(self, message: discord.Message, result: dict, gc, actions_taken: list[str] | None = None, case_id: int | None = None) -> None:
        target = self._alert_target(message.guild, gc)
        if not target:
            return

        trigger = "banned_image" if result.get("image_flag") else ("scam" if result.get("is_scam") else "suspicious")
        embed = _build_alert_embed(message, result, gc, trigger=trigger, actions_taken=actions_taken, case_id=case_id)

        ping = ""
        ping_role = gc.get("ping_role_id")
        if ping_role:
            role = message.guild.get_role(ping_role)
            if role:
                ping = role.mention

        try:
            await target.send(content=ping or None, embed=embed, view=FeedbackView())
        except discord.Forbidden:
            log.warning("Cannot send alert to #%s", target.name)

    async def _dm_author(self, message: discord.Message, gc) -> None:
        try:
            text = gc.get("warn_message_default") or t(gc, "warn.default")
            await message.author.send(
                t(gc, "dm.body", text=text, server=message.guild.name, channel=message.channel.mention)
            )
            log.info("DM sent to %d guild=%d", message.author.id, message.guild.id)
        except discord.HTTPException:
            log.debug("DM blocked for %d guild=%d", message.author.id, message.guild.id)

    # ── Invite graph ─────────────────────────────────────────────────

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        for guild in self.bot.guilds:
            gc = get_guild_config(guild.id)
            if gc.get("invite_graph_enabled", False):
                self._invite_uses[guild.id] = await self._fetch_invite_uses(guild)

    async def _fetch_invite_uses(self, guild: discord.Guild) -> dict[str, int]:
        me = guild.me
        if me is None or not me.guild_permissions.manage_guild:
            return {}
        try:
            invites = await guild.invites()
        except (discord.Forbidden, discord.HTTPException):
            return {}
        return {invite.code: invite.uses or 0 for invite in invites}

    async def _resolve_inviter(self, guild: discord.Guild) -> int | None:
        before = self._invite_uses.get(guild.id)
        after = await self._fetch_invite_uses(guild)
        self._invite_uses[guild.id] = after
        if before is None:
            return None
        for code, uses in after.items():
            if uses > before.get(code, 0):
                try:
                    invites = await guild.invites()
                except (discord.Forbidden, discord.HTTPException):
                    return None
                invite = next((item for item in invites if item.code == code), None)
                return invite.inviter.id if invite and invite.inviter else None
        return None

    # ── Raid mode ────────────────────────────────────────────────────

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member) -> None:
        if member.bot:
            return
        gc = get_guild_config(member.guild.id)
        inviter_id = await self._resolve_inviter(member.guild) if gc.get("invite_graph_enabled", False) else None
        record_member_join(
            member.guild.id,
            member.id,
            created_at=member.created_at.timestamp(),
            inviter_id=inviter_id,
        )
        if not gc.get("raid_mode_enabled", False):
            return
        now = time.time()
        window = max(1, int(gc.get("raid_join_window", 60)))
        threshold = max(1, int(gc.get("raid_join_threshold", 10)))
        joins = [ts for ts in self._joins.get(member.guild.id, []) if now - ts <= window]
        joins.append(now)
        self._joins[member.guild.id] = joins
        if len(joins) < threshold:
            return
        cooldown = int(gc.get("raid_cooldown_seconds", 600))
        if now - self._last_raid.get(member.guild.id, 0) < cooldown:
            return
        self._last_raid[member.guild.id] = now
        self._joins[member.guild.id] = []
        try:
            await self._trigger_raid(member.guild, gc, len(joins))
        except Exception:
            log.exception("Raid mode failed guild=%d", member.guild.id)

    async def _trigger_raid(self, guild: discord.Guild, gc, joins: int) -> None:
        window = int(gc.get("raid_join_window", 60))
        seconds = max(0, min(int(gc.get("raid_slowmode_seconds", 30)), 21600))
        log.warning("Raid mode triggered guild=%d joins=%d window=%d", guild.id, joins, window)

        target = self._alert_target(guild, gc)
        if target:
            embed = discord.Embed(
                title=t(gc, "raid.detected", joins=joins, window=window),
                description=t(gc, "raid.applied", seconds=seconds),
                colour=discord.Colour.dark_red(),
                timestamp=discord.utils.utcnow(),
            )
            try:
                await target.send(embed=embed)
            except discord.HTTPException:
                pass

        me = guild.me
        if seconds and me:
            for channel in guild.text_channels:
                if not channel.permissions_for(me).manage_channels:
                    continue
                try:
                    await channel.edit(slowmode_delay=seconds, reason="ScamGuard raid mode")
                except discord.HTTPException:
                    continue

        level = _VERIFICATION_LEVELS.get(str(gc.get("raid_verification_level", "high")).lower())
        if level is not None and me and me.guild_permissions.manage_guild:
            try:
                await guild.edit(verification_level=level, reason="ScamGuard raid mode")
            except discord.HTTPException:
                pass

    # ── Main message handler ─────────────────────────────────────────

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        try:
            await self._on_message_inner(message)
        except Exception:
            log.exception("Unhandled error in on_message msg %d", message.id)

    @commands.Cog.listener()
    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        if after.author.bot or not after.guild:
            return
        if before.content == after.content and [a.url for a in before.attachments] == [a.url for a in after.attachments]:
            return
        added_urls = set(urls_in_text(after.content)) - set(urls_in_text(before.content))
        event = "edit_added_url" if added_urls else "edit"
        try:
            await self._on_message_inner(after, event=event)
        except Exception:
            log.exception("Unhandled error in on_message_edit msg %d", after.id)

    @commands.Cog.listener()
    async def on_message_delete(self, message: discord.Message) -> None:
        if message.author.bot or not message.guild:
            return
        record_deleted_message(message)

    @commands.Cog.listener()
    async def on_typing(self, channel: discord.abc.Messageable, user: discord.User, when: dt.datetime) -> None:
        guild = getattr(channel, "guild", None)
        if user.bot or guild is None:
            return
        gc = get_guild_config(guild.id)
        if not gc.get("signal_typing_enabled", False):
            return
        record_typing(guild.id, channel.id, user.id, when.timestamp())

    @commands.Cog.listener()
    async def on_presence_update(self, before: discord.Member, after: discord.Member) -> None:
        if after.bot or after.guild is None:
            return
        gc = get_guild_config(after.guild.id)
        if not gc.get("signal_presence_enabled", False):
            return
        before_status = self._custom_status(before)
        after_status = self._custom_status(after)
        if before_status == after_status:
            return
        if not after_status:
            record_status_risk(after.guild.id, after.id, [])
            return
        if not status_scan_allowed(after.guild.id, after.id, gc):
            return
        record_status_risk(
            after.guild.id,
            after.id,
            self.detector.scan_status(after_status, gc),
        )

    @staticmethod
    def _custom_status(member: discord.Member) -> str:
        for activity in getattr(member, "activities", []):
            if isinstance(activity, discord.CustomActivity):
                return activity.name or ""
        return ""

    async def _on_message_inner(self, message: discord.Message, *, event: str = "create") -> None:
        if message.author.bot and not getattr(message, "webhook_id", None):
            return
        if not message.guild:
            return

        gc = get_guild_config(message.guild.id)
        uid, cid, gid = message.author.id, message.channel.id, message.guild.id

        if uid in gc.get_ignored("user_ids"):
            return
        if cid in gc.get_ignored("channel_ids"):
            return
        ignored_roles = [r.id for r in getattr(message.author, "roles", []) if r.id in gc.get_ignored("role_ids")]
        if ignored_roles:
            return

        is_honeypot = cid in gc.get("honeypot_channel_ids", [])
        min_len = gc.get("message_min_length", 15)
        urls = await self.detector._get_image_urls(message, gc)
        if not is_honeypot and not urls and len(message.content.strip()) < min_len and event != "edit_added_url":
            return

        result = await self.detector.analyze_message(message, gc, event=event)
        if is_honeypot:
            result["score"] = max(result["score"], int(gc.get("honeypot_score", 100)))
            result["is_scam"] = True
            result["factors"].append(t(gc, "honeypot.triggered"))
            result["reason"] = f"Score {result['score']} (honeypot)"
            log.warning("Honeypot message msg=%d author=%d guild=%d", message.id, uid, gid)
            me = message.guild.me
            if me and message.channel.permissions_for(me).manage_messages:
                try:
                    await message.delete()
                    log.info("Honeypot message deleted msg=%d guild=%d", message.id, gid)
                except discord.HTTPException:
                    log.debug("Honeypot delete failed msg=%d guild=%d", message.id, gid)
        is_scam = result["is_scam"] or bool(result.get("image_flag"))
        is_sus = not is_scam and result["score"] >= gc.get("score_warn", 30)

        # Record stats
        sm = get_stats(gid)
        sm.increment_scanned()
        if is_scam:
            if result.get("image_flag"):
                sm.increment_banned_image()
            else:
                sm.increment_scam()
        elif is_sus:
            sm.increment_suspicious()

        if not is_scam and not is_sus:
            sm.flush()
            return

        # Reaction (visual feedback)
        reactions_cfg = gc.get("reactions", {})
        try:
            e_key = "banned_image" if result.get("image_flag") else ("scam" if is_scam else "suspicious")
            emoji = reactions_cfg.get(e_key, "\U0001f6a8")
            await message.add_reaction(emoji)
        except discord.HTTPException:
            pass

        # Cooldown: only skips alert spam, NOT actions
        cd = gc.get("cooldown_seconds", 300)
        now = message.created_at.timestamp()
        last = self._cooldowns.get(uid, 0)
        on_cooldown = (now - last) < cd

        trigger = "scam" if is_scam else "suspicious"
        actions = gc.get_actions(trigger)
        action_types = [a.get("type", "") for a in actions]

        # Execute actions once per message (always, cooldown or not); edits must not
        # re-run bans/kicks on a message that was already handled.
        executed_actions: list[str] = []
        if actions and message.id not in self._actioned:
            executed_actions = await execute_actions(trigger, message, result) or []
            self._actioned[message.id] = None
            while len(self._actioned) > _ACTIONED_MAX:
                self._actioned.popitem(last=False)
            sm.increment_actions()
            # Batch cleanup: if actions include delete, purge recent messages from same user
            if "delete" in action_types and message.channel.permissions_for(message.guild.me).manage_messages:
                await self._batch_cleanup(message)

        # auto_delete setting: delete the flagged scam message unless an action did it
        if is_scam and gc.get("auto_delete", False) and "delete" not in action_types:
            me = message.guild.me
            if me and message.channel.permissions_for(me).manage_messages:
                try:
                    await message.delete()
                    log.info("Auto-delete msg=%d guild=%d", message.id, gid)
                except discord.HTTPException:
                    log.debug("Auto-delete failed msg=%d guild=%d", message.id, gid)

        case_id = None
        if is_scam or executed_actions:
            try:
                case_id = create_case(
                    gid,
                    uid,
                    message_id=message.id,
                    channel_id=cid,
                    score=result["score"],
                    reason=result.get("reason", ""),
                    actions=executed_actions,
                )
            except Exception:
                log.exception("Case creation failed guild=%d msg=%d", gid, message.id)

        sm.flush()
        self._cooldowns[uid] = now
        self._clean_cooldowns()
        log.warning("DETECTED guild=%d msg=%d author=%d score=%d trigger=%s", gid, message.id, uid, result["score"], trigger)

        # Alert skipped if on cooldown (avoid spam in alert channel)
        if not on_cooldown:
            if gc.get("dm_author_on_alert", False) and "warn" not in action_types:
                await self._dm_author(message, gc)
            await self._send_alert(message, result, gc, actions_taken=executed_actions, case_id=case_id)
        else:
            log.debug("Alert skip (cooldown) user=%d msg=%d", uid, message.id)

    # ── Community reactions ──────────────────────────────────────────

    def _can_moderate(self, payload: discord.RawReactionActionEvent) -> bool:
        member = payload.member
        if member is None and payload.guild_id:
            guild = self.bot.get_guild(payload.guild_id)
            member = guild.get_member(payload.user_id) if guild else None
        if member is None:
            return False
        perms = member.guild_permissions
        return perms.manage_messages or perms.manage_guild

    @commands.Cog.listener()
    async def on_raw_reaction_add(self, payload: discord.RawReactionActionEvent) -> None:
        if payload.user_id == self.bot.user.id or not payload.guild_id:
            return
        gc = get_guild_config(payload.guild_id)
        emoji = str(payload.emoji)
        reactions_cfg = gc.get("reactions", {})
        is_clear = emoji == reactions_cfg.get("clear", "\u2705")
        is_report = gc.get("enable_report", True) and emoji == gc.get("report_emoji", "\U0001f46e")
        if not is_clear and not is_report:
            return

        channel = self.bot.get_channel(payload.channel_id)
        if not channel:
            return
        try:
            msg = await channel.fetch_message(payload.message_id)
        except discord.NotFound:
            return

        # Clear bot reactions
        if is_clear:
            for r in msg.reactions:
                if r.me:
                    try:
                        await r.remove(self.bot.user)
                    except discord.HTTPException:
                        pass

        # Report system — re-analyze with bonus score
        if not is_report:
            return
        try:
            await self._handle_report(msg, gc, can_moderate=self._can_moderate(payload))
        except Exception:
            log.debug("Report analysis failed for msg=%d", msg.id)

    async def _handle_report(self, message: discord.Message, gc, *, can_moderate: bool) -> dict | None:
        if message.id in _reported:
            return None
        _reported[message.id] = None
        while len(_reported) > _REPORTED_MAX:
            _reported.popitem(last=False)

        bonus = gc.get("report_score_bonus", 25)
        result = await self.detector.analyze_message(message, gc, event="report")
        result["score"] += bonus
        result["factors"].append(f"Report +{bonus}")
        if result["score"] >= gc.get("score_alert", 50):
            result["is_scam"] = True
            executed: list[str] = []
            if can_moderate:
                executed = await execute_actions("scam", message, result) or []
            else:
                log.info("Report by non-moderator: actions skipped msg=%d", message.id)
            case_id = None
            try:
                case_id = create_case(
                    message.guild.id,
                    message.author.id,
                    message_id=message.id,
                    channel_id=message.channel.id,
                    score=result["score"],
                    reason=result.get("reason", ""),
                    actions=executed,
                )
            except Exception:
                log.exception("Case creation failed for report msg=%d", message.id)
            await self._send_alert(message, result, gc, actions_taken=executed, case_id=case_id)
        else:
            log.info("Report: msg=%d score=%d (under threshold)", message.id, result["score"])
        return result

    async def handle_context_report(self, interaction: discord.Interaction, message: discord.Message) -> None:
        if not message.guild or message.author.bot:
            await interaction.response.send_message("Cannot report this message.", ephemeral=True)
            return
        gc = get_guild_config(message.guild.id)
        if not gc.get("enable_report", True):
            await interaction.response.send_message("Reporting is disabled.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        perms = interaction.user.guild_permissions
        can_moderate = perms.manage_messages or perms.manage_guild
        try:
            result = await self._handle_report(message, gc, can_moderate=can_moderate)
        except Exception:
            log.debug("Context report failed for msg=%d", message.id)
            await interaction.followup.send("Report failed.", ephemeral=True)
            return
        if result is None:
            text = "This message was already reported."
        elif result["score"] >= gc.get("score_alert", 50):
            text = "Report sent to moderators."
        else:
            text = "Report received; score below alert threshold."
        await interaction.followup.send(text, ephemeral=True)


@app_commands.context_menu(name="Signaler")
async def report_context(interaction: discord.Interaction, message: discord.Message) -> None:
    cog = interaction.client.get_cog("Monitor")
    if cog is None:
        await interaction.response.send_message("Monitor unavailable.", ephemeral=True)
        return
    await cog.handle_context_report(interaction, message)


async def setup(bot: commands.Bot) -> None:
    bot.tree.add_command(report_context, override=True)
    bot.add_view(FeedbackView())
    await bot.add_cog(Monitor(bot))
