"""Action execution engine — runs configured actions on detection triggers."""

from __future__ import annotations

import datetime
import logging
import time
from typing import Optional

import discord
from core.cases import (
    add_temp_action,
    delete_quarantine_snapshot,
    get_quarantine_snapshot,
    save_quarantine_snapshot,
)
from core.config import get_guild_config
from core.i18n import t

log = logging.getLogger("cogs.actions")


def _build_alert_embed(message: discord.Message, result: dict, gc=None, *, trigger: str = "alert", actions_taken: list[str] | None = None, case_id: int | None = None) -> discord.Embed:
    """Simple alert embed — message content, actions, user, reports."""
    score = result.get("score", 0)
    if gc is None:
        from core.config import get_guild_config
        gc = get_guild_config(message.guild.id) if message.guild else None
    ec = gc.get("embed_colors", {}) if gc else {}
    scam_colour = ec.get("scam", 0xE74C3C)
    threshold = gc.get("embed_dark_red_threshold", 70) if gc else 70
    colour = discord.Colour.dark_red() if score >= threshold else discord.Colour(scam_colour)

    title = t(gc, f"alert.{trigger}") if trigger in ("scam", "suspicious", "banned_image") else t(gc, "alert.generic", trigger=trigger)

    embed = discord.Embed(title=title, colour=colour, timestamp=discord.utils.utcnow())
    embed.add_field(name=t(gc, "alert.author"), value=message.author.mention, inline=True)
    embed.add_field(name=t(gc, "alert.channel"), value=message.channel.mention, inline=True)

    content = message.content
    if content:
        embed.add_field(name=t(gc, "alert.message"), value=f"```{content[:1000]}```", inline=False)

    if case_id:
        embed.add_field(name=t(gc, "case.label"), value=f"#{case_id}", inline=True)

    if actions_taken:
        desc = "\n".join(f"- {t(gc, f'action.{a}')}" for a in actions_taken)
        embed.add_field(name=t(gc, "alert.actions"), value=desc, inline=False)

    factors = result.get("factors", [])
    if factors:
        embed.add_field(name=t(gc, "alert.reports"), value="\n".join(f"- {f}" for f in factors), inline=False)

    action_codes = ",".join(actions_taken or [])
    embed.set_footer(text=f"ID: {message.id} | user:{message.author.id} | actions:{action_codes} | case:{case_id or 0}")
    return embed


_ACTION_PERMS: dict[str, discord.Permissions] = {
    "delete": discord.Permissions(manage_messages=True),
    "kick": discord.Permissions(kick_members=True),
    "ban": discord.Permissions(ban_members=True),
    "tempban": discord.Permissions(ban_members=True),
    "softban": discord.Permissions(ban_members=True),
    "timeout": discord.Permissions(moderate_members=True),
    "quarantine": discord.Permissions(manage_roles=True),
    "add_role": discord.Permissions(manage_roles=True),
    "remove_role": discord.Permissions(manage_roles=True),
}


def _has_perm(guild: discord.Guild, atype: str) -> bool:
    need = _ACTION_PERMS.get(atype)
    if need is None:
        return True
    me = guild.me
    if me is None:
        return False
    return me.guild_permissions >= need


async def execute_actions(trigger: str, message: discord.Message, result: dict) -> list[str]:
    """Execute all configured actions for a trigger level (guild-specific)."""
    if not message.guild:
        return []
    gc = get_guild_config(message.guild.id)
    actions = gc.get_actions(trigger)
    if not actions:
        log.debug("No actions for trigger='%s' guild=%d", trigger, message.guild.id)
        return []

    member = message.author
    guild = message.guild
    reason = result.get("reason", f"ScamGuard: {trigger}")

    action_types = [a.get("type", "?") for a in actions]
    log.info("Executing actions %s for trigger='%s' guild=%d author=%d score=%d", action_types, trigger, guild.id, member.id, result.get("score", 0))

    embed = _build_alert_embed(message, result, gc, trigger=trigger, actions_taken=action_types)
    executed: list[str] = []

    for action in actions:
        atype = action.get("type")
        if not _has_perm(guild, atype):
            log.warning("Action %s skipped: bot lacks permission guild=%d", atype, guild.id)
            embed.add_field(name=t(gc, "alert.skipped"), value=t(gc, "alert.needs_perm", atype=atype), inline=False)
            continue
        try:
            if atype == "delete":
                await message.delete()
                log.info("Action: delete msg=%d guild=%d", message.id, guild.id)

            elif atype == "warn":
                default_warn = gc.get("warn_message_default") or t(gc, "warn.default")
                msg = action.get("message") or default_warn
                try:
                    await member.send(t(gc, "dm.body", text=msg, server=guild.name, channel=message.channel.mention))
                    log.info("Action: warn DM sent to %d", member.id)
                except discord.Forbidden:
                    log.debug("Action: warn DM blocked for %d", member.id)

            elif atype == "kick":
                await guild.kick(member, reason=reason)
                log.warning("Action: kick %d guild=%d reason=%s", member.id, guild.id, reason)

            elif atype == "ban":
                await guild.ban(member, reason=reason, delete_message_seconds=0)
                log.warning("Action: ban %d guild=%d", member.id, guild.id)

            elif atype == "tempban":
                duration = int(action.get("duration", 60))
                await guild.ban(member, reason=reason, delete_message_seconds=0)
                add_temp_action(guild.id, member.id, "ban", time.time() + duration * 60)
                log.warning("Action: tempban %d (%d min) guild=%d", member.id, duration, guild.id)

            elif atype == "softban":
                await guild.ban(member, reason=reason, delete_message_seconds=86400)
                await guild.unban(member)
                log.warning("Action: softban %d guild=%d", member.id, guild.id)

            elif atype == "timeout":
                duration = action.get("duration", 60)
                await member.timeout(datetime.timedelta(minutes=duration), reason=reason)
                log.info("Action: timeout %d (%d min) guild=%d", member.id, duration, guild.id)

            elif atype == "quarantine":
                role_id = action.get("role_id") or gc.get("quarantine_role_id")
                role = guild.get_role(role_id) if role_id else None
                if role:
                    created_snapshot = get_quarantine_snapshot(guild.id, member.id) is None
                    if created_snapshot:
                        previous_roles = [
                            r.id for r in member.roles
                            if r != guild.default_role and r != role and not r.managed
                        ]
                        save_quarantine_snapshot(guild.id, member.id, role.id, previous_roles)
                    try:
                        await member.edit(roles=[role], reason=reason)
                    except Exception:
                        if created_snapshot:
                            delete_quarantine_snapshot(guild.id, member.id)
                        raise
                    duration = action.get("duration")
                    if duration:
                        add_temp_action(
                            guild.id,
                            member.id,
                            "quarantine",
                            time.time() + int(duration) * 60,
                        )
                    log.warning("Action: quarantine %d role=%s guild=%d", member.id, role.name, guild.id)
                else:
                    log.debug("Action: quarantine role %s not found guild=%d", role_id, guild.id)

            elif atype == "notify_channel":
                channel_id = action.get("channel_id")
                target: Optional[discord.TextChannel] = guild.get_channel(channel_id) if channel_id else None
                if target:
                    await target.send(embed=embed)
                    log.info("Action: notify #%s guild=%d", target.name, guild.id)
                else:
                    log.debug("Action: notify_channel channel %s not found guild=%d", channel_id, guild.id)

            elif atype == "notify_role":
                role_id = action.get("role_id")
                role = guild.get_role(role_id) if role_id else None
                ping = role.mention if role else ""
                ch_id = gc.get("alert_channel_id")
                target = guild.get_channel(ch_id) if ch_id else message.channel
                await target.send(content=ping, embed=embed)
                log.info("Action: notify_role %s guild=%d", role.name if role else "?", guild.id)

            elif atype == "notify_user":
                user_ids = action.get("user_ids", [])
                mentions = " ".join(f"<@{uid}>" for uid in user_ids)
                ch_id = gc.get("alert_channel_id")
                target = guild.get_channel(ch_id) if ch_id else message.channel
                await target.send(content=mentions, embed=embed)
                log.info("Action: notify_user %s guild=%d", user_ids, guild.id)

            elif atype == "add_role":
                role_id = action.get("role_id")
                role = guild.get_role(role_id) if role_id else None
                if role:
                    await member.add_roles(role, reason=reason)
                    log.info("Action: +role %s to %d guild=%d", role.name, member.id, guild.id)
                else:
                    log.debug("Action: add_role role %s not found guild=%d", role_id, guild.id)

            elif atype == "remove_role":
                role_id = action.get("role_id")
                role = guild.get_role(role_id) if role_id else None
                if role:
                    await member.remove_roles(role, reason=reason)
                    log.info("Action: -role %s from %d guild=%d", role.name, member.id, guild.id)
                else:
                    log.debug("Action: remove_role role %s not found guild=%d", role_id, guild.id)

            elif atype == "log":
                ch_id = action.get("channel_id") or gc.get("alert_channel_id")
                target = guild.get_channel(ch_id) if ch_id else None
                if target:
                    await target.send(embed=embed)
                    log.info("Action: log to #%s guild=%d", target.name, guild.id)
                else:
                    log.debug("Action: log channel %s not found guild=%d", ch_id, guild.id)

            executed.append(atype)

        except discord.Forbidden:
            owner_id = guild.owner_id
            reason = t(gc, "alert.reason.owner") if member.id == owner_id else t(gc, "alert.reason.perms")
            log.warning("Action %s failed for %d guild=%d: %s", atype, member.id, guild.id, reason)
            embed.add_field(name=t(gc, "alert.failed"), value=t(gc, "alert.action_failed", atype=atype, reason=reason), inline=False)
        except discord.HTTPException as exc:
            log.warning("Action %s: HTTP error %d: %s guild=%d", atype, member.id, exc, guild.id)
        except Exception as exc:
            log.error("Action %s failed %d: %s guild=%d", atype, member.id, exc, guild.id)

    return executed
