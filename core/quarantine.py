"""Quarantine rollback shared by manual release, feedback and temp sweeps."""

from __future__ import annotations

import logging

import discord

from core.cases import delete_quarantine_snapshot, get_quarantine_snapshot
from core.config import get_guild_config

log = logging.getLogger("core.quarantine")


async def restore_quarantine(
    guild: discord.Guild,
    member: discord.Member,
    *,
    reason: str,
    gc=None,
) -> bool | None:
    """Remove the quarantine role and restore roles.

    Returns True when roles changed, False on a transient Discord error, and
    None when the member was not quarantined.
    """
    snapshot = get_quarantine_snapshot(guild.id, member.id)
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
            await member.edit(roles=roles, reason=reason)
        except discord.HTTPException:
            log.warning("Cannot restore quarantine roles for user=%d guild=%d", member.id, guild.id)
            return False
        delete_quarantine_snapshot(guild.id, member.id)
        return True

    gc = gc or get_guild_config(guild.id)
    role_id = gc.get("quarantine_role_id")
    role = guild.get_role(role_id) if role_id else None
    if role is None:
        return None
    try:
        await member.remove_roles(role, reason=reason)
    except discord.HTTPException:
        log.warning("Cannot remove quarantine role for user=%d guild=%d", member.id, guild.id)
        return False
    return True
