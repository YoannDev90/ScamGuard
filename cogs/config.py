"""Config commands — per-guild configuration via Discord."""

from __future__ import annotations

import logging
from copy import deepcopy
from pathlib import Path
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands
from core.commands import config
from core.config import config as global_cfg
from core.config import get_guild_config, VersionManager, clear_guild_config_cache

log = logging.getLogger("bot.config")

TRIGGER_CHOICES = [
    app_commands.Choice(name="scam", value="scam"),
    app_commands.Choice(name="suspicious", value="suspicious"),
    app_commands.Choice(name="banned_image", value="banned_image"),
]
ACTION_CHOICES = [
    app_commands.Choice(name="Delete message", value="delete"),
    app_commands.Choice(name="Warn via DM", value="warn"),
    app_commands.Choice(name="Kick", value="kick"),
    app_commands.Choice(name="Ban", value="ban"),
    app_commands.Choice(name="Temporary ban", value="tempban"),
    app_commands.Choice(name="Softban", value="softban"),
    app_commands.Choice(name="Timeout", value="timeout"),
    app_commands.Choice(name="Quarantine", value="quarantine"),
    app_commands.Choice(name="Notify channel", value="notify_channel"),
    app_commands.Choice(name="Ping a role", value="notify_role"),
    app_commands.Choice(name="Notify user", value="notify_user"),
    app_commands.Choice(name="Add role", value="add_role"),
    app_commands.Choice(name="Remove role", value="remove_role"),
    app_commands.Choice(name="Log to channel", value="log"),
]
SETTINGS_TYPES: dict[str, type | tuple] = {
    "ui_language": str,
    "score_alert": int, "score_warn": int, "no_text_bonus": int,
    "message_min_length": int,
    "honeypot_channel_ids": list, "honeypot_score": int,
    "raid_mode_enabled": bool, "raid_join_threshold": int, "raid_join_window": int,
    "raid_slowmode_seconds": int, "raid_verification_level": str, "raid_cooldown_seconds": int,
    "quarantine_role_id": (int, type(None)),
    "image_max_size": int, "image_download_timeout": int, "max_ocr_length": int,
    "qr_enabled": bool, "qr_score": int,
    "attachment_scan_enabled": bool, "suspicious_extensions": list, "archive_extensions": list,
    "attachment_score": int, "archive_score": int, "attachment_max_score": int, "attachment_max_size": int,
    "virustotal_enabled": bool, "virustotal_score": int,
    "language": list, "banned_images_threshold": int, "banned_images_score": int,
    "banned_images_dir": str,
    "log_channel_names": list, "alert_channel_id": (int, type(None)), "ping_role_id": (int, type(None)),
    "dm_author_on_alert": bool, "auto_delete": bool, "cooldown_seconds": int,
    "report_emoji": str, "enable_report": bool, "report_score_bonus": int,
    "reactions": dict, "embed_colors": dict, "embed_dark_red_threshold": int, "warn_message_default": str,
    "debug_mode": bool, "logging_level": str,
    "signal_account_age_days": int, "signal_account_age_score": int,
    "signal_join_age_days": int, "signal_join_age_score": int,
    "signal_first_interaction_score": int,
    "signal_image_only_score": int, "signal_no_avatar_score": int,
    "signal_crosspost_score": int, "signal_crosspost_window": int, "signal_crosspost_min_channels": int,
    "url_shorteners": list, "suspect_tlds": list, "trusted_domains": list,
    "url_new_domain_days": int, "url_new_domain_score": int,
    "url_shortener_score": int, "url_ip_score": int, "url_suspect_tld_score": int, "url_max_score": int,
    "invite_check_enabled": bool, "invite_new_server_days": int, "invite_new_server_score": int,
    "invite_small_server_members": int, "invite_small_server_score": int, "invite_max_score": int,
    "ai_enabled": bool, "ai_model": str, "ai_score_bonus": int,
}

KNOWN_SETTINGS = list(SETTINGS_TYPES.keys())


def _parse_value(value: str):
    if value.lower() in ("true", "yes", "on"):
        return True
    if value.lower() in ("false", "no", "off"):
        return False
    if value.lower() in ("null", "none"):
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    try:
        import json as _json
        if value.startswith(("[", "{")):
            return _json.loads(value)
    except Exception:
        pass
    return value


async def _key_autocomplete(interaction: discord.Interaction, current: str):
    return [app_commands.Choice(name=k, value=k) for k in KNOWN_SETTINGS if current.lower() in k.lower()][:25]


def _ec(gc, key: str, default: int) -> int:
    return gc.get("embed_colors", {}).get(key, default)


_KW_PER_PAGE = 20


class KeywordPageView(discord.ui.View):
    """Paginated view for keyword listing."""

    def __init__(self, lines: list[str], total: int) -> None:
        super().__init__(timeout=120)
        self.lines = lines
        self.total = total
        self.page = 0
        self.max_page = max(0, (len(lines) - 1) // _KW_PER_PAGE)
        self._update_buttons()

    def _update_buttons(self) -> None:
        self.prev_button.disabled = self.page == 0
        self.next_button.disabled = self.page >= self.max_page

    def build_page(self) -> discord.Embed:
        start = self.page * _KW_PER_PAGE
        end = start + _KW_PER_PAGE
        chunk = self.lines[start:end]
        text = "\n".join(chunk)
        embed = discord.Embed(
            title=f"Keywords ({self.total})",
            description=text or "None",
            colour=discord.Colour.blue(),
        )
        embed.set_footer(text=f"Page {self.page + 1}/{self.max_page + 1}")
        return embed

    @discord.ui.button(label="◀", style=discord.ButtonStyle.secondary)
    async def prev_button(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        self.page = max(0, self.page - 1)
        self._update_buttons()
        await interaction.response.edit_message(embed=self.build_page(), view=self)

    @discord.ui.button(label="▶", style=discord.ButtonStyle.secondary)
    async def next_button(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        self.page = min(self.max_page, self.page + 1)
        self._update_buttons()
        await interaction.response.edit_message(embed=self.build_page(), view=self)

    async def on_timeout(self) -> None:
        self.stop()


class ConfigModal(discord.ui.Modal, title="Config value"):
    def __init__(self, key: str, current, expected: type | tuple) -> None:
        super().__init__(title=f"Set {key}")
        self.key = key
        self.expected = expected
        label = key[:45]
        default = str(current) if current is not None else ""
        kwargs = dict(label=label, default=default, required=True)
        if expected is bool:
            self.value = discord.ui.TextInput(**kwargs, placeholder="true / false", max_length=5)
        elif expected in (int, float):
            self.value = discord.ui.TextInput(**kwargs, placeholder="Number", max_length=20)
        elif expected in (list, dict):
            self.value = discord.ui.TextInput(**kwargs, placeholder="JSON", max_length=2000, style=discord.TextStyle.paragraph)
        else:
            self.value = discord.ui.TextInput(**kwargs, max_length=1000)
        self.add_item(self.value)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        from core.config import get_guild_config
        gc = get_guild_config(interaction.guild_id)
        raw = self.value.value.strip()
        parsed = _parse_value(raw)
        exp = self.expected
        if exp is not None:
            if isinstance(exp, tuple):
                if not isinstance(parsed, exp):
                    names = " or ".join(t.__name__ for t in exp)
                    await interaction.response.send_message(f"`{self.key}` expects {names}, got `{type(parsed).__name__}`.", ephemeral=True)
                    return
            elif not isinstance(parsed, exp):
                await interaction.response.send_message(f"`{self.key}` expects `{exp.__name__}`, got `{type(parsed).__name__}`.", ephemeral=True)
                return
        try:
            gc.set(self.key, parsed)
            embed = discord.Embed(title="Config updated", colour=discord.Colour.green())
            embed.add_field(name="Key", value=f"`{self.key}`", inline=True)
            embed.add_field(name="Value", value=f"```{parsed}```", inline=False)
            await interaction.response.send_message(embed=embed, ephemeral=True)
        except Exception as exc:
            await interaction.response.send_message(f"Error: {exc}", ephemeral=True)


class Config(commands.Cog, name="Config"):
    """Configuration management — per-guild settings, actions, keywords."""

    actions = app_commands.Group(name="actions", description="Manage actions", parent=config)
    keywords = app_commands.Group(name="keywords", description="Manage keywords", parent=config)
    whitelist = app_commands.Group(name="whitelist", description="Manage whitelists", parent=config)
    versions = app_commands.Group(name="versions", description="Manage versions", parent=config)

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    # ── Show ─────────────────────────────────────────────────────────

    @config.command(name="show", description="Show server configuration")
    async def config_show(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        info = gc.to_dict()

        kw = gc.get_keywords()
        kw_lines = []
        for k in kw:
            enabled = k.get("enabled", True)
            kw_lines.append(f"{'✅' if enabled else '❌'} `{k['word']}` weight={k['weight']} — {k.get('desc', '')}")
        kw_text = "\n".join(kw_lines) if kw_lines else "Global defaults"

        actions = gc.data.get("actions", {})
        act_lines = []
        for t in ("scam", "suspicious", "banned_image"):
            for i, a in enumerate(actions.get(t, [])):
                extra = ", ".join(f"{k}={v}" for k, v in a.items() if k != "type")
                act_lines.append(f"`[{i}]` **{t}** → `{a['type']}` {extra}")
        act_text = "\n".join(act_lines) if act_lines else "No actions configured"

        settings_show = {
            "score_alert": gc.get("score_alert", 50),
            "score_warn": gc.get("score_warn", 30),
            "no_text_bonus": gc.get("no_text_bonus", 10),
            "language": "+".join(gc.get("language", ["fr", "en"])),
            "auto_delete": gc.get("auto_delete", False),
            "cooldown_seconds": gc.get("cooldown_seconds", 300),
            "banned_images_threshold": gc.get("banned_images_threshold", 20),
            "banned_images_score": gc.get("banned_images_score", 50),
            "debug_mode": gc.get("debug_mode", False),
            "logging_level": gc.get("logging_level", "INFO"),
        }
        set_text = "\n".join(f"- `{k}` → `{v}`" for k, v in settings_show.items())

        reactions_cfg = gc.get("reactions", {})
        react_text = (
            f"scam: {reactions_cfg.get('scam', '🚨')}\n"
            f"suspicious: {reactions_cfg.get('suspicious', '⚠️')}\n"
            f"banned_img: {reactions_cfg.get('banned_image', '🛡️')}\n"
            f"clear: {reactions_cfg.get('clear', '✅')}"
        ) if reactions_cfg else "Defaults"

        ecfg = gc.get("embed_colors", {})
        embed_cfg = gc.get("embed_dark_red_threshold", 70)
        colors_text = (
            f"dark threshold: {embed_cfg}\n"
            f"scam: #{ecfg.get('scam', 0xE74C3C):06x}\n"
            f"suspicious: #{ecfg.get('suspicious', 0xE67E22):06x}\n"
            f"banned_img: #{ecfg.get('banned_image', 0x9B59B6):06x}"
        ) if ecfg else "Defaults"

        embed = discord.Embed(
            title=f"Configuration — {interaction.guild.name}",
            colour=discord.Colour(_ec(gc, "config", 0x3498DB)),
            timestamp=discord.utils.utcnow(),
        )
        embed.add_field(name=f"Keywords ({len(kw)})", value=f"```{kw_text[:900]}```", inline=False)
        embed.add_field(name=f"Actions ({sum(len(v) for v in actions.values())})", value=act_text[:1000] or "None", inline=False)
        embed.add_field(name="Reactions", value=react_text, inline=True)
        embed.add_field(name="Embed colors", value=colors_text, inline=True)
        embed.add_field(name="Settings", value=set_text, inline=False)
        embed.set_footer(text=f"v{info['version']} • ID: {interaction.guild_id}")
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Get / Set ────────────────────────────────────────────────────

    @config.command(name="get", description="Show a config value")
    @app_commands.autocomplete(key=_key_autocomplete)
    async def config_get(self, interaction: discord.Interaction, key: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        val = gc.get(key)
        embed = discord.Embed(title=f"Config: {key}", colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        embed.add_field(name="Value", value=f"```{val}```", inline=False)
        embed.add_field(name="Type", value=type(val).__name__, inline=True)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @config.command(name="set", description="Update a config value")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.autocomplete(key=_key_autocomplete)
    async def config_set(self, interaction: discord.Interaction, key: str) -> None:
        gc = get_guild_config(interaction.guild_id)
        current = gc.get(key)
        expected = SETTINGS_TYPES.get(key, str)
        modal = ConfigModal(key, current, expected)
        await interaction.response.send_modal(modal)

    # ── Alert channel (quick-setup) ──────────────────────────────────

    @config.command(name="channel", description="Set the alert/log channel (quick setup)")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(channel="Channel for alerts and logs (default: this channel)")
    async def config_channel(
        self,
        interaction: discord.Interaction,
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        target = channel or interaction.channel
        if not isinstance(target, discord.TextChannel):
            await interaction.followup.send("Select a text channel.", ephemeral=True)
            return
        gc = get_guild_config(interaction.guild_id)
        gc.set("alert_channel_id", target.id)
        embed = discord.Embed(
            title="✅ Alert channel set",
            description=f"Alerts and logs will be sent to {target.mention}",
            colour=discord.Colour.green(),
        )
        await interaction.followup.send(embed=embed, ephemeral=True)

    @config.command(name="honeypot", description="Set the honeypot channel (omit to disable)")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(channel="Channel where any message is treated as a scam")
    async def config_honeypot(
        self,
        interaction: discord.Interaction,
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        if channel is None:
            gc.set("honeypot_channel_ids", [])
            await interaction.followup.send("Honeypot disabled.", ephemeral=True)
            return
        gc.set("honeypot_channel_ids", [channel.id])
        await interaction.followup.send(f"Honeypot channel set to {channel.mention}.", ephemeral=True)

    @config.command(name="raid", description="Enable or disable automatic raid mode")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(enabled="Turn automatic raid mode on or off")
    async def config_raid(self, interaction: discord.Interaction, enabled: bool) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.set("raid_mode_enabled", enabled)
        await interaction.followup.send(f"Raid mode {'enabled' if enabled else 'disabled'}.", ephemeral=True)

    @config.command(name="quarantine", description="Set the quarantine role (omit to disable)")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(role="Role applied by the quarantine action")
    async def config_quarantine(self, interaction: discord.Interaction, role: Optional[discord.Role] = None) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.set("quarantine_role_id", role.id if role else None)
        text = f"Quarantine role set to {role.mention}." if role else "Quarantine disabled."
        await interaction.followup.send(text, ephemeral=True)

    # ── Actions ──────────────────────────────────────────────────────

    @actions.command(name="list", description="List configured actions")
    @app_commands.choices(trigger=TRIGGER_CHOICES)
    async def config_actions_list(self, interaction: discord.Interaction, trigger: str = None) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        triggers = [trigger] if trigger else ["scam", "suspicious", "banned_image"]
        total = 0
        embed = discord.Embed(title="Configured actions", colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        for t in triggers:
            actions = gc.get_actions(t)
            total += len(actions)
            if actions:
                lines = [f"`[{i}]` **{a['type']}** " + ", ".join(f"{k}={v}" for k, v in a.items() if k != "type") for i, a in enumerate(actions)]
                embed.add_field(name=f"▸ {t} ({len(actions)})", value="\n".join(lines), inline=False)
            else:
                embed.add_field(name=f"▸ {t}", value="None", inline=False)
        embed.set_footer(text=f"{total} action(s)")
        await interaction.followup.send(embed=embed, ephemeral=True)

    @actions.command(name="add", description="Add an action")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(trigger=TRIGGER_CHOICES, action=ACTION_CHOICES)
    @app_commands.describe(
        trigger="Trigger level",
        action="Action type",
        channel="Channel (notify_channel, log)",
        role="Role (notify_role, add_role, remove_role)",
        user="User (notify_user)",
        duration="Minutes (timeout)",
        message="Custom text (warn)",
    )
    async def config_actions_add(
        self,
        interaction: discord.Interaction,
        trigger: str,
        action: str,
        channel: Optional[discord.TextChannel] = None,
        role: Optional[discord.Role] = None,
        user: Optional[discord.Member] = None,
        duration: Optional[int] = None,
        message: Optional[str] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        entry = {"type": action}
        if channel:
            entry["channel_id"] = channel.id
        if role:
            entry["role_id"] = role.id
        if user:
            entry["user_ids"] = [user.id]
        if duration:
            entry["duration"] = duration
        if message:
            entry["message"] = message
        gc.add_action(trigger, entry)
        embed = discord.Embed(title="Action added", colour=discord.Colour.green())
        embed.add_field(name="Trigger", value=trigger, inline=True)
        embed.add_field(name="Action", value=action, inline=True)
        extra = ", ".join(f"{k}={v}" for k, v in entry.items() if k != "type")
        if extra:
            embed.add_field(name="Parameters", value=extra, inline=False)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @actions.command(name="remove", description="Remove an action by index")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(trigger=TRIGGER_CHOICES)
    async def config_actions_remove(self, interaction: discord.Interaction, trigger: str, index: int) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ok = gc.remove_action(trigger, index)
        await interaction.followup.send(
            f"Action `[{index}]` removed from `{trigger}`." if ok else "Invalid index.",
            ephemeral=True,
        )

    @actions.command(name="clear", description="Clear all actions for a trigger")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(trigger=TRIGGER_CHOICES)
    async def config_actions_clear(self, interaction: discord.Interaction, trigger: str) -> None:
        await interaction.response.defer(ephemeral=True)
        get_guild_config(interaction.guild_id).clear_actions(trigger)
        await interaction.followup.send(f"Actions for `{trigger}` cleared.", ephemeral=True)

    # ── Keywords ─────────────────────────────────────────────────────

    @keywords.command(name="list", description="List keywords")
    async def config_keywords_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        kw = gc.get_keywords()
        if not kw:
            await interaction.followup.send("No keywords.", ephemeral=True)
            return
        lines = [f"{'✅' if k.get('enabled', True) else '❌'} `{k['word']}` weight={k['weight']} — {k.get('desc', '')}" for k in kw]
        view = KeywordPageView(lines, len(kw))
        embed = view.build_page()
        await interaction.followup.send(embed=embed, view=view, ephemeral=True)

    @keywords.command(name="add", description="Add a keyword")
    @app_commands.default_permissions(manage_guild=True)
    async def config_keywords_add(self, interaction: discord.Interaction, word: str, weight: int, desc: str = "") -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ok = gc.add_keyword(word, weight, desc)
        await interaction.followup.send(f"Keyword `{word}` added." if ok else f"`{word}` already exists.", ephemeral=True)

    @keywords.command(name="remove", description="Remove a keyword")
    @app_commands.default_permissions(manage_guild=True)
    async def config_keywords_remove(self, interaction: discord.Interaction, word: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ok = gc.remove_keyword(word)
        await interaction.followup.send(f"Keyword `{word}` removed." if ok else f"`{word}` not found.", ephemeral=True)

    @keywords.command(name="toggle", description="Enable/disable a keyword")
    @app_commands.default_permissions(manage_guild=True)
    async def config_keywords_toggle(self, interaction: discord.Interaction, word: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        state = gc.toggle_keyword(word)
        if state is None:
            await interaction.followup.send(f"`{word}` not found.", ephemeral=True)
        else:
            await interaction.followup.send(f"Keyword `{word}` {'enabled' if state else 'disabled'}.", ephemeral=True)

    # ── Ignore ───────────────────────────────────────────────────────

    @config.command(name="ignore", description="Add/remove an ignored entity")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(action=[
        app_commands.Choice(name="Add", value="add"),
        app_commands.Choice(name="Remove", value="remove"),
    ], target_type=[
        app_commands.Choice(name="User", value="user"),
        app_commands.Choice(name="Role", value="role"),
        app_commands.Choice(name="Channel", value="channel"),
    ])
    async def config_ignore(
        self,
        interaction: discord.Interaction,
        action: str,
        target_type: str,
        user: Optional[discord.User] = None,
        role: Optional[discord.Role] = None,
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        entity = user or role or channel
        if not entity:
            await interaction.followup.send("Specify a user, role or channel.", ephemeral=True)
            return
        gc = get_guild_config(interaction.guild_id)
        ok = gc.toggle_ignored(target_type, entity.id, action)
        if ok:
            await interaction.followup.send(f"{entity.mention} {'added to' if action == 'add' else 'removed from'} ignore list.", ephemeral=True)
        else:
            await interaction.followup.send(f"{entity.mention} already {'in' if action == 'add' else 'not in'} the list.", ephemeral=True)

    @config.command(name="ignore-list", description="List ignored users, roles and channels")
    async def config_ignore_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ignored = gc.data.get("ignored", {})
        lines = []
        for key, label in [("user_ids", "Users"), ("role_ids", "Roles"), ("channel_ids", "Channels")]:
            ids = ignored.get(key, [])
            if not ids:
                continue
            mentions = " ".join(
                f"<@{i}>" if key == "user_ids" else (f"<@&{i}>" if key == "role_ids" else f"<#{i}>")
                for i in ids
            )
            lines.append(f"**{label}:** {mentions}")
        if not lines:
            await interaction.followup.send("No ignored entities.", ephemeral=True)
            return
        embed = discord.Embed(title="Ignored entities", description="\n".join(lines), colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Whitelist domains ────────────────────────────────────────────

    @whitelist.command(name="domain-add", description="Whitelist a domain (bypass URL checks)")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(action=[
        app_commands.Choice(name="Add", value="add"),
        app_commands.Choice(name="Remove", value="remove"),
    ])
    async def config_whitelist_domain(
        self,
        interaction: discord.Interaction,
        action: str,
        domain: str,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        domain = domain.lower().removeprefix("www.").removeprefix("https://").removeprefix("http://").split("/")[0]
        if action == "add":
            ok = gc.add_whitelisted_domain(domain)
            await interaction.followup.send(f"Domain `{domain}` whitelisted." if ok else f"`{domain}` already whitelisted.", ephemeral=True)
        else:
            ok = gc.remove_whitelisted_domain(domain)
            await interaction.followup.send(f"Domain `{domain}` removed." if ok else f"`{domain}` not whitelisted.", ephemeral=True)

    @whitelist.command(name="domains", description="List whitelisted domains")
    async def config_whitelist_domains_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        domains = gc.get_whitelisted_domains()
        if not domains:
            await interaction.followup.send("No whitelisted domains.", ephemeral=True)
            return
        lines = [f"- `{d}`" for d in sorted(domains)]
        embed = discord.Embed(title=f"Whitelisted domains ({len(domains)})", description="\n".join(lines), colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        await interaction.followup.send(embed=embed, ephemeral=True)

    @whitelist.command(name="user", description="Add/remove a user whitelisted for /test-detect")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(action=[app_commands.Choice(name="Add", value="add"), app_commands.Choice(name="Remove", value="remove")])
    async def config_whitelist_user(self, interaction: discord.Interaction, action: str, user: discord.User) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        if action == "add":
            ok = gc.add_whitelisted_user(user.id)
            await interaction.followup.send(f"{user.mention} whitelisted for /test-detect." if ok else f"{user.mention} already whitelisted.", ephemeral=True)
        else:
            ok = gc.remove_whitelisted_user(user.id)
            await interaction.followup.send(f"{user.mention} removed from whitelist." if ok else f"{user.mention} not in whitelist.", ephemeral=True)

    @whitelist.command(name="users", description="List users whitelisted for /test-detect")
    async def config_whitelist_users_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        users = gc.get_whitelisted_users()
        if not users:
            await interaction.followup.send("No whitelisted users.", ephemeral=True)
            return
        mentions = " ".join(f"<@{uid}>" for uid in users)
        embed = discord.Embed(title=f"Whitelisted users ({len(users)})", description=mentions, colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Versions ─────────────────────────────────────────────────────

    @versions.command(name="list", description="List configuration versions")
    async def config_versions_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        vm = VersionManager(gc)
        versions = vm.list()
        if not versions:
            await interaction.followup.send("No version history.", ephemeral=True)
            return
        lines = [f"`v{v['version']}` — {v['date']}" for v in reversed(versions)]
        embed = discord.Embed(title="Version history", description="\n".join(lines), colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        embed.set_footer(text=f"Current version: v{gc.data.get('_version', 0)}")
        await interaction.followup.send(embed=embed, ephemeral=True)

    @versions.command(name="revert", description="Revert to a previous version")
    @app_commands.default_permissions(manage_guild=True)
    async def config_versions_revert(self, interaction: discord.Interaction, version: int) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)
        gc = get_guild_config(interaction.guild_id)
        vm = VersionManager(gc)
        ok = vm.revert(version)
        if ok:
            await interaction.followup.send(f"Config reverted to version `v{version}`.", ephemeral=True)
        else:
            await interaction.followup.send(f"Version `v{version}` not found.", ephemeral=True)

    # ── Reset ────────────────────────────────────────────────────────

    @config.command(name="reset", description="Reset guild config to defaults")
    @app_commands.default_permissions(manage_guild=True)
    async def config_reset(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.reset()
        await interaction.followup.send("Config reset to defaults.", ephemeral=True)

    # ── Banned image ─────────────────────────────────────────────────

    @config.command(name="banned-add", description="Add a banned image (phash) by upload or URL")
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        image="Upload the image file",
        url="Or paste an image URL",
        name="Optional file name (default: timestamp)",
    )
    async def config_banned_add(
        self,
        interaction: discord.Interaction,
        image: Optional[discord.Attachment] = None,
        url: Optional[str] = None,
        name: Optional[str] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)

        if not image and not url:
            await interaction.followup.send("Upload an image or provide a URL.", ephemeral=True)
            return

        try:
            import secrets as _secrets
            import string as _sstr
            if image:
                data = await image.read()
            else:
                monitor = self.bot.get_cog("Monitor")
                if not monitor:
                    await interaction.followup.send("Detection system not ready.", ephemeral=True)
                    return
                data = await monitor.detector._download(url, max_size=10_485_760)
                if not data:
                    await interaction.followup.send("Failed to download image from URL.", ephemeral=True)
                    return

            from PIL import Image as PILImage
            import imagehash
            import io

            img = PILImage.open(io.BytesIO(data))
            h = imagehash.phash(img)

            banned_dir = Path("banned_images")
            banned_dir.mkdir(exist_ok=True)
            random_name = "".join(_secrets.choice(_sstr.ascii_lowercase + _sstr.digits) for _ in range(12))
            path = banned_dir / f"{random_name}.png"
            img.save(path, "PNG")

            detector = self.bot.get_cog("Monitor")
            if detector:
                detector.detector.invalidate_banned_cache()

            embed = discord.Embed(title="✅ Banned image added", colour=discord.Colour.green())
            embed.add_field(name="File", value=f"`{path.name}`", inline=True)
            embed.add_field(name="phash", value=f"`{h}`", inline=True)
            embed.add_field(name="Size", value=f"{img.size[0]}×{img.size[1]}", inline=True)
            embed.set_thumbnail(url="attachment://image.png")
            await interaction.followup.send(embed=embed, ephemeral=True)

        except Exception as exc:
            log.exception("banned-add failed")
            await interaction.followup.send(f"Error: {exc}", ephemeral=True)

    # ── Export / Import ──────────────────────────────────────────────

    @config.command(name="export", description="Export guild config as JSON")
    @app_commands.default_permissions(manage_guild=True)
    async def config_export(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        import io
        import json
        data = json.dumps(gc.data, indent=2, ensure_ascii=False)
        fp = io.BytesIO(data.encode())
        await interaction.followup.send(file=discord.File(fp, f"scanguard_config_{interaction.guild_id}.json"), ephemeral=True)

    @config.command(name="import", description="Import guild config from a JSON file")
    @app_commands.default_permissions(manage_guild=True)
    async def config_import(self, interaction: discord.Interaction, file: discord.Attachment) -> None:
        await interaction.response.defer(ephemeral=True)
        try:
            import json
            data = json.loads(await file.read())
            if not isinstance(data, dict):
                raise ValueError("Root must be a JSON object")
            for required in ("guild_id", "settings", "keywords", "actions"):
                if required not in data:
                    raise ValueError(f"Missing required field: '{required}'")
            if not isinstance(data["settings"], dict) or not isinstance(data["keywords"], list) or not isinstance(data["actions"], dict):
                raise ValueError("settings, keywords, and actions must have correct types")
            gc = get_guild_config(interaction.guild_id)
            data["guild_id"] = interaction.guild_id
            data["_version"] = gc.data.get("_version", 0) + 1
            gc.data = data
            gc._invalidate_cache()
            gc._save()
            await interaction.followup.send(f"Config imported — {len(data['keywords'])} keywords, {len(data['settings'])} settings.", ephemeral=True)
        except Exception as exc:
            await interaction.followup.send(f"Import failed: {exc}", ephemeral=True)

    # ── Reload ───────────────────────────────────────────────────────

    @config.command(name="reload", description="Reload global config from files")
    @app_commands.default_permissions(manage_guild=True)
    async def config_reload(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        try:
            global_cfg.reload()
            clear_guild_config_cache()
            kw_count = len(global_cfg.keywords)
            await interaction.followup.send(
                f"Config reloaded — {kw_count} global keywords.",
                ephemeral=True,
            )
        except Exception as exc:
            await interaction.followup.send(f"Error: {exc}", ephemeral=True)


# ── Setup wizard ─────────────────────────────────────────────────────────

PROFILES = {
    "aggressive": {
        "emoji": "🔴", "label": "Aggressive",
        "desc": "Delete + ban. Zero tolerance.",
        "actions": {
            "scam": [{"type": "delete"}, {"type": "ban"}],
        },
    },
    "balanced": {
        "emoji": "🟡", "label": "Balanced",
        "desc": "Delete + timeout 60 min + warn DM.",
        "actions": {
            "scam": [{"type": "delete"}, {"type": "timeout", "duration": 60}, {"type": "warn"}],
        },
    },
    "gentle": {
        "emoji": "🟢", "label": "Gentle",
        "desc": "Warn DM only. Manual moderation.",
        "actions": {
            "scam": [{"type": "warn"}],
        },
    },
}

class SetupState:
    def __init__(self, guild_id: int, author_id: int):
        self.guild_id = guild_id
        self.author_id = author_id
        self.channel_id: int | None = None
        self.profile: str = "aggressive"
        self.auto_delete: bool = False
        self.dm_author: bool = False
        self.step: int = 0

    def apply(self, gc) -> None:
        profile = PROFILES[self.profile]
        actions = deepcopy(gc.data.get("actions", {}))
        actions.update({t: list(a) for t, a in profile["actions"].items()})
        gc.batch_apply(
            settings={
                "alert_channel_id": self.channel_id,
                "auto_delete": self.auto_delete,
                "dm_author_on_alert": self.dm_author,
            },
            actions=actions,
        )

    def summary(self) -> str:
        p = PROFILES[self.profile]
        return (
            f"**Channel:** <#{self.channel_id}>\n"
            f"**Profile:** {p['emoji']} {p['label']}\n"
            f"**Auto-delete:** {'✅' if self.auto_delete else '❌'}\n"
            f"**DM author:** {'✅' if self.dm_author else '❌'}"
        )


_wizards: dict[int, SetupState] = {}


class SetupView(discord.ui.View):
    def __init__(self, state: SetupState, guild: discord.Guild) -> None:
        super().__init__(timeout=300)
        self.state = state
        self.guild = guild

    def _build_step(self, state: SetupState):
        self.clear_items()
        embed: discord.Embed | None = None

        if state.step == 0:
            embed = discord.Embed(
                title="🚀 ScamGuard Setup",
                description=(
                    "Let's get your server protected in a few clicks.\n\n"
                    "I'll guide you through:\n"
                    "1. 📢 Pick an alert channel\n"
                    "2. 🛡️ Choose a security profile\n"
                    "3. ⚙️ Extra options\n"
                    "4. ✅ Review & apply\n\n"
                    "You can always tweak everything later with `/config` commands."
                ),
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text="Step 1/4 — Click Next to start")
            self.add_item(NavButton("▶️ Next", "next", self))

        elif state.step == 1:
            embed = discord.Embed(
                title="📢 Alert channel",
                description="Where should I send scam alerts and logs?",
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text="Step 1/4 — Pick a channel or keep current")
            self.add_item(ChannelSelect(self.state, self.guild, self))
            self.add_item(NavButton("◀️ Back", "prev", self))
            self.add_item(NavButton("Next ▶️", "next", self))
            self.add_item(NavButton("⏭️ Skip (current)", "next", self))

        elif state.step == 2:
            embed = discord.Embed(
                title="🛡️ Security profile",
                description="How aggressive should the bot be?\n\n**Aggressive** — Delete + ban + log\n**Balanced** — Delete + timeout + warn + log\n**Gentle** — Warn + log only, no automated bans\n\nYou can customise actions later with `/config actions add`.",
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text="Step 2/4 — Pick a profile")
            self.add_item(ProfileSelect(self.state, self))
            self.add_item(NavButton("◀️ Back", "prev", self))
            self.add_item(NavButton("Next ▶️", "next", self))

        elif state.step == 3:
            embed = discord.Embed(
                title="⚙️ Extra options",
                description="Toggle additional behaviours:",
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text="Step 3/4 — Toggle options")
            self.add_item(ToggleButton("auto_delete", "🗑️ Auto-delete", "Delete scam messages automatically", self.state, self))
            self.add_item(ToggleButton("dm_author", "✉️ DM author", "Send a DM to the flagged user", self.state, self))
            self.add_item(NavButton("◀️ Back", "prev", self))
            self.add_item(NavButton("Next ▶️", "next", self))

        elif state.step == 4:
            embed = discord.Embed(
                title="✅ Review & apply",
                description=f"{state.summary()}\n\nEverything look good?",
                colour=discord.Colour.green(),
            )
            embed.set_footer(text="Step 4/4 — Confirm to apply")
            self.add_item(NavButton("◀️ Back", "prev", self))
            self.add_item(ConfirmButton(self.state, self.guild, self))

        return embed

    async def render_initial(self, interaction: discord.Interaction) -> None:
        embed = self._build_step(self.state)
        if embed:
            await interaction.followup.send(embed=embed, view=self, ephemeral=True)

    async def render(self, interaction: discord.Interaction) -> None:
        embed = self._build_step(self.state)
        if embed:
            await interaction.response.edit_message(embed=embed, view=self)

    async def on_timeout(self) -> None:
        gid = self.state.guild_id
        _wizards.pop(gid, None)


class ChannelSelect(discord.ui.ChannelSelect):
    def __init__(self, state: SetupState, guild: discord.Guild, view: SetupView) -> None:
        super().__init__(channel_types=[discord.ChannelType.text], placeholder="Pick a channel…")
        self._state = state
        self._guild = guild
        self._view = view

    async def callback(self, interaction: discord.Interaction) -> None:
        self._state.channel_id = self.values[0].id
        await self._view.render(interaction)


class ProfileSelect(discord.ui.Select):
    def __init__(self, state: SetupState, view: SetupView) -> None:
        self._state = state
        self._view = view
        options = [
            discord.SelectOption(
                label=f"{p['emoji']} {p['label']}",
                description=p["desc"][:100],
                value=key,
                default=key == state.profile,
            )
            for key, p in PROFILES.items()
        ]
        super().__init__(placeholder="Pick a profile…", options=options)

    async def callback(self, interaction: discord.Interaction) -> None:
        self._state.profile = self.values[0]
        await self._view.render(interaction)


class ToggleButton(discord.ui.Button):
    def __init__(self, attr: str, label: str, desc: str, state: SetupState, view: SetupView) -> None:
        self._attr = attr
        self._state = state
        self._view = view
        current = getattr(state, attr)
        super().__init__(label=f"{'✅' if current else '❌'} {label}", style=discord.ButtonStyle.secondary if not current else discord.ButtonStyle.primary)

    async def callback(self, interaction: discord.Interaction) -> None:
        setattr(self._state, self._attr, not getattr(self._state, self._attr))
        await self._view.render(interaction)


class NavButton(discord.ui.Button):
    def __init__(self, label: str, direction: str, view: SetupView) -> None:
        self._direction = direction
        self._view = view
        super().__init__(label=label, style=discord.ButtonStyle.secondary if direction == "prev" else discord.ButtonStyle.primary)

    async def callback(self, interaction: discord.Interaction) -> None:
        if self._direction == "next":
            if self._view.state.step == 1 and self._view.state.channel_id is None:
                ch = interaction.channel
                if isinstance(ch, discord.TextChannel):
                    self._view.state.channel_id = ch.id
            self._view.state.step = min(self._view.state.step + 1, 4)
        else:
            self._view.state.step = max(self._view.state.step - 1, 0)
        await self._view.render(interaction)


class ConfirmButton(discord.ui.Button):
    def __init__(self, state: SetupState, guild: discord.Guild, view: SetupView) -> None:
        self._state = state
        self._guild = guild
        self._view = view
        super().__init__(label="✅ Apply configuration", style=discord.ButtonStyle.success)

    async def callback(self, interaction: discord.Interaction) -> None:
        if not self._state.channel_id:
            await interaction.response.send_message("Pick an alert channel first.", ephemeral=True)
            return
        gc = get_guild_config(self._state.guild_id)
        self._state.apply(gc)
        _wizards.pop(self._state.guild_id, None)
        embed = discord.Embed(title="✅ Setup complete!", description=self._state.summary(), colour=discord.Colour.green())
        embed.set_footer(text="Use /config to fine-tune")
        await interaction.response.edit_message(embed=embed, view=None)


class ConfigSetup(commands.Cog, name="Setup"):
    """Quick interactive setup wizard."""

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="setup", description="Interactive setup wizard — configure the bot in a few clicks")
    async def setup(self, interaction: discord.Interaction) -> None:
        if not interaction.guild:
            await interaction.response.send_message("Use this in a server.", ephemeral=True)
            return
        if _wizards.get(interaction.guild_id):
            await interaction.response.send_message("A setup is already in progress. Finish or wait for timeout.", ephemeral=True)
            return
        state = SetupState(interaction.guild_id, interaction.user.id)
        _wizards[interaction.guild_id] = state
        view = SetupView(state, interaction.guild)
        await interaction.response.defer(ephemeral=True)
        await view.render_initial(interaction)

    @app_commands.command(name="guide", description="Quick overview: what the bot does and how to use it")
    async def guide(self, interaction: discord.Interaction) -> None:
        embed = discord.Embed(
            title="🛡️ ScamGuard Guide",
            colour=discord.Colour.blue(),
            description=(
                "ScamGuard scans messages for scams using **OCR** (image text recognition) "
                "and **keyword matching**. When a scam is detected, it can automatically "
                "delete, warn, kick, ban, timeout, or log — depending on your config."
            ),
        )
        embed.add_field(name="🚀 Quick start", value="Run `/setup` — 4 steps, no IDs needed.", inline=False)
        embed.add_field(name="⚙️ Configuration", value=(
            "`/config show` — View current config\n"
            "`/config channel` — Set alert channel\n"
            "`/config set <key> <value>` — Change any setting\n"
            "`/config get <key>` — Read a setting\n"
            "`/config actions add` — Add an action\n"
            "`/config actions remove` — Remove an action\n"
            "`/config keywords list` — View scam keywords\n"
            "`/config reset` — Reset guild config"
        ), inline=False)
        embed.add_field(name="🔍 Detection", value=(
            "**Scam** (score ≥ 50): High-confidence scam\n"
            "**Suspicious** (score 30-49): Possible scam\n"
            "**Banned image** (phash match): Known scam image"
        ), inline=False)
        embed.add_field(name="📌 Permissions needed", value=(
            "Manage Server users can run `/config` mutations.\n"
            "Bot needs: View Channels, Read History, Send Messages, "
            "Manage Messages, Add Reactions, Kick/Ban/Timeout Members, Manage Roles."
        ), inline=False)
        embed.set_footer(text="ScamGuard • Questions? /guide")
        await interaction.response.send_message(embed=embed, ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Config(bot))
    await bot.add_cog(ConfigSetup(bot))

