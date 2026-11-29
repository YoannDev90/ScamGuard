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
from core.i18n import t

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
    "signal_first_message_seconds": int, "signal_first_message_score": int,
    "signal_burst_window": int, "signal_burst_count": int, "signal_burst_score": int,
    "signal_channel_burst_window": int, "signal_channel_burst_min_count": int,
    "signal_channel_burst_multiplier": float, "signal_channel_burst_score": int,
    "signal_join_burst_window": int, "signal_join_burst_threshold": int, "signal_join_burst_score": int,
    "signal_edit_link_score": int,
    "signal_delete_repost_window": int, "signal_delete_repost_score": int,
    "signal_template_reuse_window": int, "signal_template_reuse_min_length": int,
    "signal_template_reuse_score": int,
    "signal_cap_identity": int, "signal_cap_behavior": int, "signal_cap_content": int,
    "signal_cap_links": int, "signal_cap_media": int, "signal_cap_context": int, "signal_cap_weak": int,
    "signal_weight_identity": float, "signal_weight_behavior": float, "signal_weight_content": float,
    "signal_weight_links": float, "signal_weight_media": float, "signal_weight_context": float,
    "signal_weight_weak": float,
    "url_redirect_enabled": bool, "url_redirect_max_urls": int, "url_redirect_max_hops": int,
    "url_redirect_timeout": float, "url_redirect_chain_score": int,
    "url_redirect_cross_domain_score": int, "url_redirect_meta_refresh_score": int,
    "url_redirect_loop_score": int, "url_redirect_to_ip_score": int,
    "url_punycode_score": int, "url_mixed_script_score": int,
    "url_lookalike_score": int, "url_userinfo_score": int, "brand_domains": list,
    "attachment_double_ext_score": int, "attachment_rtlo_score": int,
    "attachment_hidden_ext_score": int, "attachment_mime_mismatch_score": int,
    "attachment_no_ext_dangerous_mime_score": int,
    "archive_inspect_enabled": bool, "archive_max_size": int, "archive_max_entries": int,
    "archive_max_uncompressed": int, "archive_encrypted_score": int,
    "archive_executable_score": int, "archive_password_hint_score": int, "archive_nested_score": int,
    "signal_typing_enabled": bool, "typing_absent_score": int, "typing_fast_score": int,
    "typing_stale_score": int, "typing_fast_seconds": float, "typing_stale_seconds": float,
    "typing_new_account_days": int,
    "signal_presence_enabled": bool, "status_url_score": int, "status_keyword_score": int,
    "status_invite_score": int, "status_lookalike_score": int, "status_scan_ttl": int,
    "status_scan_cooldown": int,
    "webhook_score": int, "trusted_webhook_ids": list, "staff_role_ids": list,
    "staff_mention_score": int, "everyone_mention_score": int,
    "reputation_enabled": bool, "reputation_prior_scam_score": int, "reputation_max_score": int,
    "reputation_trust_discount": int, "reputation_trust_max_discount": int, "reputation_min_cases": int,
    "invite_graph_enabled": bool, "invite_graph_window": int, "invite_cluster_threshold": int,
    "invite_cluster_score": int, "inviter_flagged_score": int,
    "account_cluster_enabled": bool, "account_cluster_window": int,
    "account_cluster_threshold": int, "account_cluster_score": int,
    "account_cluster_max_age_days": int,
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

    def __init__(self, lines: list[str], total: int, gc) -> None:
        super().__init__(timeout=120)
        self.lines = lines
        self.total = total
        self.gc = gc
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
            title=t(self.gc, "config.keywords.title", count=self.total),
            description=text or t(self.gc, "config.none"),
            colour=discord.Colour.blue(),
        )
        embed.set_footer(text=t(self.gc, "config.page", page=self.page + 1, pages=self.max_page + 1))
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


class ConfigModal(discord.ui.Modal):
    def __init__(self, key: str, current, expected: type | tuple, gc) -> None:
        super().__init__(title=t(gc, "config.modal.set", key=key))
        self.key = key
        self.expected = expected
        self.gc = gc
        label = key[:45]
        default = str(current) if current is not None else ""
        kwargs = dict(label=label, default=default, required=True)
        if expected is bool:
            self.value = discord.ui.TextInput(**kwargs, placeholder=t(gc, "config.modal.bool_placeholder"), max_length=5)
        elif expected in (int, float):
            self.value = discord.ui.TextInput(**kwargs, placeholder=t(gc, "config.modal.number_placeholder"), max_length=20)
        elif expected in (list, dict):
            self.value = discord.ui.TextInput(**kwargs, placeholder=t(gc, "config.modal.json_placeholder"), max_length=2000, style=discord.TextStyle.paragraph)
        else:
            self.value = discord.ui.TextInput(**kwargs, max_length=1000)
        self.add_item(self.value)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        gc = get_guild_config(interaction.guild_id)
        raw = self.value.value.strip()
        parsed = _parse_value(raw)
        exp = self.expected
        if exp is not None:
            if isinstance(exp, tuple):
                if not isinstance(parsed, exp):
                    names = " or ".join(t.__name__ for t in exp)
                    await interaction.response.send_message(
                        t(gc, "config.modal.expected_many", key=self.key, expected=names, actual=type(parsed).__name__),
                        ephemeral=True,
                    )
                    return
            elif not isinstance(parsed, exp):
                await interaction.response.send_message(
                    t(gc, "config.modal.expected_one", key=self.key, expected=exp.__name__, actual=type(parsed).__name__),
                    ephemeral=True,
                )
                return
        try:
            gc.set(self.key, parsed)
            embed = discord.Embed(title=t(gc, "config.updated"), colour=discord.Colour.green())
            embed.add_field(name=t(gc, "config.key"), value=f"`{self.key}`", inline=True)
            embed.add_field(name=t(gc, "config.value"), value=f"```{parsed}```", inline=False)
            await interaction.response.send_message(embed=embed, ephemeral=True)
        except Exception as exc:
            await interaction.response.send_message(t(gc, "config.error", error=exc), ephemeral=True)


class Config(commands.Cog, name="Config"):
    """Configuration management — per-guild settings, actions, keywords."""

    actions = app_commands.Group(name="actions", description=app_commands.locale_str("Manage actions"), parent=config)
    keywords = app_commands.Group(name="keywords", description=app_commands.locale_str("Manage keywords"), parent=config)
    whitelist = app_commands.Group(name="whitelist", description=app_commands.locale_str("Manage whitelists"), parent=config)
    versions = app_commands.Group(name="versions", description=app_commands.locale_str("Manage versions"), parent=config)

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    # ── Show ─────────────────────────────────────────────────────────

    @config.command(name="show", description=app_commands.locale_str("Show server configuration"))
    async def config_show(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        info = gc.to_dict()

        kw = gc.get_keywords()
        kw_lines = []
        for k in kw:
            enabled = k.get("enabled", True)
            kw_lines.append(f"{'✅' if enabled else '❌'} `{k['word']}` weight={k['weight']} — {k.get('desc', '')}")
        kw_text = "\n".join(kw_lines) if kw_lines else t(gc, "config.global_defaults")

        actions = gc.data.get("actions", {})
        act_lines = []
        for trigger in ("scam", "suspicious", "banned_image"):
            for i, a in enumerate(actions.get(trigger, [])):
                extra = ", ".join(f"{k}={v}" for k, v in a.items() if k != "type")
                act_lines.append(f"`[{i}]` **{trigger}** → `{a['type']}` {extra}")
        act_text = "\n".join(act_lines) if act_lines else t(gc, "config.actions.none")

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
        ) if reactions_cfg else t(gc, "config.defaults")

        ecfg = gc.get("embed_colors", {})
        embed_cfg = gc.get("embed_dark_red_threshold", 70)
        colors_text = (
            f"dark threshold: {embed_cfg}\n"
            f"scam: #{ecfg.get('scam', 0xE74C3C):06x}\n"
            f"suspicious: #{ecfg.get('suspicious', 0xE67E22):06x}\n"
            f"banned_img: #{ecfg.get('banned_image', 0x9B59B6):06x}"
        ) if ecfg else t(gc, "config.defaults")

        embed = discord.Embed(
            title=t(gc, "config.show.title", guild=interaction.guild.name),
            colour=discord.Colour(_ec(gc, "config", 0x3498DB)),
            timestamp=discord.utils.utcnow(),
        )
        embed.add_field(name=t(gc, "config.show.keywords", count=len(kw)), value=f"```{kw_text[:900]}```", inline=False)
        embed.add_field(
            name=t(gc, "config.show.actions", count=sum(len(v) for v in actions.values())),
            value=act_text[:1000] or t(gc, "config.none"),
            inline=False,
        )
        embed.add_field(name=t(gc, "config.show.reactions"), value=react_text, inline=True)
        embed.add_field(name=t(gc, "config.show.colors"), value=colors_text, inline=True)
        embed.add_field(name=t(gc, "config.show.settings"), value=set_text, inline=False)
        embed.set_footer(text=t(gc, "config.show.footer", version=info["version"], guild_id=interaction.guild_id))
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Get / Set ────────────────────────────────────────────────────

    @config.command(name="get", description=app_commands.locale_str("Show a config value"))
    @app_commands.autocomplete(key=_key_autocomplete)
    async def config_get(self, interaction: discord.Interaction, key: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        val = gc.get(key)
        embed = discord.Embed(title=t(gc, "config.get.title", key=key), colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        embed.add_field(name=t(gc, "config.value"), value=f"```{val}```", inline=False)
        embed.add_field(name=t(gc, "config.type"), value=type(val).__name__, inline=True)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @config.command(name="set", description=app_commands.locale_str("Update a config value"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.autocomplete(key=_key_autocomplete)
    async def config_set(self, interaction: discord.Interaction, key: str) -> None:
        gc = get_guild_config(interaction.guild_id)
        current = gc.get(key)
        expected = SETTINGS_TYPES.get(key, str)
        modal = ConfigModal(key, current, expected, gc)
        await interaction.response.send_modal(modal)

    # ── Alert channel (quick-setup) ──────────────────────────────────

    @config.command(name="channel", description=app_commands.locale_str("Set the alert/log channel (quick setup)"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        channel=app_commands.locale_str("Channel for alerts and logs (default: this channel)")
    )
    async def config_channel(
        self,
        interaction: discord.Interaction,
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        target = channel or interaction.channel
        if not isinstance(target, discord.TextChannel):
            await interaction.followup.send(t(gc, "config.channel.select"), ephemeral=True)
            return
        gc.set("alert_channel_id", target.id)
        embed = discord.Embed(
            title=t(gc, "config.channel.title"),
            description=t(gc, "config.channel.desc", channel=target.mention),
            colour=discord.Colour.green(),
        )
        await interaction.followup.send(embed=embed, ephemeral=True)

    @config.command(name="honeypot", description=app_commands.locale_str("Set the honeypot channel (omit to disable)"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        channel=app_commands.locale_str("Channel where any message is treated as a scam")
    )
    async def config_honeypot(
        self,
        interaction: discord.Interaction,
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        if channel is None:
            gc.set("honeypot_channel_ids", [])
            await interaction.followup.send(t(gc, "config.honeypot.disabled"), ephemeral=True)
            return
        gc.set("honeypot_channel_ids", [channel.id])
        await interaction.followup.send(t(gc, "config.honeypot.set", channel=channel.mention), ephemeral=True)

    @config.command(name="raid", description=app_commands.locale_str("Enable or disable automatic raid mode"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        enabled=app_commands.locale_str("Turn automatic raid mode on or off")
    )
    async def config_raid(self, interaction: discord.Interaction, enabled: bool) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.set("raid_mode_enabled", enabled)
        key = "config.raid.enabled" if enabled else "config.raid.disabled"
        await interaction.followup.send(t(gc, key), ephemeral=True)

    @config.command(name="quarantine", description=app_commands.locale_str("Set the quarantine role (omit to disable)"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        role=app_commands.locale_str("Role applied by the quarantine action")
    )
    async def config_quarantine(self, interaction: discord.Interaction, role: Optional[discord.Role] = None) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.set("quarantine_role_id", role.id if role else None)
        text = t(gc, "config.quarantine.set", role=role.mention) if role else t(gc, "config.quarantine.disabled")
        await interaction.followup.send(text, ephemeral=True)

    # ── Actions ──────────────────────────────────────────────────────

    @actions.command(name="list", description=app_commands.locale_str("List configured actions"))
    @app_commands.choices(trigger=TRIGGER_CHOICES)
    async def config_actions_list(self, interaction: discord.Interaction, trigger: str = None) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        triggers = [trigger] if trigger else ["scam", "suspicious", "banned_image"]
        total = 0
        embed = discord.Embed(title=t(gc, "config.actions.title"), colour=discord.Colour(_ec(gc, "config", 0x3498DB)))
        for trigger in triggers:
            actions = gc.get_actions(trigger)
            total += len(actions)
            if actions:
                lines = [f"`[{i}]` **{a['type']}** " + ", ".join(f"{k}={v}" for k, v in a.items() if k != "type") for i, a in enumerate(actions)]
                embed.add_field(name=f"▸ {trigger} ({len(actions)})", value="\n".join(lines), inline=False)
            else:
                embed.add_field(name=f"▸ {trigger}", value=t(gc, "config.none"), inline=False)
        embed.set_footer(text=t(gc, "config.actions.footer", count=total))
        await interaction.followup.send(embed=embed, ephemeral=True)

    @actions.command(name="add", description=app_commands.locale_str("Add an action"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(trigger=TRIGGER_CHOICES, action=ACTION_CHOICES)
    @app_commands.describe(
        trigger=app_commands.locale_str("Trigger level"),
        action=app_commands.locale_str("Action type"),
        channel=app_commands.locale_str("Channel (notify_channel, log)"),
        role=app_commands.locale_str("Role (notify_role, add_role, remove_role)"),
        user=app_commands.locale_str("User (notify_user)"),
        duration=app_commands.locale_str("Minutes (timeout, tempban, quarantine)"),
        message=app_commands.locale_str("Custom text (warn)"),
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
        embed = discord.Embed(title=t(gc, "config.actions.added"), colour=discord.Colour.green())
        embed.add_field(name=t(gc, "config.trigger"), value=trigger, inline=True)
        embed.add_field(name=t(gc, "config.action"), value=action, inline=True)
        extra = ", ".join(f"{k}={v}" for k, v in entry.items() if k != "type")
        if extra:
            embed.add_field(name=t(gc, "config.parameters"), value=extra, inline=False)
        await interaction.followup.send(embed=embed, ephemeral=True)

    @actions.command(name="remove", description=app_commands.locale_str("Remove an action by index"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(trigger=TRIGGER_CHOICES)
    async def config_actions_remove(self, interaction: discord.Interaction, trigger: str, index: int) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ok = gc.remove_action(trigger, index)
        await interaction.followup.send(
            t(gc, "config.actions.removed", index=index, trigger=trigger) if ok else t(gc, "config.actions.invalid_index"),
            ephemeral=True,
        )

    @actions.command(name="clear", description=app_commands.locale_str("Clear all actions for a trigger"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(trigger=TRIGGER_CHOICES)
    async def config_actions_clear(self, interaction: discord.Interaction, trigger: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.clear_actions(trigger)
        await interaction.followup.send(t(gc, "config.actions.cleared", trigger=trigger), ephemeral=True)

    # ── Keywords ─────────────────────────────────────────────────────

    @keywords.command(name="list", description=app_commands.locale_str("List keywords"))
    async def config_keywords_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        kw = gc.get_keywords()
        if not kw:
            await interaction.followup.send(t(gc, "config.keywords.none"), ephemeral=True)
            return
        lines = [f"{'✅' if k.get('enabled', True) else '❌'} `{k['word']}` weight={k['weight']} — {k.get('desc', '')}" for k in kw]
        view = KeywordPageView(lines, len(kw), gc)
        embed = view.build_page()
        await interaction.followup.send(embed=embed, view=view, ephemeral=True)

    @keywords.command(name="add", description=app_commands.locale_str("Add a keyword"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_keywords_add(self, interaction: discord.Interaction, word: str, weight: int, desc: str = "") -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ok = gc.add_keyword(word, weight, desc)
        key = "config.keywords.added" if ok else "config.keywords.exists"
        await interaction.followup.send(t(gc, key, word=word), ephemeral=True)

    @keywords.command(name="remove", description=app_commands.locale_str("Remove a keyword"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_keywords_remove(self, interaction: discord.Interaction, word: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ok = gc.remove_keyword(word)
        key = "config.keywords.removed" if ok else "config.keywords.not_found"
        await interaction.followup.send(t(gc, key, word=word), ephemeral=True)

    @keywords.command(name="toggle", description=app_commands.locale_str("Enable/disable a keyword"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_keywords_toggle(self, interaction: discord.Interaction, word: str) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        state = gc.toggle_keyword(word)
        if state is None:
            await interaction.followup.send(t(gc, "config.keywords.not_found", word=word), ephemeral=True)
        else:
            key = "config.keywords.enabled" if state else "config.keywords.disabled"
            await interaction.followup.send(t(gc, key, word=word), ephemeral=True)

    # ── Ignore ───────────────────────────────────────────────────────

    @config.command(name="ignore", description=app_commands.locale_str("Add/remove an ignored entity"))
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
        gc = get_guild_config(interaction.guild_id)
        entity = user or role or channel
        if not entity:
            await interaction.followup.send(t(gc, "config.ignore.select"), ephemeral=True)
            return
        ok = gc.toggle_ignored(target_type, entity.id, action)
        if ok:
            key = "config.ignore.added" if action == "add" else "config.ignore.removed"
        else:
            key = "config.ignore.already" if action == "add" else "config.ignore.not_in"
        await interaction.followup.send(t(gc, key, entity=entity.mention), ephemeral=True)

    @config.command(name="ignore-list", description=app_commands.locale_str("List ignored users, roles and channels"))
    async def config_ignore_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        ignored = gc.data.get("ignored", {})
        lines = []
        labels = (
            ("user_ids", "config.ignore.users"),
            ("role_ids", "config.ignore.roles"),
            ("channel_ids", "config.ignore.channels"),
        )
        for key, label_key in labels:
            ids = ignored.get(key, [])
            if not ids:
                continue
            mentions = " ".join(
                f"<@{i}>" if key == "user_ids" else (f"<@&{i}>" if key == "role_ids" else f"<#{i}>")
                for i in ids
            )
            lines.append(f"**{t(gc, label_key)}:** {mentions}")
        if not lines:
            await interaction.followup.send(t(gc, "config.ignore.none"), ephemeral=True)
            return
        embed = discord.Embed(
            title=t(gc, "config.ignore.title"),
            description="\n".join(lines),
            colour=discord.Colour(_ec(gc, "config", 0x3498DB)),
        )
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Whitelist domains ────────────────────────────────────────────

    @whitelist.command(name="domain-add", description=app_commands.locale_str("Whitelist a domain (bypass URL checks)"))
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
            key = "config.whitelist.added" if ok else "config.whitelist.exists"
        else:
            ok = gc.remove_whitelisted_domain(domain)
            key = "config.whitelist.removed" if ok else "config.whitelist.not_found"
        await interaction.followup.send(t(gc, key, domain=domain), ephemeral=True)

    @whitelist.command(name="domains", description=app_commands.locale_str("List whitelisted domains"))
    async def config_whitelist_domains_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        domains = gc.get_whitelisted_domains()
        if not domains:
            await interaction.followup.send(t(gc, "config.whitelist.domains_none"), ephemeral=True)
            return
        lines = [f"- `{d}`" for d in sorted(domains)]
        embed = discord.Embed(
            title=t(gc, "config.whitelist.domains_title", count=len(domains)),
            description="\n".join(lines),
            colour=discord.Colour(_ec(gc, "config", 0x3498DB)),
        )
        await interaction.followup.send(embed=embed, ephemeral=True)

    @whitelist.command(name="user", description=app_commands.locale_str("Add/remove a user whitelisted for /test-detect"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.choices(action=[app_commands.Choice(name="Add", value="add"), app_commands.Choice(name="Remove", value="remove")])
    async def config_whitelist_user(self, interaction: discord.Interaction, action: str, user: discord.User) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        if action == "add":
            ok = gc.add_whitelisted_user(user.id)
            key = "config.whitelist.user_added" if ok else "config.whitelist.user_exists"
        else:
            ok = gc.remove_whitelisted_user(user.id)
            key = "config.whitelist.user_removed" if ok else "config.whitelist.user_not_found"
        await interaction.followup.send(t(gc, key, user=user.mention), ephemeral=True)

    @whitelist.command(name="users", description=app_commands.locale_str("List users whitelisted for /test-detect"))
    async def config_whitelist_users_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        users = gc.get_whitelisted_users()
        if not users:
            await interaction.followup.send(t(gc, "config.whitelist.users_none"), ephemeral=True)
            return
        mentions = " ".join(f"<@{uid}>" for uid in users)
        embed = discord.Embed(
            title=t(gc, "config.whitelist.users_title", count=len(users)),
            description=mentions,
            colour=discord.Colour(_ec(gc, "config", 0x3498DB)),
        )
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Versions ─────────────────────────────────────────────────────

    @versions.command(name="list", description=app_commands.locale_str("List configuration versions"))
    async def config_versions_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        vm = VersionManager(gc)
        versions = vm.list()
        if not versions:
            await interaction.followup.send(t(gc, "config.versions.none"), ephemeral=True)
            return
        lines = [f"`v{v['version']}` — {v['date']}" for v in reversed(versions)]
        embed = discord.Embed(
            title=t(gc, "config.versions.title"),
            description="\n".join(lines),
            colour=discord.Colour(_ec(gc, "config", 0x3498DB)),
        )
        embed.set_footer(text=t(gc, "config.versions.current", version=gc.data.get("_version", 0)))
        await interaction.followup.send(embed=embed, ephemeral=True)

    @versions.command(name="revert", description=app_commands.locale_str("Revert to a previous version"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_versions_revert(self, interaction: discord.Interaction, version: int) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)
        gc = get_guild_config(interaction.guild_id)
        vm = VersionManager(gc)
        ok = vm.revert(version)
        key = "config.versions.reverted" if ok else "config.versions.not_found"
        await interaction.followup.send(t(gc, key, version=version), ephemeral=True)

    # ── Reset ────────────────────────────────────────────────────────

    @config.command(name="reset", description=app_commands.locale_str("Reset guild config to defaults"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_reset(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        gc.reset()
        await interaction.followup.send(t(gc, "config.reset.done"), ephemeral=True)

    # ── Banned image ─────────────────────────────────────────────────

    @config.command(name="banned-add", description=app_commands.locale_str("Add a banned image (phash) by upload or URL"))
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(
        image=app_commands.locale_str("Upload the image file"),
        url=app_commands.locale_str("Or paste an image URL"),
        name=app_commands.locale_str("Optional file name (default: timestamp)"),
    )
    async def config_banned_add(
        self,
        interaction: discord.Interaction,
        image: Optional[discord.Attachment] = None,
        url: Optional[str] = None,
        name: Optional[str] = None,
    ) -> None:
        await interaction.response.defer(ephemeral=True)

        gc = get_guild_config(interaction.guild_id)
        if not image and not url:
            await interaction.followup.send(t(gc, "config.banned.upload"), ephemeral=True)
            return

        try:
            import secrets as _secrets
            import string as _sstr
            if image:
                data = await image.read()
            else:
                monitor = self.bot.get_cog("Monitor")
                if not monitor:
                    await interaction.followup.send(t(gc, "config.banned.not_ready"), ephemeral=True)
                    return
                data = await monitor.detector._download(url, max_size=10_485_760)
                if not data:
                    await interaction.followup.send(t(gc, "config.banned.download_failed"), ephemeral=True)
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

            embed = discord.Embed(title=t(gc, "config.banned.added"), colour=discord.Colour.green())
            embed.add_field(name=t(gc, "config.file"), value=f"`{path.name}`", inline=True)
            embed.add_field(name=t(gc, "config.phash"), value=f"`{h}`", inline=True)
            embed.add_field(name=t(gc, "config.size"), value=f"{img.size[0]}×{img.size[1]}", inline=True)
            embed.set_thumbnail(url="attachment://image.png")
            await interaction.followup.send(embed=embed, ephemeral=True)

        except Exception as exc:
            log.exception("banned-add failed")
            await interaction.followup.send(t(gc, "config.error", error=exc), ephemeral=True)

    # ── Export / Import ──────────────────────────────────────────────

    @config.command(name="export", description=app_commands.locale_str("Export guild config as JSON"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_export(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        import io
        import json
        data = json.dumps(gc.data, indent=2, ensure_ascii=False)
        fp = io.BytesIO(data.encode())
        await interaction.followup.send(file=discord.File(fp, f"scanguard_config_{interaction.guild_id}.json"), ephemeral=True)

    @config.command(name="import", description=app_commands.locale_str("Import guild config from a JSON file"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_import(self, interaction: discord.Interaction, file: discord.Attachment) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        try:
            import json
            data = json.loads(await file.read())
            if not isinstance(data, dict):
                raise ValueError(t(gc, "config.import.invalid_root"))
            for required in ("guild_id", "settings", "keywords", "actions"):
                if required not in data:
                    raise ValueError(t(gc, "config.import.missing_field", field=required))
            if not isinstance(data["settings"], dict) or not isinstance(data["keywords"], list) or not isinstance(data["actions"], dict):
                raise ValueError(t(gc, "config.import.invalid_types"))
            data["guild_id"] = interaction.guild_id
            data["_version"] = gc.data.get("_version", 0) + 1
            gc.data = data
            gc._invalidate_cache()
            gc._save()
            await interaction.followup.send(
                t(gc, "config.import.done", keywords=len(data["keywords"]), settings=len(data["settings"])),
                ephemeral=True,
            )
        except Exception as exc:
            await interaction.followup.send(t(gc, "config.import.failed", error=exc), ephemeral=True)

    # ── Reload ───────────────────────────────────────────────────────

    @config.command(name="reload", description=app_commands.locale_str("Reload global config from files"))
    @app_commands.default_permissions(manage_guild=True)
    async def config_reload(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        gc = get_guild_config(interaction.guild_id)
        try:
            global_cfg.reload()
            clear_guild_config_cache()
            kw_count = len(global_cfg.keywords)
            await interaction.followup.send(
                t(gc, "config.reload.done", count=kw_count),
                ephemeral=True,
            )
        except Exception as exc:
            await interaction.followup.send(t(gc, "config.error", error=exc), ephemeral=True)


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

    def summary(self, gc) -> str:
        profile = PROFILES[self.profile]
        label = t(gc, f"setup.profile.{self.profile}.label")
        return "\n".join((
            t(gc, "setup.summary_channel", channel=self.channel_id),
            t(gc, "setup.summary_profile", emoji=profile["emoji"], label=label),
            t(gc, "setup.summary_auto_delete", value="✅" if self.auto_delete else "❌"),
            t(gc, "setup.summary_dm", value="✅" if self.dm_author else "❌"),
        ))


_wizards: dict[int, SetupState] = {}


class SetupView(discord.ui.View):
    def __init__(self, state: SetupState, guild: discord.Guild) -> None:
        super().__init__(timeout=300)
        self.state = state
        self.guild = guild

    @property
    def gc(self):
        return get_guild_config(self.state.guild_id)

    def _build_step(self, state: SetupState):
        self.clear_items()
        gc = self.gc
        embed: discord.Embed | None = None

        if state.step == 0:
            embed = discord.Embed(
                title=t(gc, "setup.title"),
                description=t(gc, "setup.intro"),
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text=t(gc, "setup.footer_step1"))
            self.add_item(NavButton(t(gc, "setup.next"), "next", self))

        elif state.step == 1:
            embed = discord.Embed(
                title=t(gc, "setup.channel_title"),
                description=t(gc, "setup.channel_desc"),
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text=t(gc, "setup.footer_channel"))
            self.add_item(ChannelSelect(self.state, self.guild, self))
            self.add_item(NavButton(t(gc, "setup.back"), "prev", self))
            self.add_item(NavButton(t(gc, "setup.next"), "next", self))
            self.add_item(NavButton(t(gc, "setup.skip"), "next", self))

        elif state.step == 2:
            embed = discord.Embed(
                title=t(gc, "setup.profile_title"),
                description=t(gc, "setup.profile_desc"),
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text=t(gc, "setup.footer_profile"))
            self.add_item(ProfileSelect(self.state, self))
            self.add_item(NavButton(t(gc, "setup.back"), "prev", self))
            self.add_item(NavButton(t(gc, "setup.next"), "next", self))

        elif state.step == 3:
            embed = discord.Embed(
                title=t(gc, "setup.extra_title"),
                description=t(gc, "setup.extra_desc"),
                colour=discord.Colour.blue(),
            )
            embed.set_footer(text=t(gc, "setup.footer_extra"))
            self.add_item(ToggleButton("auto_delete", t(gc, "setup.auto_delete"), t(gc, "setup.auto_delete_desc"), self.state, self))
            self.add_item(ToggleButton("dm_author", t(gc, "setup.dm_author"), t(gc, "setup.dm_author_desc"), self.state, self))
            self.add_item(NavButton(t(gc, "setup.back"), "prev", self))
            self.add_item(NavButton(t(gc, "setup.next"), "next", self))

        elif state.step == 4:
            embed = discord.Embed(
                title=t(gc, "setup.review_title"),
                description=t(gc, "setup.review_desc", summary=state.summary(gc)),
                colour=discord.Colour.green(),
            )
            embed.set_footer(text=t(gc, "setup.footer_review"))
            self.add_item(NavButton(t(gc, "setup.back"), "prev", self))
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
        gc = get_guild_config(state.guild_id)
        super().__init__(channel_types=[discord.ChannelType.text], placeholder=t(gc, "setup.channel_placeholder"))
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
        gc = get_guild_config(state.guild_id)
        options = [
            discord.SelectOption(
                label=f"{p['emoji']} {t(gc, f'setup.profile.{key}.label')}",
                description=t(gc, f"setup.profile.{key}.desc")[:100],
                value=key,
                default=key == state.profile,
            )
            for key, p in PROFILES.items()
        ]
        super().__init__(placeholder=t(gc, "setup.profile_placeholder"), options=options)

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
        gc = get_guild_config(state.guild_id)
        super().__init__(label=t(gc, "setup.apply"), style=discord.ButtonStyle.success)

    async def callback(self, interaction: discord.Interaction) -> None:
        gc = get_guild_config(self._state.guild_id)
        if not self._state.channel_id:
            await interaction.response.send_message(t(gc, "setup.pick_channel"), ephemeral=True)
            return
        self._state.apply(gc)
        _wizards.pop(self._state.guild_id, None)
        embed = discord.Embed(
            title=t(gc, "setup.complete_title"),
            description=self._state.summary(gc),
            colour=discord.Colour.green(),
        )
        embed.set_footer(text=t(gc, "setup.complete_footer"))
        await interaction.response.edit_message(embed=embed, view=None)


class ConfigSetup(commands.Cog, name="Setup"):
    """Quick interactive setup wizard."""

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="setup", description=app_commands.locale_str("Interactive setup wizard — configure the bot in a few clicks"))
    async def setup(self, interaction: discord.Interaction) -> None:
        gc = get_guild_config(interaction.guild_id) if interaction.guild_id else None
        if not interaction.guild:
            await interaction.response.send_message(t(gc, "setup.use_server"), ephemeral=True)
            return
        if _wizards.get(interaction.guild_id):
            await interaction.response.send_message(t(gc, "setup.in_progress"), ephemeral=True)
            return
        state = SetupState(interaction.guild_id, interaction.user.id)
        _wizards[interaction.guild_id] = state
        view = SetupView(state, interaction.guild)
        await interaction.response.defer(ephemeral=True)
        await view.render_initial(interaction)

    @app_commands.command(name="guide", description=app_commands.locale_str("Quick overview: what the bot does and how to use it"))
    async def guide(self, interaction: discord.Interaction) -> None:
        gc = get_guild_config(interaction.guild_id) if interaction.guild_id else None
        embed = discord.Embed(
            title=t(gc, "core.guide.title"),
            colour=discord.Colour.blue(),
            description=t(gc, "core.guide.desc"),
        )
        embed.add_field(name=t(gc, "core.guide.quick_start"), value=t(gc, "core.guide.quick_start_value"), inline=False)
        embed.add_field(name=t(gc, "core.guide.config"), value=t(gc, "core.guide.config_value"), inline=False)
        embed.add_field(name=t(gc, "core.guide.detection"), value=t(gc, "core.guide.detection_value"), inline=False)
        embed.add_field(name=t(gc, "core.guide.perms"), value=t(gc, "core.guide.perms_value"), inline=False)
        embed.set_footer(text=t(gc, "core.guide.footer"))
        await interaction.response.send_message(embed=embed, ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Config(bot))
    await bot.add_cog(ConfigSetup(bot))

