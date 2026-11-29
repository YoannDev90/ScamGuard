"""Small per-guild translation helper for user-facing messages."""

from __future__ import annotations

DEFAULT_LANGUAGE = "fr"
SUPPORTED_LANGUAGES = ("fr", "en")

_STRINGS: dict[str, dict[str, str]] = {
    "fr": {
        "alert.scam": "🚨 Scam détecté",
        "alert.suspicious": "⚠️ Message suspect",
        "alert.banned_image": "🛡️ Image bannie détectée",
        "alert.generic": "🚨 {trigger}",
        "alert.author": "Auteur",
        "alert.channel": "Salon",
        "alert.message": "Message",
        "alert.actions": "Actions",
        "alert.reports": "Signalements",
        "alert.skipped": "⚠️ Action ignorée",
        "alert.failed": "⚠️ Action échouée",
        "alert.needs_perm": "le bot a besoin de la permission `{atype}`",
        "alert.action_failed": "`{atype}` — {reason}",
        "alert.reason.owner": "l'utilisateur est propriétaire du serveur",
        "alert.reason.perms": "le bot manque de permissions",
        "alert.case": "Dossier #{case_id}",
        "action.delete": "🗑️ Supprimé",
        "action.warn": "✉️ Avertissement en DM",
        "action.kick": "👢 Expulsé",
        "action.ban": "🔨 Banni",
        "action.tempban": "🔨 Banni temporairement",
        "action.softban": "🔨 Softban",
        "action.timeout": "⏰ Exclu temporairement",
        "action.quarantine": "🔒 Mis en quarantaine",
        "action.notify_channel": "📢 Salon notifié",
        "action.notify_role": "📢 Rôle mentionné",
        "action.notify_user": "📢 Utilisateur notifié",
        "action.add_role": "➕ Rôle ajouté",
        "action.remove_role": "➖ Rôle retiré",
        "action.log": "📋 Journalisé",
        "warn.default": "Votre message a été signalé.",
        "dm.body": "**{text}**\nServeur : {server}\nSalon : {channel}",
        "feedback.confirm": "Confirmer le scam",
        "feedback.false_positive": "Faux positif",
        "feedback.confirmed": "Merci, signalement confirmé.",
        "feedback.false_positive_done": "Marqué comme faux positif ; actions annulées si possible.",
        "feedback.no_perm": "Réservé aux modérateurs.",
        "case.not_found": "Dossier introuvable.",
        "case.closed": "Dossier #{case_id} clôturé.",
        "case.note_added": "Note ajoutée au dossier #{case_id}.",
        "case.list_title": "Dossiers récents",
        "case.none": "Aucun dossier.",
        "raid.detected": "🚨 Raid probable : {joins} arrivées en {window}s",
        "raid.applied": "Slowmode {seconds}s et vérification renforcée appliqués.",
        "honeypot.triggered": "🍯 Message dans le salon piège",
        "attach.suspicious": "Pièce jointe suspecte : {ext}",
    },
    "en": {
        "alert.scam": "🚨 Scam detected",
        "alert.suspicious": "⚠️ Suspicious message",
        "alert.banned_image": "🛡️ Banned image detected",
        "alert.generic": "🚨 {trigger}",
        "alert.author": "Author",
        "alert.channel": "Channel",
        "alert.message": "Message",
        "alert.actions": "Actions",
        "alert.reports": "Reports",
        "alert.skipped": "⚠️ Action skipped",
        "alert.failed": "⚠️ Action failed",
        "alert.needs_perm": "bot needs the `{atype}` permission",
        "alert.action_failed": "`{atype}` — {reason}",
        "alert.reason.owner": "user is guild owner",
        "alert.reason.perms": "bot lacks permissions",
        "alert.case": "Case #{case_id}",
        "action.delete": "🗑️ Deleted",
        "action.warn": "✉️ DM warning",
        "action.kick": "👢 Kicked",
        "action.ban": "🔨 Banned",
        "action.tempban": "🔨 Temporarily banned",
        "action.softban": "🔨 Softbanned",
        "action.timeout": "⏰ Timed out",
        "action.quarantine": "🔒 Quarantined",
        "action.notify_channel": "📢 Channel notified",
        "action.notify_role": "📢 Role pinged",
        "action.notify_user": "📢 User notified",
        "action.add_role": "➕ Role added",
        "action.remove_role": "➖ Role removed",
        "action.log": "📋 Logged",
        "warn.default": "Your message was reported.",
        "dm.body": "**{text}**\nServer: {server}\nChannel: {channel}",
        "feedback.confirm": "Confirm scam",
        "feedback.false_positive": "False positive",
        "feedback.confirmed": "Thanks, report confirmed.",
        "feedback.false_positive_done": "Marked as false positive; actions undone where possible.",
        "feedback.no_perm": "Moderators only.",
        "case.not_found": "Case not found.",
        "case.closed": "Case #{case_id} closed.",
        "case.note_added": "Note added to case #{case_id}.",
        "case.list_title": "Recent cases",
        "case.none": "No cases.",
        "raid.detected": "🚨 Possible raid: {joins} joins in {window}s",
        "raid.applied": "Slowmode {seconds}s and stronger verification applied.",
        "honeypot.triggered": "🍯 Message in honeypot channel",
        "attach.suspicious": "Suspicious attachment: {ext}",
    },
}


def language(gc) -> str:
    lang = gc.get("ui_language", DEFAULT_LANGUAGE) if gc is not None else DEFAULT_LANGUAGE
    return lang if lang in _STRINGS else DEFAULT_LANGUAGE


def t(gc, key: str, **kwargs) -> str:
    """Translate key for the guild's ui_language, falling back to the key."""
    table = _STRINGS[language(gc)]
    text = table.get(key) or _STRINGS[DEFAULT_LANGUAGE].get(key) or key
    if not kwargs:
        return text
    try:
        return text.format(**kwargs)
    except (KeyError, IndexError):
        return text
