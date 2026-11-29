"""French translations for slash-command descriptions.

Command names stay stable across locales; only descriptions are translated so
Discord can show French text in the command picker.
"""

from __future__ import annotations

from discord import Locale, app_commands

_FRENCH_DESCRIPTIONS = {
    "ScamGuard configuration": "Configuration de ScamGuard",
    "ScamGuard cases and appeals": "Dossiers et appels de ScamGuard",
    "Manage actions": "Gérer les actions",
    "Manage keywords": "Gérer les mots-clés",
    "Manage whitelists": "Gérer les listes blanches",
    "Manage versions": "Gérer les versions",
    "Show server configuration": "Afficher la configuration du serveur",
    "Show a config value": "Afficher une valeur de configuration",
    "Update a config value": "Modifier une valeur de configuration",
    "Set the alert/log channel (quick setup)": "Définir le salon d'alertes/logs (configuration rapide)",
    "Set the honeypot channel (omit to disable)": "Définir le salon pot de miel (omettre pour désactiver)",
    "Enable or disable automatic raid mode": "Activer ou désactiver le mode raid automatique",
    "Set the quarantine role (omit to disable)": "Définir le rôle de quarantaine (omettre pour désactiver)",
    "List configured actions": "Lister les actions configurées",
    "Add an action": "Ajouter une action",
    "Remove an action by index": "Retirer une action par index",
    "Clear all actions for a trigger": "Effacer toutes les actions d'un déclencheur",
    "List keywords": "Lister les mots-clés",
    "Add a keyword": "Ajouter un mot-clé",
    "Remove a keyword": "Retirer un mot-clé",
    "Enable/disable a keyword": "Activer/désactiver un mot-clé",
    "Add/remove an ignored entity": "Ajouter/retirer une entité ignorée",
    "List ignored users, roles and channels": "Lister les utilisateurs, rôles et salons ignorés",
    "Whitelist a domain (bypass URL checks)": "Ajouter un domaine à la liste blanche (contourne les vérifications d'URL)",
    "List whitelisted domains": "Lister les domaines en liste blanche",
    "Add/remove a user whitelisted for /test-detect": "Ajouter/retirer un utilisateur autorisé pour /test-detect",
    "List users whitelisted for /test-detect": "Lister les utilisateurs autorisés pour /test-detect",
    "List configuration versions": "Lister les versions de configuration",
    "Revert to a previous version": "Revenir à une version précédente",
    "Reset guild config to defaults": "Réinitialiser la configuration du serveur",
    "Add a banned image (phash) by upload or URL": "Ajouter une image bannie (phash) par upload ou URL",
    "Export guild config as JSON": "Exporter la configuration du serveur en JSON",
    "Import guild config from a JSON file": "Importer la configuration du serveur depuis un fichier JSON",
    "Reload global config from files": "Recharger la configuration globale depuis les fichiers",
    "Interactive setup wizard — configure the bot in a few clicks": "Assistant de configuration interactif — configurez le bot en quelques clics",
    "Quick overview: what the bot does and how to use it": "Aperçu rapide : ce que fait le bot et comment l'utiliser",
    "Show bot latency": "Afficher la latence du bot",
    "Show detection statistics for this server": "Afficher les statistiques de détection du serveur",
    "Reset detection statistics for this server": "Réinitialiser les statistiques de détection du serveur",
    "Analyze a message against keywords": "Analyser un message par rapport aux mots-clés",
    "Scan recent messages in a channel": "Analyser les messages récents d'un salon",
    "Show a case": "Afficher un dossier",
    "List recent cases": "Lister les dossiers récents",
    "Add a moderator note to a case": "Ajouter une note de modérateur à un dossier",
    "Close a case": "Fermer un dossier",
    "Lift quarantine and restore roles": "Lever la quarantaine et restaurer les rôles",
    "Reopen a closed case": "Rouvrir un dossier clôturé",
    "Appeal a case you own": "Faire appel d'un dossier vous appartenant",
    "Message ID": "ID du message",
    "Channel (default: current)": "Salon (par défaut : actuel)",
    "Channel to scan (default: current)": "Salon à analyser (par défaut : actuel)",
    "Number of messages to scan (max 200, default 50)": "Nombre de messages à analyser (max 200, par défaut 50)",
    "Channel for alerts and logs (default: this channel)": "Salon pour les alertes et logs (par défaut : ce salon)",
    "Channel where any message is treated as a scam": "Salon où tout message est traité comme une arnaque",
    "Turn automatic raid mode on or off": "Activer ou désactiver le mode raid automatique",
    "Role applied by the quarantine action": "Rôle appliqué par l'action de quarantaine",
    "Trigger level": "Niveau de déclenchement",
    "Action type": "Type d'action",
    "Channel (notify_channel, log)": "Salon (notify_channel, log)",
    "Role (notify_role, add_role, remove_role)": "Rôle (notify_role, add_role, remove_role)",
    "User (notify_user)": "Utilisateur (notify_user)",
    "Minutes (timeout, tempban, quarantine)": "Minutes (timeout, tempban, quarantaine)",
    "Custom text (warn)": "Texte personnalisé (warn)",
    "Upload the image file": "Téléverser le fichier image",
    "Or paste an image URL": "Ou collez une URL d'image",
    "Optional file name (default: timestamp)": "Nom de fichier facultatif (par défaut : horodatage)",
    "Case number": "Numéro du dossier",
    "Filter by status": "Filtrer par statut",
    "Note text": "Texte de la note",
    "Optional audit reason": "Raison d'audit facultative",
    "Why should this case be reviewed?": "Pourquoi ce dossier doit-il être réexaminé ?",
}


class ScamGuardTranslator(app_commands.Translator):
    async def translate(self, string: app_commands.locale_str, locale: Locale, context) -> str | None:
        if not locale.value.startswith("fr"):
            return None
        return _FRENCH_DESCRIPTIONS.get(str(string))
