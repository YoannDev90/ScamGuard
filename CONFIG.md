# Configuration

All configuration is managed through files in `config/` and per-guild settings via Discord slash commands.

---

## Files

| File | Description |
|------|-------------|
| `config/settings.json` | Global parameters |
| `config/keywords.json` | Weighted keyword list |
| `config/providers.json` | AI provider definitions |
| `config/models.json` | AI model definitions |
| `config/prompts/` | AI prompt files (English) |
| `banned_images/` | Reference images for perceptual hash matching |
| `data/guilds/` | Per-guild config (auto-managed) |
| `data/stats/` | Detection statistics |
| `data/session/` | Session persistence (seen users, crosspost) |
| `logs/` | Daily rotating logs |

---

## Settings (`settings.json`)

You can modify `config/settings.json` directly or use `/config set <key> <value>` in Discord. Values are validated by type.

### Scoring

| Key | Default | Description |
|-----|---------|-------------|
| `score_alert` | `50` | Score threshold for scam alert |
| `score_warn` | `30` | Score threshold for suspicious warning |
| `no_text_bonus` | `10` | Bonus when image has OCR text but no author text |
| `message_min_length` | `15` | Minimum message length to analyze |

### OCR

| Key | Default | Description |
|-----|---------|-------------|
| `language` | `["fr", "en"]` | OCR languages |
| `max_ocr_length` | `10000` | Max OCR text length to process |
| `image_max_size` | `5242880` | Max image download size (bytes) |
| `image_download_timeout` | `30` | Image download timeout (seconds) |
| `supported_extensions` | `[".png",".jpg",".gif",...]` | Image extensions to check |
| `image_url_regex` | regex | Regex to find image URLs in message text |
| `qr_enabled` | `true` | Decode QR codes found in images |
| `qr_score` | `5` | Score added when an image contains a QR code |

### Banned Images

| Key | Default | Description |
|-----|---------|-------------|
| `banned_images_dir` | `"banned_images"` | Directory for reference images |
| `banned_images_threshold` | `20` | Perceptual hash distance threshold |
| `banned_images_score` | `50` | Score added on match |

### Alerts & Notifications

| Key | Default | Description |
|-----|---------|-------------|
| `alert_channel_id` | `null` | Channel for alerts (set via `/config channel`) |
| `log_channel_names` | `["logs","admin",...]` | Fallback channel name search |
| `ping_role_id` | `null` | Role to ping on alert |
| `dm_author_on_alert` | `false` | DM the flagged user |
| `auto_delete` | `false` | Auto-delete scam messages |
| `cooldown_seconds` | `300` | Alert cooldown per user (skips duplicate alerts, actions always fire) |

### Reactions

| Key | Default | Description |
|-----|---------|-------------|
| `reactions.scam` | `🚨` | Reaction on scam |
| `reactions.suspicious` | `⚠️` | Reaction on suspicious |
| `reactions.banned_image` | `🛡️` | Reaction on banned image |
| `reactions.clear` | `✅` | Remove bot reactions |

### Reporting

| Key | Default | Description |
|-----|---------|-------------|
| `report_emoji` | `👮` | Emoji to report a message |
| `enable_report` | `true` | Enable report system |
| `report_score_bonus` | `25` | Score added when a message is reported |

### Moderation

| Key | Default | Description |
|-----|---------|-------------|
| `honeypot_channel_ids` | `[]` | Bait channels where any message is a scam (set via `/config honeypot`) |
| `honeypot_score` | `100` | Score forced for honeypot messages |
| `raid_mode_enabled` | `false` | Enable automatic raid detection |
| `raid_join_threshold` | `10` | Joins inside the window before raid mode triggers |
| `raid_join_window` | `60` | Sliding window in seconds |
| `raid_slowmode_seconds` | `30` | Slowmode applied to text channels |
| `raid_verification_level` | `high` | Verification level raised during a raid |
| `raid_cooldown_seconds` | `600` | Minimum time between raid responses |
| `quarantine_role_id` | `null` | Role used by the quarantine action (set via `/config quarantine`) |
| `attachment_scan_enabled` | `true` | Score suspicious non-image attachments |
| `suspicious_extensions` | `[".exe", ...]` | Extensions treated as suspicious |
| `archive_extensions` | `[".zip", ...]` | Archive extensions given a smaller score |
| `attachment_double_ext_score` | `30` | Score for `invoice.pdf.exe` and similar names |
| `attachment_rtlo_score` | `30` | Score for right-to-left override characters in filenames |
| `attachment_hidden_ext_score` | `20` | Score for trailing spaces/dots hiding the real extension |
| `attachment_mime_mismatch_score` | `20` | Score when a safe extension carries an executable MIME type |
| `attachment_no_ext_dangerous_mime_score` | `20` | Score for an executable MIME type with no extension |
| `archive_inspect_enabled` | `false` | Download and inspect ZIP metadata (opt-in) |
| `archive_max_size` | `10485760` | Maximum archive size to inspect |
| `archive_max_entries` | `500` | Maximum entries read from an archive |
| `archive_max_uncompressed` | `104857600` | Uncompressed-size safety limit |
| `archive_encrypted_score` | `20` | Score for a password-protected ZIP |
| `archive_executable_score` | `25` | Score when an archive contains an executable |
| `archive_password_hint_score` | `5` | Score when the archive filename mentions a password |
| `archive_nested_score` | `10` | Score when an archive contains another archive |
| `qr_enabled` | `true` | Decode QR codes and check their payloads |
| `qr_score` | `5` | Score added when a QR code is found |

ZIP inspection uses the standard library. RAR and 7z inspection use the
optional `rarfile` and `py7zr` packages when installed; otherwise those formats
fall back to filename and MIME checks.

### User Signals

| Key | Default | Description |
|-----|---------|-------------|
| `signal_account_age_days` | `30` | Account younger than this gets bonus |
| `signal_account_age_score` | `15` | Bonus points |
| `signal_join_age_days` | `7` | Joined server less than this ago |
| `signal_join_age_score` | `15` | Bonus points |
| `signal_first_interaction_score` | `10` | First message bonus |
| `signal_image_only_score` | `10` | Image/link without text |
| `signal_no_avatar_score` | `5` | Default avatar |
| `signal_crosspost_score` | `20` | Same content across multiple channels |
| `signal_crosspost_window` | `300` | Time window (seconds) |
| `signal_crosspost_min_channels` | `2` | Minimum channels to trigger |
| `signal_first_message_seconds` | `60` | First message within this delay after joining |
| `signal_first_message_score` | `8` | Bonus for a first message shortly after joining |
| `signal_burst_window` | `10` | Per-user message burst window (seconds) |
| `signal_burst_count` | `5` | Messages in the window before the burst signal |
| `signal_burst_score` | `12` | Bonus for a message burst |
| `signal_channel_burst_window` | `60` | Per-channel rate window (seconds) |
| `signal_channel_burst_min_count` | `8` | Minimum messages in the window |
| `signal_channel_burst_multiplier` | `3.0` | Current rate must exceed the baseline by this factor |
| `signal_channel_burst_score` | `10` | Bonus for a channel rate anomaly |
| `signal_join_burst_window` | `60` | Join burst window (seconds) |
| `signal_join_burst_threshold` | `5` | Joins in the window before the signal fires |
| `signal_join_burst_score` | `12` | Bonus for a recent member during a join burst |
| `signal_edit_link_score` | `20` | Bonus when an edit adds a URL |
| `signal_delete_repost_window` | `300` | Window to match a deleted message with a repost |
| `signal_delete_repost_score` | `15` | Bonus for a quick delete/repost |
| `signal_template_reuse_window` | `86400` | Cross-guild template retention (seconds) |
| `signal_template_reuse_min_length` | `40` | Minimum text length for template matching |
| `signal_template_reuse_score` | `25` | Bonus when the same template is seen in another guild |
| `signal_typing_enabled` | `true` | Collect typing timing for weak signals |
| `typing_absent_score` | `3` | No typing seen before a URL/image from a new account |
| `typing_fast_score` | `2` | Message sent under `typing_fast_seconds` after typing started |
| `typing_stale_score` | `1` | Message sent after `typing_stale_seconds` |
| `typing_fast_seconds` | `1.5` | Fast-typing threshold |
| `typing_stale_seconds` | `120` | Stale-typing threshold |
| `typing_new_account_days` | `30` | Account age for `typing_absent` |
| `signal_presence_enabled` | `false` | Scan custom statuses (requires the presence intent) |
| `status_url_score` | `10` | URL in a custom status |
| `status_keyword_score` | `10` | Scam keyword in a custom status |
| `status_invite_score` | `10` | Discord invite in a custom status |
| `status_lookalike_score` | `15` | Punycode/homoglyph URL in a custom status |
| `status_scan_ttl` | `3600` | How long a status risk stays attached to the member |
| `status_scan_cooldown` | `300` | Minimum delay between two status scans for one member |

### Context Signals

| Key | Default | Description |
|-----|---------|-------------|
| `webhook_score` | `10` | Message sent by an untrusted webhook |
| `trusted_webhook_ids` | `[]` | Webhook IDs that do not get the webhook signal |
| `staff_role_ids` | `[]` | Roles considered staff for mention detection |
| `staff_mention_score` | `10` | Mention of a staff role or member |
| `everyone_mention_score` | `10` | `@everyone` or `@here` mention |

### Reputation And Graph

| Key | Default | Description |
|-----|---------|-------------|
| `reputation_enabled` | `true` | Use prior case statuses as context |
| `reputation_prior_scam_score` | `10` | Points per prior confirmed case |
| `reputation_max_score` | `20` | Maximum reputation points |
| `reputation_trust_discount` | `5` | Discount per prior false positive |
| `reputation_trust_max_discount` | `15` | Maximum trust discount |
| `reputation_min_cases` | `1` | Minimum confirmed cases before scoring |
| `invite_graph_enabled` | `false` | Resolve inviters through `guild.invites()` (opt-in) |
| `invite_graph_window` | `600` | Invite-cluster window in seconds |
| `invite_cluster_threshold` | `3` | Joins through one inviter before the signal fires |
| `invite_cluster_score` | `10` | Invite-cluster bonus |
| `inviter_flagged_score` | `15` | Bonus when the inviter has confirmed cases |
| `account_cluster_enabled` | `true` | Detect clusters of newly created accounts |
| `account_cluster_window` | `600` | Join window in seconds |
| `account_cluster_threshold` | `3` | New accounts in the window before the signal fires |
| `account_cluster_score` | `10` | Account-cluster bonus |
| `account_cluster_max_age_days` | `7` | Maximum account age for the cluster |

### Signal Families

Every factor belongs to a family. Family caps stop correlated signals (for
example account age, join age and first message) from stacking indefinitely.

```text
family score = min(cap, sum(points) × weight)
total score  = min(100, sum(family scores))
```

| Cap key | Default | Weight key | Default |
|---------|--------:|------------|--------:|
| `signal_cap_identity` | `25` | `signal_weight_identity` | `0.9` |
| `signal_cap_behavior` | `35` | `signal_weight_behavior` | `1.1` |
| `signal_cap_content` | `45` | `signal_weight_content` | `1.0` |
| `signal_cap_links` | `45` | `signal_weight_links` | `1.15` |
| `signal_cap_media` | `55` | `signal_weight_media` | `1.1` |
| `signal_cap_context` | `35` | `signal_weight_context` | `1.2` |
| `signal_cap_weak` | `5` | `signal_weight_weak` | `0.5` |

Family mapping:

- **identity**: account age, join age, first interaction, first message delay,
  avatar, username patterns.
- **behavior**: cross-posting, bursts, channel rate anomalies, join bursts,
  edits that add URLs, delete/repost, cross-guild template reuse, invite and
  account clusters.
- **content**: keywords, OCR text, AI verdict, text-only factors.
- **links**: URL, domain, shortener, invite, redirect, punycode, mixed-script
  and lookalike-domain factors.
- **media**: banned images, attachment names/MIME, archives, VirusTotal, QR
  codes.
- **context**: honeypot, raid, webhooks, staff/everyone mentions, custom
  status risk, reputation and flagged inviters.
- **weak**: presence and typing signals, capped at 5 points.

Each result also includes a `signal_breakdown` object with raw points,
per-family caps and effective scores. When a family reaches its cap, the alert
shows a line such as `behavior_cap 35/35`. Reputation trust discounts are
applied after the family caps and exposed in `adjustments`; `final_total` is the
score actually compared with the alert threshold.

### URL Detection

| Key | Default | Description |
|-----|---------|-------------|
| `trusted_domains` | `["discord.com","youtube.com",...]` | Skipped for all URL checks |
| `url_shorteners` | `["bit.ly","tinyurl.com",...]` | Known shortener domains |
| `url_redirect_enabled` | `true` | Follow non-shortener redirects |
| `url_redirect_max_urls` | `3` | Maximum URLs resolved per message |
| `url_redirect_max_hops` | `5` | Maximum redirect hops |
| `url_redirect_timeout` | `3.0` | Per-request timeout in seconds |
| `url_redirect_chain_score` | `5` | 3+ hop chain bonus |
| `url_redirect_cross_domain_score` | `10` | Redirect changes domain |
| `url_redirect_meta_refresh_score` | `15` | HTML meta/JS redirect detected |
| `url_redirect_loop_score` | `10` | Redirect loop detected |
| `url_redirect_to_ip_score` | `10` | Redirect ends on an IP address |
| `url_punycode_score` | `10` | Punycode (`xn--`) hostname |
| `url_mixed_script_score` | `15` | Latin + Cyrillic/Greek hostname |
| `url_lookalike_score` | `20` | Hostname resembles a trusted/brand domain |
| `url_userinfo_score` | `20` | `user@host` URL trick |
| `brand_domains` | `["paypal.com", ...]` | Brand domains used for lookalike comparison |
| `suspect_tlds` | `[".xyz",".top",".gq",...]` | Suspicious TLDs |
| `url_new_domain_days` | `30` | Domain age threshold |
| `url_new_domain_score` | `25` | New domain bonus |
| `url_shortener_score` | `15` | Shortener bonus |
| `url_ip_score` | `20` | IP-based domain bonus |
| `url_suspect_tld_score` | `10` | Suspect TLD bonus |
| `url_max_score` | `50` | Max total from URL checks |
| `invite_check_enabled` | `true` | Analyze Discord invite links (they bypass `trusted_domains`) |
| `invite_new_server_days` | `30` | Guild age threshold for invites |
| `invite_new_server_score` | `20` | New guild invite bonus |
| `invite_small_server_members` | `50` | Member count threshold for invites |
| `invite_small_server_score` | `10` | Small guild invite bonus |
| `invite_max_score` | `30` | Max total from invite checks |

### AI

| Key | Default | Description |
|-----|---------|-------------|
| `ai_enabled` | `false` | Enable AI second opinion |
| `ai_model` | `"gpt-4o-mini"` | Model name (from models.json) |
| `ai_score_bonus` | `30` | Score if AI flags as scam |

### Debug

| Key | Default | Description |
|-----|---------|-------------|
| `debug_mode` | `true` | Enable debug features |
| `logging_level` | `"DEBUG"` | Logging verbosity |

---

## Keywords (`keywords.json`)

Keywords are matched case-insensitively as substrings. Each has:

```json
{"word": "seed phrase", "weight": 50, "desc": "Seed phrase theft", "enabled": true}
```

| Field | Description |
|-------|-------------|
| `word` | Text to match (substring, case-insensitive) |
| `weight` | Score contribution on match |
| `desc` | Human-readable description |
| `enabled` | Toggle without deleting |

Keywords can be managed via `/config keywords list|add|remove|toggle`.

---

## AI Configuration

### Providers (`providers.json`)

```json
{
  "openai": {
    "endpoint": "https://api.openai.com/v1",
    "env_key": "OPENAI_API_KEY"
  }
}
```

| Field | Description |
|-------|-------------|
| `endpoint` | API base URL |
| `env_key` | Environment variable name for the API key (case-sensitive) |

Built-in providers: `openai`, `openrouter`, `anthropic`. Add custom ones.

### Models (`models.json`)

```json
{
  "gpt-4o-mini": {
    "provider": "openai",
    "model": "gpt-4o-mini",
    "vision": true,
    "endpoint_type": "responses"
  }
}
```

| Field | Description |
|-------|-------------|
| `provider` | Reference to a provider in providers.json |
| `model` | Model name passed to the API |
| `vision` | Whether the model supports image input |
| `endpoint_type` | `responses` (OpenAI), `messages` (Anthropic), or `moderations` |

### Prompts (`config/prompts/`)

- `scam_responses.txt` — Prompt for `/v1/responses` endpoint
- `scam_messages.txt` — Prompt for `/v1/messages` endpoint
- `scam_moderations.txt` — Prompt for moderation endpoint

Prompts are in English. litellm handles routing based on the model prefix (`openai/`, `anthropic/`).

---

## Slash Commands

### General

| Command | Description | Permissions |
|---------|-------------|-------------|
| `/ping` | Bot latency | anyone |
| `/guide` | Quick overview | anyone |
| `/setup` | Interactive wizard (4 steps) | anyone |
| `/test-detect <id>` | Analyze a message | manage_guild or whitelisted |
| `/scan [channel] [limit]` | Retroactive scan | manage_guild |
| `/stats` | Detection statistics | anyone |
| `/stats-reset` | Reset stats | manage_guild |
| `/case view <id>` | Show a case | manage_messages |
| `/case list [status]` | List recent cases | manage_messages |
| `/case note <id> <text>` | Add a moderator note | manage_messages |
| `/case close <id>` | Close a case | manage_messages |
| `/case release <id> [reason]` | Lift quarantine and restore roles | manage_messages |
| `/case reopen <id>` | Reopen a closed case | manage_messages |
| `/case appeal <id> <text>` | Appeal your own case (works by DM) | case owner |

### Config Management

| Command | Description | Permissions |
|---------|-------------|-------------|
| `/config show` | Full configuration | anyone |
| `/config get <key>` | Read a setting | anyone |
| `/config set <key> <value>` | Change a setting (validated) | manage_guild |
| `/config reload` | Reload from files | manage_guild |
| `/config reset` | Reset guild config | manage_guild |
| `/config channel [channel]` | Set alert channel | manage_guild |
| `/config honeypot [channel]` | Set or clear the honeypot channel | manage_guild |
| `/config raid [enabled]` | Enable or disable automatic raid mode | manage_guild |
| `/config quarantine [role]` | Set or clear the quarantine role | manage_guild |
| `/config banned-add` | Add banned image (phash) | manage_guild |
| `/config ignore` | Add/remove ignore user/role/channel | manage_guild |
| `/config ignore-list` | List ignored entities | anyone |
| `/config export` | Export config as JSON | manage_guild |
| `/config import <file>` | Import config from JSON file | manage_guild |

### Actions

| Command | Description | Permissions |
|---------|-------------|-------------|
| `/config actions list [trigger]` | List configured actions | anyone |
| `/config actions add <trigger> <action>` | Add action | manage_guild |
| `/config actions remove <trigger> <index>` | Remove action | manage_guild |
| `/config actions clear <trigger>` | Clear all actions | manage_guild |

**Triggers**: `scam` (score ≥ alert), `suspicious` (score ≥ warn)

**Action types**:

| Type | Params | Bot permission required |
|------|--------|------------------------|
| `delete` | — | manage_messages |
| `warn` | message (optional) | — |
| `kick` | — | kick_members |
| `ban` | — | ban_members |
| `softban` | — | ban_members |
| `timeout` | duration (minutes) | moderate_members |
| `tempban` | duration (minutes) | ban_members |
| `quarantine` | role, duration (minutes, optional) | manage_roles |
| `notify_channel` | channel | send_messages |
| `notify_role` | role | send_messages |
| `notify_user` | user | send_messages |
| `add_role` / `remove_role` | role | manage_roles |
| `log` | channel | send_messages |

Bot checks permissions before executing each action. Skipped if missing.

**Batch cleanup**: if `delete` is configured, bot deletes recent messages (last 30) from the same user across **all channels** where it has `manage_messages`.

### Keywords

| Command | Description | Permissions |
|---------|-------------|-------------|
| `/config keywords list` | List keywords (paginated) | anyone |
| `/config keywords add <word> <weight> [desc]` | Add keyword | manage_guild |
| `/config keywords remove <word>` | Remove keyword | manage_guild |
| `/config keywords toggle <word>` | Enable/disable | manage_guild |

### Whitelist

| Command | Description | Permissions |
|---------|-------------|-------------|
| `/config whitelist domain-add <domain>` | Whitelist domain (bypass URL checks) | manage_guild |
| `/config whitelist domain-remove <domain>` | Unwhitelist domain | manage_guild |
| `/config whitelist domains` | List whitelisted domains | anyone |
| `/config whitelist user add/remove <user>` | Whitelist user for `/test-detect` | manage_guild |
| `/config whitelist users` | List whitelisted users | anyone |

### Versions

| Command | Description | Permissions |
|---------|-------------|-------------|
| `/config versions list` | Version history | anyone |
| `/config versions revert <version>` | Revert config | manage_guild |

---

## Actions System

When a message is flagged, the bot executes all actions configured for the trigger level:

- **scam** (score ≥ `score_alert`) → `scam` action list
- **suspicious** (score ≥ `score_warn`, but < `score_alert`) → `suspicious` action list

Actions are executed on **every** flagged message. The `cooldown_seconds` only suppresses the **alert embed**, not the actions.

Available action types: `delete`, `warn`, `kick`, `ban`, `tempban`, `softban`, `timeout`, `quarantine`, `notify_channel`, `notify_role`, `notify_user`, `add_role`, `remove_role`, `log`. `tempban` takes a `duration` in minutes and is automatically undone by a background sweep. `quarantine` snapshots the member's roles, moves them to `quarantine_role_id`, and removes their other roles; marking the alert as a false positive, running `/case release`, or reaching an optional `duration` restores the snapshotted roles.

If `delete` is in the action list and the bot has `manage_messages` permission, it also **batch-cleans** recent messages from the same user across all channels.

---

## Scoring System

Factors are grouped into families, capped and weighted before they are added:

```text
family score = min(cap, sum(points) × weight)
total score  = min(100, sum(family scores))
```

This means adding another signal in the same family still helps, but only until
the family cap is reached. The default caps and weights are documented in
[Signal Families](#signal-families). Every result also exposes a
`signal_breakdown` object with raw points and effective family scores.

Before keyword matching, text is normalized: NFKC, invisible control characters removed, common Cyrillic/Greek lookalikes mapped to Latin, spaced or dotted letters rejoined, and a leetspeak variant is also tested.

| Source | Family | Typical points |
|--------|--------|----------------|
| Keyword match | content | 5–50 per match |
| No text bonus | media | +10 |
| Account age | identity | +15 |
| Join age | identity | +15 |
| First interaction | identity | +10 |
| First message after join | identity | +8 |
| Image only | identity | +10 |
| No avatar | identity | +5 |
| Cross-posting | behavior | +20 |
| Message burst | behavior | +12 |
| Channel rate anomaly | behavior | +10 |
| Join burst | behavior | +12 |
| Edit adds URL | behavior | +20 |
| Delete then repost | behavior | +15 |
| Cross-guild template reuse | behavior | +25 |
| Invite/account cluster | behavior | +10 |
| URL shortener | links | +15 |
| IP-based domain | links | +20 |
| Suspect TLD | links | +10 |
| New domain | links | +25 |
| New/small Discord invite | links | up to +30 |
| Redirect chain / cross-domain | links | +5 to +15 |
| Punycode / mixed-script domain | links | +10 to +15 |
| Lookalike domain / userinfo trick | links | +20 |
| Banned image | media | +50 |
| QR code in image | media | +5 |
| Double extension / RTLO | media | +30 |
| MIME mismatch | media | +20 |
| Encrypted archive | media | +20 |
| Executable inside archive | media | +25 |
| Unknown webhook | context | +10 |
| Staff/everyone mention | context | +10 |
| Prior confirmed cases | context | up to +20 |
| Prior false positives | adjustment | up to -15 |
| Typing/status weak signals | weak | +1 to +3 |
| AI verdict | content | +30 (if enabled and flagged) |

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DISCORD_TOKEN` | Yes | Bot token from dev portal |
| `DEV_GUILD_ID` | No | Guild ID for instant command sync |
| `DASHBOARD_TOKEN` | No | Shared dashboard login and Bearer token; audit actor is `dashboard` |
| `DASHBOARD_USERS` | No | Named dashboard tokens as `name:token,name2:token2`; audit records the name |
| `DASHBOARD_HOST` | No | Dashboard bind address (default `127.0.0.1`) |
| `DASHBOARD_PORT` | No | Dashboard port (default `8080`) |
| `ENABLE_PRESENCE_INTENT` | No | Set to `1` to enable custom-status scanning; requires the privileged presence intent in the Discord portal |
| `OPENAI_API_KEY` | For AI | OpenAI API key |
| `ANTHROPIC_API_KEY` | For AI | Anthropic API key |
| Any key from `providers.json` | For AI | Custom provider key |
