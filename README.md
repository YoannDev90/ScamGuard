# ScamGuard

<p align="center">
  <img src="assets/bot_banner.png" alt="ScamGuard banner">
</p>

Discord bot for crypto scam detection using **OCR**, **weighted keywords**, **user behavioral signals**, **URL reputation**, and optional **AI second opinion**.

## Quick Features

- Keyword matching (case-insensitive, weighted, de-obfuscated: spaced letters, homoglyphs, zero-width, leetspeak)
- OCR text extraction from images (easyocr)
- QR code decoding from images, with URL checks on the payload
- Perceptual hash matching against banned images
- User signals: account age, join age, first interaction, cross-posting, avatar, image-only
- Behavioural signals: join bursts, message bursts, per-channel rate anomalies, edit-added links, delete/repost, cross-guild template reuse
- Capped signal families: identity, behaviour, content, links, media, context and weak cannot stack without limit
- URL checks: shorteners, suspect TLDs, IP-based, domain age (whois), whitelist
- Advanced URL intelligence: redirect chains, meta-refresh/JS redirects, punycode, mixed-script and lookalike domains, `user@host` tricks
- Attachment intelligence: double extensions, RTLO/hidden extensions, MIME mismatch, ZIP inspection (encrypted, executable contents, nested archives)
- Context signals: unknown webhooks, `@everyone`/`@here`, staff-role mentions
- Historical reputation from confirmed cases and false-positive trust discounts
- Social graph signals: invite clusters, flagged inviters and clusters of newly created accounts
- Typing delay and custom-status signals (weak family; custom status requires the presence intent)
- Discord invite checks: new guilds and small member counts
- AI second opinion via litellm (optional, disabled by default)
- Attachment scanning and streamed-download limits
- Honeypot channels and automatic raid mode
- Quarantine action with role snapshots, false-positive restore, temporary quarantine and `/case release`
- Retroactive message scan (`/scan`)
- Detection statistics (`/stats`)
- Configurable actions (delete, warn, kick, ban, timeout, quarantine, notify...)
- Batch cleanup across all channels on scam detection
- Per-guild configuration with version history and rollback
- French and English bot responses, with localized slash-command descriptions

## Quick Start

```
# Install
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your bot token

# Run
python bot.py
```

Full setup guide → **[SETUP.md](SETUP.md)**

Complete configuration reference → **[CONFIG.md](CONFIG.md)**

## Most Used Commands

| Command | What it does |
|---------|-------------|
| `/config show` | View all settings |
| `/config set <key> <value>` | Change a setting |
| `/config actions add <trigger> <type>` | Add auto-action |
| `/config keywords list` | List detection keywords |
| `/config channel` | Set alert channel |
| `/config honeypot [channel]` | Set or clear the honeypot channel |
| `/config raid <enabled>` | Enable or disable automatic raid mode |
| `/config quarantine [role]` | Set or clear the quarantine role |
| `/test-detect <id>` | Test detection on a message |
| `/scan` | Scan recent messages |
| `/stats` | Detection statistics |
| `/case view <id>` | Show a case and its notes |
| `/case list` | List recent cases |
| `/case note <id> <text>` | Add a moderator note |
| `/case close <id>` | Close a case |
| `/case release <id>` | Lift quarantine and restore the member's roles |
| `/case reopen <id>` | Reopen a closed case |
| `/case appeal <id> <text>` | Appeal your own case (also works by DM) |
| `/setup` | Interactive configuration wizard |
| `/guide` | Overview and help |

## Web dashboard

The optional dashboard shows per-guild stats, recent cases, case notes, logs,
the most useful settings and an audit log. Case pages can release quarantine or
reopen a case. It is disabled unless `DASHBOARD_TOKEN` or `DASHBOARD_USERS` is set.

```bash
# .env
# Shared token (audit actor is recorded as "dashboard")
DASHBOARD_TOKEN="a-long-random-secret"
# Optional: one named token per moderator, so the audit log records the real actor
DASHBOARD_USERS="alice:alice-long-random-secret,bob:bob-long-random-secret"
DASHBOARD_HOST=127.0.0.1   # keep localhost unless behind a TLS reverse proxy
DASHBOARD_PORT=8080
```

Open `http://127.0.0.1:8080`, sign in with a token, and use the guild selector
when the bot is in several servers. Sessions are HttpOnly, SameSite=Strict and
expire after 8 hours. Settings forms are CSRF-protected. The JSON API accepts
`Authorization: Bearer <token>` with either the shared token or a named token:

```bash
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://127.0.0.1:8080/api/stats
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://127.0.0.1:8080/api/cases
```

The audit log keeps the last 500 entries per guild. Dashboard settings and case
actions record the named token owner, or `dashboard` when the shared token is
used. Do not expose the dashboard directly on the public internet: put it behind
a TLS reverse proxy and keep the tokens secret.

## Signal scoring

Detection factors are grouped into families and scored with configurable caps
and multipliers. This prevents correlated evidence from stacking without limit:

```text
family score = min(cap, sum(points) × weight)
total score  = min(100, sum(family scores))
```

Default families and caps:

| Family | Cap | Default weight |
|--------|----:|---------------:|
| identity | 25 | 0.9 |
| behaviour | 35 | 1.1 |
| content | 45 | 1.0 |
| links | 45 | 1.15 |
| media | 55 | 1.1 |
| context | 35 | 1.2 |
| weak | 5 | 0.5 |

The behaviour family includes join bursts, per-user bursts, channel rate
anomalies, edit-added links, delete/repost, cross-posting and cross-guild
template reuse. Template reuse stores only a normalized hash, ignores the URL
payload and expires after 24 hours. Behavioural state is in memory, so it is
reset when the bot restarts.

The links family also covers redirect chains, punycode and mixed-script
domains, lookalike domains and `https://trusted.example@evil.example` tricks.
Redirects are followed without executing JavaScript, with a hop cap, a timeout,
an SSRF check on every hop and a per-URL cache. Domains in `trusted_domains`
are never penalised as lookalikes.

The media family adds attachment filename checks (double extension, RTLO and
hidden extension, MIME mismatch) and optional ZIP inspection. Archive
inspection is opt-in because it downloads the file: it reports encrypted
archives, executable contents, password hints and nested archives, without
extracting anything.

The context family covers unknown webhooks, `@everyone`/`@here` and staff-role
mentions. The weak family covers typing delays and custom-status risk; it is
capped at 5 points, so it can only corroborate other evidence. Custom status
scanning requires the privileged presence intent (`ENABLE_PRESENCE_INTENT=1`).

Historical reputation reads the local `cases` table: prior `confirmed` cases
add context points and prior `false_positive` cases apply a trust discount after
family caps. Reputation is per guild. The breakdown exposes `adjustments` and
`final_total` so the discount remains visible in alerts and tests. Invite-graph
signals are opt-in because they call `guild.invites()` on joins; account-creation
clusters work without extra API calls.

See [CONFIG.md](CONFIG.md#signal-families) for every key and default.

## Tests

```bash
pip install -r requirements-test.txt
python -m pytest
python -m ruff check .
```

The suite covers i18n parity, detection helpers, capped signal scoring,
behavioural signals, URL intelligence (redirects, punycode, homoglyphs),
attachment metadata and ZIP inspection, context/webhook/staff signals, typing
and status caches, reputation and graph signals, cases and quarantine snapshots,
moderation actions, dashboard authentication/CSRF and config versioning. GitHub
Actions runs it on Python 3.10 and 3.12.

## Requirements

- Python 3.10+
- Discord bot token ([create one](https://discord.com/developers/applications))

## Dependencies

| Package | Use |
|---------|-----|
| `discord.py` | Bot framework |
| `easyocr` | Image OCR |
| `Pillow` + `imagehash` | Perceptual hashing |
| `opencv-python-headless` | QR code decoding |
| `aiohttp` | HTTP downloads |
| `whois` | Domain age lookup |
| `litellm` | AI routing (optional) |
| `python-dotenv` | .env loading |
| `colorama` | Colored logs |

## License

MIT
