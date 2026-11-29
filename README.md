# ScamGuard

Discord bot for crypto scam detection using **OCR**, **weighted keywords**, **user behavioral signals**, **URL reputation**, and optional **AI second opinion**.

## Quick Features

- Keyword matching (case-insensitive, weighted, de-obfuscated: spaced letters, homoglyphs, zero-width, leetspeak)
- OCR text extraction from images (easyocr)
- QR code decoding from images, with URL checks on the payload
- Perceptual hash matching against banned images
- User signals: account age, join age, first interaction, cross-posting, avatar, image-only
- URL checks: shorteners, suspect TLDs, IP-based, domain age (whois), whitelist
- Discord invite checks: new guilds and small member counts
- AI second opinion via litellm (optional, disabled by default)
- Retroactive message scan (`/config scan`)
- Detection statistics (`/config stats`)
- Configurable actions (delete, warn, kick, ban, timeout, notify...)
- Batch cleanup across all channels on scam detection
- Per-guild configuration with version history and rollback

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
| `/test-detect <id>` | Test detection on a message |
| `/scan` | Scan recent messages |
| `/stats` | Detection statistics |
| `/case view <id>` | Show a case and its notes |
| `/case list` | List recent cases |
| `/case note <id> <text>` | Add a moderator note |
| `/case close <id>` | Close a case |
| `/case appeal <id> <text>` | Appeal your own case (also works by DM) |
| `/setup` | Interactive configuration wizard |
| `/guide` | Overview and help |

## Web dashboard

The optional dashboard shows per-guild stats, recent cases, case notes, logs and
the most useful settings. It is disabled unless `DASHBOARD_TOKEN` is set.

```bash
# .env
DASHBOARD_TOKEN="a-long-random-secret"
DASHBOARD_HOST=127.0.0.1   # keep localhost unless behind a TLS reverse proxy
DASHBOARD_PORT=8080
```

Open `http://127.0.0.1:8080`, sign in with the token, and use the guild selector
when the bot is in several servers. Sessions are HttpOnly, SameSite=Strict and
expire after 8 hours. Settings forms are CSRF-protected. The JSON API accepts
`Authorization: Bearer $DASHBOARD_TOKEN`:

```bash
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://127.0.0.1:8080/api/stats
curl -H "Authorization: Bearer $DASHBOARD_TOKEN" http://127.0.0.1:8080/api/cases
```

Do not expose the dashboard directly on the public internet: put it behind a
TLS reverse proxy and keep the token secret.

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
