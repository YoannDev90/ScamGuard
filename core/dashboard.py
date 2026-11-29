"""Token-protected web dashboard for stats, cases, logs and settings."""

from __future__ import annotations

import hmac
import html
import logging
import os
import secrets
import time
from collections import deque
from pathlib import Path

import discord
from aiohttp import web
from core.cases import add_audit, get_case, list_audit, list_cases, set_status
from core.config import get_guild_config
from core.quarantine import restore_quarantine
from core.stats import get_stats

log = logging.getLogger("core.dashboard")

SESSION_COOKIE = "sg_session"
SESSION_TTL = 8 * 3600
LOGIN_WINDOW = 300
LOGIN_MAX_FAILURES = 5
LOG_PATH = Path("logs/scanguard.log")

_CSS = """
:root{color-scheme:dark;--bg:#101418;--panel:#182027;--line:#2a3540;--text:#e6edf3;--muted:#93a1ad;--accent:#4cc38a;--danger:#e5534b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;justify-content:space-between;padding:1rem 1.5rem;border-bottom:1px solid var(--line);background:var(--panel)}
header strong{font-size:1.1rem}
nav{display:flex;flex-wrap:wrap;gap:.75rem;align-items:center}
nav a{color:var(--muted);text-decoration:none;padding:.25rem .5rem;border-radius:6px}
nav a:hover,nav a.active{color:var(--text);background:#24303b}
main{max-width:1100px;margin:0 auto;padding:1.5rem}
h1{margin:.2rem 0 1rem;font-size:1.6rem}
h2{margin:1.6rem 0 .7rem;font-size:1.15rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:.9rem}
.card span{display:block;color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.04em}
.card strong{font-size:1.5rem}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:.55rem .7rem;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-size:.8rem;text-transform:uppercase}
tr:last-child td{border-bottom:0}
a{color:var(--accent)}
form{display:grid;gap:.9rem;max-width:720px}
fieldset{display:grid;gap:.8rem;border:1px solid var(--line);border-radius:10px;padding:1rem;background:var(--panel)}
legend{padding:0 .4rem;color:var(--muted)}
label{display:grid;gap:.3rem;color:var(--muted);font-size:.9rem}
input,select,button{font:inherit;padding:.5rem .6rem;border-radius:7px;border:1px solid var(--line);background:#0d1217;color:var(--text)}
label.check{display:flex;align-items:center;gap:.5rem;color:var(--text)}
label.check input{width:auto}
button{background:var(--accent);color:#07130d;border:0;font-weight:600;cursor:pointer;justify-self:start}
button.danger{background:var(--danger);color:#fff}
.ok{color:var(--accent)}
.error{color:var(--danger)}
pre{white-space:pre-wrap;word-break:break-word;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:1rem;max-height:70vh;overflow:auto}
.switch{display:flex;gap:.5rem;align-items:center;max-width:none}
.switch select{min-width:160px}
.login{max-width:380px;margin:12vh auto}
.login h1{text-align:center}
"""


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _parse_dashboard_users(raw: str) -> dict[str, str]:
    """Parse DASHBOARD_USERS as ``name:token,name2:token2``."""
    users: dict[str, str] = {}
    for part in raw.split(","):
        name, separator, token = part.partition(":")
        name, token = name.strip(), token.strip()
        if separator and name and token:
            users[name] = token
    return users


class DashboardServer:
    def __init__(
        self,
        bot,
        token: str,
        host: str = "127.0.0.1",
        port: int = 8080,
        users: dict[str, str] | None = None,
    ) -> None:
        self.bot = bot
        self.token = token
        self.users = users or {}
        self.host = host
        self.port = port
        self._sessions: dict[str, dict] = {}
        self._failures: dict[str, list[float]] = {}
        self._runner: web.AppRunner | None = None
        self._app = self._build_app()

    # ── auth ─────────────────────────────────────────────────────────

    def _session(self, request: web.Request) -> dict | None:
        sid = request.cookies.get(SESSION_COOKIE)
        if not sid:
            return None
        session = self._sessions.get(sid)
        if session is None or session["expires"] < time.time():
            self._sessions.pop(sid, None)
            return None
        return session

    def _authenticate(self, token: str) -> str | None:
        if not token:
            return None
        for name, candidate in self.users.items():
            if hmac.compare_digest(token, candidate):
                return name
        if self.token and hmac.compare_digest(token, self.token):
            return "dashboard"
        return None

    def _new_session(self, actor: str) -> str:
        sid = secrets.token_urlsafe(32)
        self._sessions[sid] = {
            "expires": time.time() + SESSION_TTL,
            "csrf": secrets.token_urlsafe(32),
            "actor": actor,
        }
        return sid

    def _api_authorized(self, request: web.Request) -> bool:
        if self._session(request):
            return True
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return self._authenticate(auth[7:]) is not None
        return False

    def _rate_limited(self, ip: str) -> bool:
        now = time.time()
        attempts = [t for t in self._failures.get(ip, []) if now - t < LOGIN_WINDOW]
        self._failures[ip] = attempts
        return len(attempts) >= LOGIN_MAX_FAILURES

    def _record_failure(self, ip: str) -> None:
        self._failures.setdefault(ip, []).append(time.time())

    # ── helpers ──────────────────────────────────────────────────────

    def _select_guild(self, request: web.Request):
        guilds = list(self.bot.guilds)
        if not guilds:
            return None
        raw = request.query.get("guild_id")
        if raw:
            try:
                gid = int(raw)
            except ValueError:
                gid = None
            if gid is not None:
                for guild in guilds:
                    if guild.id == gid:
                        return guild
        return guilds[0]

    def _html(self, text: str, status: int = 200) -> web.Response:
        return web.Response(text=text, status=status, content_type="text/html")

    def _layout(self, title: str, body: str, *, guilds, current, active: str = "") -> str:
        links = []
        if current is not None:
            q = f"?guild_id={current.id}"
            for label, href, key in (
                ("Dashboard", f"/{q}", "dashboard"),
                ("Cases", f"/cases{q}", "cases"),
                ("Settings", f"/settings{q}", "settings"),
                ("Audit", f"/audit{q}", "audit"),
                ("Logs", f"/logs{q}", "logs"),
            ):
                cls = ' class="active"' if key == active else ""
                links.append(f'<a href="{href}"{cls}>{label}</a>')
        switcher = ""
        if len(guilds) > 1:
            options = "".join(
                f'<option value="{g.id}"{" selected" if current is not None and g.id == current.id else ""}>{_esc(g.name)}</option>'
                for g in guilds
            )
            switcher = f'<form method="get" action="/" class="switch"><select name="guild_id">{options}</select><button>Switch</button></form>'
        nav = "".join(links)
        if current is not None:
            nav += '<a href="/logout">Logout</a>'
        return (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{_esc(title)}</title><style>{_CSS}</style></head><body>"
            f"<header><strong>🛡️ ScamGuard</strong>{switcher}<nav>{nav}</nav></header>"
            f"<main>{body}</main></body></html>"
        )

    def _login_page(self, error: str = "") -> str:
        message = f'<p class="error">{_esc(error)}</p>' if error else ""
        body = (
            '<div class="login"><h1>🛡️ ScamGuard</h1>'
            f"{message}"
            '<form method="post" action="/login">'
            '<label>Dashboard token<input type="password" name="token" autocomplete="current-password" required autofocus></label>'
            "<button>Sign in</button></form></div>"
        )
        return self._layout("ScamGuard login", body, guilds=[], current=None)

    def _cases_table(self, cases: list[dict], guild) -> str:
        if not cases:
            return "<p>No cases.</p>"
        rows = "".join(
            f'<tr><td><a href="/cases/{c["id"]}?guild_id={guild.id}">#{c["id"]}</a></td>'
            f"<td>{_esc(c['user_id'])}</td><td>{_esc(c['score'])}</td>"
            f"<td>{_esc(c['status'])}</td><td>{_esc(c['actions'] or '—')}</td>"
            f"<td>{time.strftime('%Y-%m-%d %H:%M', time.localtime(c['created_at']))}</td></tr>"
            for c in cases
        )
        return (
            "<table><thead><tr><th>Case</th><th>User</th><th>Score</th>"
            "<th>Status</th><th>Actions</th><th>Created</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )

    # ── handlers ─────────────────────────────────────────────────────

    async def _healthz(self, request: web.Request) -> web.Response:
        return web.Response(text="ok")

    async def _login_get(self, request: web.Request) -> web.Response:
        if self._session(request):
            return web.HTTPFound("/")
        return self._html(self._login_page())

    async def _login_post(self, request: web.Request) -> web.Response:
        ip = request.remote or "unknown"
        if self._rate_limited(ip):
            return self._html(self._login_page("Too many attempts. Try again later."), status=429)
        data = await request.post()
        token = str(data.get("token", ""))
        actor = self._authenticate(token)
        if actor is None:
            self._record_failure(ip)
            return self._html(self._login_page("Invalid token."), status=401)
        self._failures.pop(ip, None)
        response = web.HTTPFound("/")
        response.set_cookie(
            SESSION_COOKIE,
            self._new_session(actor),
            httponly=True,
            samesite="Strict",
            secure=request.secure,
            max_age=SESSION_TTL,
        )
        return response

    async def _logout(self, request: web.Request) -> web.Response:
        sid = request.cookies.get(SESSION_COOKIE)
        if sid:
            self._sessions.pop(sid, None)
        response = web.HTTPFound("/login")
        response.del_cookie(SESSION_COOKIE)
        return response

    async def _index(self, request: web.Request) -> web.Response:
        if not self._session(request):
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return self._html(self._layout("ScamGuard", "<h1>No guilds</h1>", guilds=[], current=None))
        stats = get_stats(guild.id).data
        cards = (
            ("Scanned", stats.get("total_scanned", 0)),
            ("Scams", stats.get("scam_detected", 0)),
            ("Suspicious", stats.get("suspicious_detected", 0)),
            ("Actions", stats.get("actions_taken", 0)),
            ("Confirmed", stats.get("feedback_confirmed", 0)),
            ("False positives", stats.get("feedback_false_positive", 0)),
        )
        cards_html = "".join(f'<div class="card"><span>{_esc(k)}</span><strong>{_esc(v)}</strong></div>' for k, v in cards)
        cases = list_cases(guild.id, limit=5)
        body = (
            f"<h1>{_esc(guild.name)}</h1>"
            f'<div class="cards">{cards_html}</div>'
            "<h2>Recent cases</h2>"
            f"{self._cases_table(cases, guild)}"
        )
        return self._html(self._layout(f"{guild.name} — ScamGuard", body, guilds=list(self.bot.guilds), current=guild, active="dashboard"))

    async def _cases(self, request: web.Request) -> web.Response:
        if not self._session(request):
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return web.HTTPFound("/")
        status = request.query.get("status") or None
        if status not in (None, "open", "confirmed", "false_positive", "released", "closed"):
            status = None
        cases = list_cases(guild.id, status, 50)
        options = "".join(
            f'<option value="{value}"{" selected" if status == value else ""}>{label}</option>'
            for value, label in (
                ("", "All"),
                ("open", "Open"),
                ("confirmed", "Confirmed"),
                ("false_positive", "False positive"),
                ("released", "Released"),
                ("closed", "Closed"),
            )
        )
        body = (
            "<h1>Cases</h1>"
            f'<form method="get" action="/cases"><input type="hidden" name="guild_id" value="{guild.id}">'
            f'<label>Status<select name="status">{options}</select></label><button>Filter</button></form>'
            f"{self._cases_table(cases, guild)}"
        )
        return self._html(self._layout("Cases — ScamGuard", body, guilds=list(self.bot.guilds), current=guild, active="cases"))

    async def _case_detail(self, request: web.Request) -> web.Response:
        session = self._session(request)
        if not session:
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return web.HTTPFound("/")
        try:
            case_id = int(request.match_info["case_id"])
        except ValueError:
            raise web.HTTPNotFound()
        record = get_case(case_id)
        if not record or record["guild_id"] != guild.id:
            raise web.HTTPNotFound()
        fields = (
            ("User", f"<@{record['user_id']}>"),
            ("Status", record["status"]),
            ("Score", record["score"]),
            ("Channel", f"<#{record['channel_id']}>" if record.get("channel_id") else "—"),
            ("Message", record.get("message_id") or "—"),
            ("Reason", record.get("reason") or "—"),
            ("Actions", record.get("actions") or "—"),
            ("Created", time.strftime("%Y-%m-%d %H:%M", time.localtime(record["created_at"]))),
        )
        rows = "".join(f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in fields)
        notes = f"<h2>Notes</h2><pre>{_esc(record['notes'])}</pre>" if record.get("notes") else ""
        csrf = session["csrf"]
        actions = (
            f'<form method="post" action="/cases/{record["id"]}/release?guild_id={guild.id}">'
            f'<input type="hidden" name="csrf" value="{csrf}"><button>Release quarantine</button></form>'
            f'<form method="post" action="/cases/{record["id"]}/reopen?guild_id={guild.id}">'
            f'<input type="hidden" name="csrf" value="{csrf}"><button>Reopen case</button></form>'
        )
        body = (
            f"<h1>Case #{record['id']}</h1><table class=\"kv\">{rows}</table>{notes}"
            f"{actions}"
            f'<p><a href="/cases?guild_id={guild.id}">Back to cases</a></p>'
        )
        return self._html(self._layout(f"Case #{record['id']} — ScamGuard", body, guilds=list(self.bot.guilds), current=guild, active="cases"))

    async def _case_action(self, request: web.Request) -> web.Response:
        session = self._session(request)
        if not session:
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return web.HTTPFound("/")
        data = await request.post()
        if not hmac.compare_digest(str(data.get("csrf", "")), session["csrf"]):
            return web.Response(text="Invalid CSRF token", status=403)
        try:
            case_id = int(request.match_info["case_id"])
        except ValueError:
            raise web.HTTPNotFound()
        record = get_case(case_id)
        if not record or record["guild_id"] != guild.id:
            raise web.HTTPNotFound()
        action = request.match_info["action"]
        if action == "release":
            member = guild.get_member(record["user_id"])
            if member is None:
                try:
                    member = await guild.fetch_member(record["user_id"])
                except discord.HTTPException:
                    member = None
            if member is None:
                return web.Response(text="Member not found", status=404)
            restored = await restore_quarantine(
                guild,
                member,
                reason="ScamGuard dashboard release",
                gc=get_guild_config(guild.id),
            )
            if restored is not True:
                return web.Response(text="No active quarantine", status=409)
            set_status(case_id, "released")
            add_audit(guild.id, session.get("actor", "dashboard"), "case.release", f"case #{case_id}")
        elif action == "reopen":
            set_status(case_id, "open")
            add_audit(guild.id, session.get("actor", "dashboard"), "case.reopen", f"case #{case_id}")
        else:
            raise web.HTTPNotFound()
        return web.HTTPFound(f"/cases/{case_id}?guild_id={guild.id}")

    async def _audit(self, request: web.Request) -> web.Response:
        if not self._session(request):
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return web.HTTPFound("/")
        rows = "".join(
            f'<tr><td>{time.strftime("%Y-%m-%d %H:%M", time.localtime(row["created_at"]))}</td>'
            f"<td>{_esc(row['actor'])}</td><td>{_esc(row['action'])}</td>"
            f"<td>{_esc(row['details'])}</td></tr>"
            for row in list_audit(guild.id)
        )
        table = (
            "<table><thead><tr><th>Date</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
            if rows else "<p>No audit entries.</p>"
        )
        return self._html(self._layout("Audit — ScamGuard", f"<h1>Audit log</h1>{table}", guilds=list(self.bot.guilds), current=guild, active="audit"))

    async def _logs(self, request: web.Request) -> web.Response:
        if not self._session(request):
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        lines: deque[str] = deque(maxlen=200)
        if LOG_PATH.exists():
            with open(LOG_PATH, errors="replace") as handle:
                lines = deque(handle, maxlen=200)
        text = "".join(lines) or "No log file yet."
        body = f"<h1>Logs</h1><pre>{_esc(text)}</pre>"
        return self._html(self._layout("Logs — ScamGuard", body, guilds=list(self.bot.guilds), current=guild, active="logs"))

    async def _settings(self, request: web.Request) -> web.Response:
        session = self._session(request)
        if not session:
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return web.HTTPFound("/")
        gc = get_guild_config(guild.id)

        def text_field(name: str, label: str, value, kind: str = "text") -> str:
            return f'<label>{_esc(label)}<input type="{kind}" name="{name}" value="{_esc(value if value is not None else "")}"></label>'

        def check_field(name: str, label: str) -> str:
            checked = " checked" if gc.get(name, False) else ""
            return f'<label class="check"><input type="checkbox" name="{name}"{checked}> {_esc(label)}</label>'

        language = gc.get("ui_language", "fr")
        saved = '<p class="ok">Settings saved.</p>' if request.query.get("saved") else ""
        honeypots = ",".join(str(x) for x in (gc.get("honeypot_channel_ids") or []))
        body = (
            f"<h1>Settings — {_esc(guild.name)}</h1>{saved}"
            f'<form method="post" action="/settings?guild_id={guild.id}">'
            f'<input type="hidden" name="csrf" value="{session["csrf"]}">'
            "<fieldset><legend>General</legend>"
            + text_field("alert_channel_id", "Alert channel ID", gc.get("alert_channel_id"))
            + text_field("ping_role_id", "Ping role ID", gc.get("ping_role_id"))
            + '<label>Language<select name="ui_language">'
            + f'<option value="fr"{" selected" if language == "fr" else ""}>Français</option>'
            + f'<option value="en"{" selected" if language == "en" else ""}>English</option>'
            + "</select></label>"
            + text_field("message_min_length", "Minimum message length", gc.get("message_min_length", 15), "number")
            + check_field("auto_delete", "Delete detected messages")
            + check_field("enable_report", "Enable user reports")
            + "</fieldset><fieldset><legend>Detection</legend>"
            + text_field("score_alert", "Scam alert threshold", gc.get("score_alert", 50), "number")
            + text_field("score_warn", "Suspicious threshold", gc.get("score_warn", 30), "number")
            + check_field("qr_enabled", "Decode QR codes")
            + check_field("attachment_scan_enabled", "Scan attachments")
            + "</fieldset><fieldset><legend>Raid mode</legend>"
            + check_field("raid_mode_enabled", "Enable automatic raid mode")
            + text_field("raid_join_threshold", "Joins before trigger", gc.get("raid_join_threshold", 10), "number")
            + text_field("raid_join_window", "Window in seconds", gc.get("raid_join_window", 60), "number")
            + text_field("raid_slowmode_seconds", "Slowmode in seconds", gc.get("raid_slowmode_seconds", 30), "number")
            + text_field("raid_cooldown_seconds", "Cooldown in seconds", gc.get("raid_cooldown_seconds", 600), "number")
            + text_field("quarantine_role_id", "Quarantine role ID", gc.get("quarantine_role_id"))
            + "</fieldset><fieldset><legend>Honeypot</legend>"
            + text_field("honeypot_channel_ids", "Channel IDs, comma separated", honeypots)
            + "</fieldset><button>Save settings</button></form>"
        )
        return self._html(self._layout("Settings — ScamGuard", body, guilds=list(self.bot.guilds), current=guild, active="settings"))

    async def _settings_post(self, request: web.Request) -> web.Response:
        session = self._session(request)
        if not session:
            return web.HTTPFound("/login")
        guild = self._select_guild(request)
        if guild is None:
            return web.HTTPFound("/")
        data = await request.post()
        if not hmac.compare_digest(str(data.get("csrf", "")), session["csrf"]):
            return web.Response(text="Invalid CSRF token", status=403)
        gc = get_guild_config(guild.id)

        def int_field(name: str, default: int, low: int, high: int) -> int:
            try:
                value = int(str(data.get(name, "")).strip())
            except ValueError:
                return default
            return max(low, min(high, value))

        def optional_int(name: str) -> int | None:
            raw = str(data.get(name, "")).strip()
            if not raw:
                return None
            try:
                return int(raw)
            except ValueError:
                return None

        raw_honeypots = str(data.get("honeypot_channel_ids", "")).replace(";", ",")
        honeypots = []
        for part in raw_honeypots.split(","):
            part = part.strip()
            if part.isdigit():
                honeypots.append(int(part))
        updates = {
            "alert_channel_id": optional_int("alert_channel_id"),
            "ping_role_id": optional_int("ping_role_id"),
            "quarantine_role_id": optional_int("quarantine_role_id"),
            "score_alert": int_field("score_alert", gc.get("score_alert", 50), 0, 100),
            "score_warn": int_field("score_warn", gc.get("score_warn", 30), 0, 100),
            "message_min_length": int_field("message_min_length", gc.get("message_min_length", 15), 0, 2000),
            "raid_join_threshold": int_field("raid_join_threshold", gc.get("raid_join_threshold", 10), 2, 1000),
            "raid_join_window": int_field("raid_join_window", gc.get("raid_join_window", 60), 5, 3600),
            "raid_slowmode_seconds": int_field("raid_slowmode_seconds", gc.get("raid_slowmode_seconds", 30), 0, 21600),
            "raid_cooldown_seconds": int_field("raid_cooldown_seconds", gc.get("raid_cooldown_seconds", 600), 0, 86400),
            "auto_delete": data.get("auto_delete") == "on",
            "enable_report": data.get("enable_report") == "on",
            "raid_mode_enabled": data.get("raid_mode_enabled") == "on",
            "qr_enabled": data.get("qr_enabled") == "on",
            "attachment_scan_enabled": data.get("attachment_scan_enabled") == "on",
            "ui_language": "en" if data.get("ui_language") == "en" else "fr",
            "honeypot_channel_ids": honeypots,
        }
        changed = []
        for key, value in updates.items():
            if gc.get(key) != value:
                gc.set(key, value)
                changed.append(key)
        if changed:
            add_audit(guild.id, session.get("actor", "dashboard"), "settings.update", ", ".join(changed))
        return web.HTTPFound(f"/settings?guild_id={guild.id}&saved=1")

    async def _api_stats(self, request: web.Request) -> web.Response:
        if not self._api_authorized(request):
            return web.json_response({"error": "unauthorized"}, status=401)
        guild = self._select_guild(request)
        if guild is None:
            return web.json_response({"error": "no guild"}, status=404)
        return web.json_response(get_stats(guild.id).data)

    async def _api_cases(self, request: web.Request) -> web.Response:
        if not self._api_authorized(request):
            return web.json_response({"error": "unauthorized"}, status=401)
        guild = self._select_guild(request)
        if guild is None:
            return web.json_response({"error": "no guild"}, status=404)
        status = request.query.get("status") or None
        if status not in (None, "open", "confirmed", "false_positive", "released", "closed"):
            status = None
        try:
            limit = int(request.query.get("limit", "50"))
        except ValueError:
            limit = 50
        limit = max(1, min(500, limit))
        return web.json_response(list_cases(guild.id, status, limit))

    # ── app / lifecycle ──────────────────────────────────────────────

    @web.middleware
    async def _security_headers(self, request: web.Request, handler):
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            response = exc
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def _build_app(self) -> web.Application:
        app = web.Application(middlewares=[self._security_headers])
        app.router.add_get("/healthz", self._healthz)
        app.router.add_get("/login", self._login_get)
        app.router.add_post("/login", self._login_post)
        app.router.add_get("/logout", self._logout)
        app.router.add_get("/", self._index)
        app.router.add_get("/cases", self._cases)
        app.router.add_get("/cases/{case_id}", self._case_detail)
        app.router.add_post("/cases/{case_id}/{action}", self._case_action)
        app.router.add_get("/audit", self._audit)
        app.router.add_get("/settings", self._settings)
        app.router.add_post("/settings", self._settings_post)
        app.router.add_get("/logs", self._logs)
        app.router.add_get("/api/stats", self._api_stats)
        app.router.add_get("/api/cases", self._api_cases)
        return app

    async def start(self) -> None:
        self._runner = web.AppRunner(self._app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, self.host, self.port)
        await site.start()
        log.info("Dashboard listening on http://%s:%d", self.host, self.port)

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None


def build_app(bot, token: str, users: dict[str, str] | None = None) -> web.Application:
    """Build the aiohttp app without starting a listener (used by tests)."""
    return DashboardServer(bot, token, users=users)._app


async def start_dashboard(bot) -> DashboardServer | None:
    token = os.getenv("DASHBOARD_TOKEN", "")
    users = _parse_dashboard_users(os.getenv("DASHBOARD_USERS", ""))
    if not token and not users:
        log.info("Dashboard disabled: set DASHBOARD_TOKEN or DASHBOARD_USERS")
        return None
    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    try:
        port = int(os.getenv("DASHBOARD_PORT", "8080"))
    except ValueError:
        port = 8080
    server = DashboardServer(bot, token, host, port, users)
    await server.start()
    log.info("Dashboard auth: %d named user(s), shared token %s", len(users), "enabled" if token else "disabled")
    return server
