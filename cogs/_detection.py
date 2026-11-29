"""Detection engine: OCR, image similarity, keyword scoring, user signals, URL checks."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import socket
import time
import unicodedata
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import aiohttp
import discord
from core.ai_config import ai_config
from core.attachments import attachment_metadata_signals, inspect_archive
from core.config import GuildConfig, config as global_cfg
from core.reputation import reputation_signals
from core.signals import score_factors
from cogs._graph import graph_signals, record_graph_join, reset_graph_state
from cogs._runtime_signals import (
    consume_typing,
    reset_runtime_state,
    status_signals,
    typing_signals,
)
from core.url_intel import (
    clear_url_intel_cache,
    domain_signals,
    redirect_signals,
    resolve_redirect_chain,
)

log = logging.getLogger("cogs.detection")

_OCR_CACHE_DIR = Path("data/ocr_cache")
_MEMO_OCR: dict[str, str] = {}
# Cross-post tracker: {"{guild_id}:{user_id}:{content_hash}": [(channel_id, timestamp)]}
_crosspost: dict[str, list[tuple[int, float]]] = {}
# First-interaction tracker
_seen_users: set[int] = set()
# URL extraction regex
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)
_INVITE_RE = re.compile(r"https?://(?:www\.)?(?:discord\.gg|discord(?:app)?\.com/invite)/([A-Za-z0-9-]+)", re.I)
# Invite cache: code -> (info or None, timestamp)
_invite_cache: dict[str, tuple[dict | None, float]] = {}
_INVITE_CACHE_TTL = 3600
_INVITE_CACHE_MAX = 500
# VirusTotal hash cache: sha256 -> (score, timestamp)
_vt_cache: dict[str, tuple[int, float]] = {}
_VT_CACHE_TTL = 3600
_VT_CACHE_MAX = 500
# Obfuscation handling: invisible separators, lookalike scripts, spaced letters
_INVISIBLE_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i",
    "ј": "j", "ԁ": "d", "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "Ѕ": "S", "І": "I",
    "Ј": "J", "Ӏ": "I",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y",
    "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})
_OBFUSCATED_LETTERS_RE = re.compile(r"(?<!\w)(?:[^\W\d_][\s.\-_*]+){2,}[^\W\d_](?!\w)")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
# Domain age cache: domain -> (age_days, timestamp)
_domain_age_cache: dict[str, tuple[int | None, float]] = {}
_DOMAIN_CACHE_TTL = 3600
_DOMAIN_CACHE_MAX = 500
# Short URL resolution cache: short_url -> final_url
_resolve_cache: dict[str, str | None] = {}
_RESOLVE_TIMEOUT = 5
_RESOLVE_MAX_REDIRECTS = 5
_RESOLVE_CACHE_MAX = 1000
_DOWNLOAD_MAX_REDIRECTS = 5
# Session persistence
_SESSION_DIR = Path("data/session")
_SEEN_USERS_MAX = 10000
_CROSSPOST_MAX = 1000
_MEMO_OCR_MAX = 500
_OCR_CACHE_MAX_FILES = 2000
# Behavioural caches (in-memory, bounded): join bursts, per-user bursts,
# per-channel rate baselines, delete/repost hashes and cross-guild templates.
_JOINS: dict[int, list[float]] = {}
_BURSTS: dict[tuple[int, int], list[float]] = {}
_CHANNEL_TIMES: dict[tuple[int, int], list[float]] = {}
_CHANNEL_BASELINES: dict[tuple[int, int], tuple[float, int]] = {}
_CHANNEL_LAST_SIGNAL: dict[tuple[int, int], float] = {}
_DELETED_REPOSTS: dict[tuple[int, int, str], float] = {}
_TEMPLATES: dict[str, list[tuple[int, int, float]]] = {}
_BEHAVIOUR_MAX = 5000
_TEMPLATE_MAX = 2000


def _is_public_ip(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


async def _host_is_public(host: str, loop: asyncio.AbstractEventLoop) -> bool:
    """True when every address a host resolves to is globally routable."""
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    if not infos:
        return False
    return all(_is_public_ip(info[4][0]) for info in infos)


def normalize_text(text: str, *, leet: bool = False) -> str:
    """Undo common text obfuscation before keyword matching."""
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE_RE.sub("", text)
    text = text.translate(_CONFUSABLES)
    text = _OBFUSCATED_LETTERS_RE.sub(lambda m: re.sub(r"[\s.\-_*]+", "", m.group(0)), text)
    if leet:
        text = text.translate(_LEET)
    return text


def urls_in_text(text: str) -> list[str]:
    return _URL_RE.findall(text)


def _content_hash(text: str) -> str:
    normalized = " ".join(normalize_text(text).lower().split())
    return hashlib.sha256(normalized.encode()).hexdigest()[:16]


def _template_hash(text: str) -> str:
    """Hash a message template while ignoring the actual URL payload."""
    normalized = " ".join(normalize_text(text).lower().split())
    normalized = _URL_RE.sub("<url>", normalized)
    return hashlib.sha256(normalized.encode()).hexdigest()[:16]


def record_member_join(
    guild_id: int,
    user_id: int | None = None,
    *,
    created_at: float | None = None,
    inviter_id: int | None = None,
    timestamp: float | None = None,
) -> None:
    now = time.time() if timestamp is None else timestamp
    joins = [ts for ts in _JOINS.get(guild_id, []) if now - ts <= 600]
    joins.append(now)
    _JOINS[guild_id] = joins[-100:]
    if user_id is not None:
        record_graph_join(
            guild_id,
            user_id,
            created_at=created_at,
            inviter_id=inviter_id,
            timestamp=now,
        )


def record_deleted_message(message: discord.Message) -> None:
    """Remember a deleted message so a quick repost can be flagged."""
    if not message.guild or not message.content.strip():
        return
    key = (message.guild.id, message.author.id, _content_hash(message.content))
    _DELETED_REPOSTS[key] = time.time()
    if len(_DELETED_REPOSTS) > _BEHAVIOUR_MAX:
        for old_key in sorted(_DELETED_REPOSTS, key=_DELETED_REPOSTS.get)[: _BEHAVIOUR_MAX // 10]:
            _DELETED_REPOSTS.pop(old_key, None)


def reset_signal_state() -> None:
    """Clear behavioural state. Used by tests and manual diagnostics."""
    _seen_users.clear()
    _crosspost.clear()
    _JOINS.clear()
    _BURSTS.clear()
    _CHANNEL_TIMES.clear()
    _CHANNEL_BASELINES.clear()
    _CHANNEL_LAST_SIGNAL.clear()
    _DELETED_REPOSTS.clear()
    _TEMPLATES.clear()
    reset_graph_state()
    reset_runtime_state()
    clear_url_intel_cache()


def _ocr_cache_key(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ocr_cache_get(key: str) -> Optional[str]:
    text = _MEMO_OCR.get(key)
    if text is not None:
        return text
    path = _OCR_CACHE_DIR / f"{key}.txt"
    if path.exists():
        text = path.read_text(encoding="utf-8")
        _MEMO_OCR[key] = text
        return text
    return None


def _ocr_cache_set(key: str, text: str) -> None:
    _MEMO_OCR[key] = text
    if len(_MEMO_OCR) > _MEMO_OCR_MAX:
        for _ in range(100):
            _MEMO_OCR.pop(next(iter(_MEMO_OCR)))
    _OCR_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    (_OCR_CACHE_DIR / f"{key}.txt").write_text(text, encoding="utf-8")


# ── Session persistence ────────────────────────────────────────────────

_SESSION_FILE = _SESSION_DIR / "session.json"


def _load_session() -> None:
    if not _SESSION_FILE.exists():
        return
    try:
        import json
        data = json.loads(_SESSION_FILE.read_text())
        _seen_users.update(data.get("seen_users", []))
        seen = data.get("crosspost", {})
        now = time.time()
        window = 300
        for h, entries in seen.items():
            fresh = [(cid, ts) for cid, ts in entries if now - ts < window]
            if fresh:
                _crosspost[h] = fresh
    except Exception:
        _SESSION_FILE.unlink(missing_ok=True)


def _save_session() -> None:
    import json
    _SESSION_DIR.mkdir(parents=True, exist_ok=True)
    pruned_crosspost = {}
    for h, entries in _crosspost.items():
        if len(pruned_crosspost) >= _CROSSPOST_MAX:
            break
        pruned_crosspost[h] = entries
    if len(_seen_users) > _SEEN_USERS_MAX:
        _seen_users.clear()
    data = {
        "seen_users": list(_seen_users),
        "crosspost": pruned_crosspost,
    }
    _SESSION_FILE.write_text(json.dumps(data, ensure_ascii=False))


# ── Cache prune helpers ────────────────────────────────────────────────

def _prune_caches() -> None:
    now = time.time()
    # Domain age: prune expired
    stale_domains = [d for d, (_, ts) in _domain_age_cache.items() if now - ts > _DOMAIN_CACHE_TTL]
    for d in stale_domains:
        del _domain_age_cache[d]
    while len(_domain_age_cache) > _DOMAIN_CACHE_MAX:
        _domain_age_cache.pop(next(iter(_domain_age_cache)))
    # Resolve: cap size (pop oldest)
    while len(_resolve_cache) > _RESOLVE_CACHE_MAX:
        _resolve_cache.pop(next(iter(_resolve_cache)))
    # OCR memo: cap size (pop oldest)
    while len(_MEMO_OCR) > _MEMO_OCR_MAX:
        _MEMO_OCR.pop(next(iter(_MEMO_OCR)))
    # OCR disk cache: cap file count (oldest first)
    if _OCR_CACHE_DIR.is_dir():
        try:
            files = sorted(_OCR_CACHE_DIR.glob("*.txt"), key=lambda p: p.stat().st_mtime)
            for p in files[:max(0, len(files) - _OCR_CACHE_MAX_FILES)]:
                p.unlink(missing_ok=True)
        except OSError as exc:
            log.debug("OCR cache prune failed: %s", exc)
    # Crosspost: prune expired
    stale = [h for h, entries in _crosspost.items() if all(now - t > 3600 for _, t in entries)]
    for h in stale:
        del _crosspost[h]
    # Cap crosspost
    while len(_crosspost) > _CROSSPOST_MAX:
        _crosspost.pop(next(iter(_crosspost)))
    # Behavioural caches: drop expired or excess entries.
    for guild_id, joins in list(_JOINS.items()):
        fresh = [ts for ts in joins if now - ts <= 600]
        if fresh:
            _JOINS[guild_id] = fresh
        else:
            _JOINS.pop(guild_id, None)
    for key, timestamps in list(_BURSTS.items()):
        fresh = [ts for ts in timestamps if now - ts <= 60]
        if fresh:
            _BURSTS[key] = fresh
        else:
            _BURSTS.pop(key, None)
    for key, timestamps in list(_CHANNEL_TIMES.items()):
        fresh = [ts for ts in timestamps if now - ts <= 300]
        if fresh:
            _CHANNEL_TIMES[key] = fresh
        else:
            _CHANNEL_TIMES.pop(key, None)
    for key, (baseline, samples) in list(_CHANNEL_BASELINES.items()):
        if samples <= 0:
            _CHANNEL_BASELINES.pop(key, None)
    for key, ts in list(_DELETED_REPOSTS.items()):
        if now - ts > 3600:
            _DELETED_REPOSTS.pop(key, None)
    for key, entries in list(_TEMPLATES.items()):
        fresh = [(gid, uid, ts) for gid, uid, ts in entries if now - ts <= 86400]
        if fresh:
            _TEMPLATES[key] = fresh
        else:
            _TEMPLATES.pop(key, None)
    while len(_TEMPLATES) > _TEMPLATE_MAX:
        _TEMPLATES.pop(next(iter(_TEMPLATES)))


class Detector:
    """OCR extraction, banned image matching, and weighted keyword scoring."""

    def __init__(self, bot) -> None:
        self.bot = bot
        self._ocr = None
        self._session: aiohttp.ClientSession | None = None
        self._ocr_sem = asyncio.Semaphore(4)
        self._banned_hashes_cache: dict[str, list] = {}

    @property
    def session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    # ── OCR ──────────────────────────────────────────────────────────

    @property
    def ocr(self):
        if self._ocr is None:
            import easyocr
            lang = global_cfg.get("language", ["fr", "en"])
            log.info("Initialising easyocr (CPU, %s) ...", "+".join(lang))
            self._ocr = easyocr.Reader(lang, gpu=False)
            log.info("easyocr ready")
        return self._ocr

    async def preload_ocr(self) -> None:
        await self.bot.loop.run_in_executor(None, lambda: self.ocr)

    async def _ocr_bytes(self, data: bytes, max_ocr_len: int = 2000) -> Optional[str]:
        k = _ocr_cache_key(data)
        cached = _ocr_cache_get(k)
        if cached is not None:
            log.debug("OCR cache hit (%d chars)", len(cached))
            return cached[:max_ocr_len]

        async with self._ocr_sem:
            log.debug("Running OCR on %d bytes ...", len(data))
            try:
                results = await self.bot.loop.run_in_executor(None, self._run_ocr, io.BytesIO(data))
                if results:
                    text = " ".join(r[1] for r in results)
                    _ocr_cache_set(k, text)
                    log.debug("OCR extracted %d chars (cached)", len(text))
                    return text[:max_ocr_len]
            except Exception as exc:
                log.debug("OCR failed: %s", exc)
            return None

    def _run_ocr(self, data: io.BytesIO) -> list:
        import numpy as np
        from PIL import Image

        img = Image.open(data)
        if img.mode != "RGB":
            img = img.convert("RGB")
        return self.ocr.readtext(np.array(img))

    def _decode_qr(self, data: bytes) -> list[str]:
        try:
            import cv2
            import numpy as np
        except ImportError:
            return []
        try:
            img = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_COLOR)
            if img is None:
                return []
            detector = cv2.QRCodeDetector()
            try:
                result = detector.detectAndDecodeMulti(img)
                if result and result[0]:
                    return [text for text in result[1] if text]
            except (cv2.error, ValueError):
                pass
            text, _, _ = detector.detectAndDecode(img)
            return [text] if text else []
        except Exception as exc:
            log.debug("QR decode failed: %s", exc)
            return []

    async def _check_attachments(self, message: discord.Message, gc: GuildConfig) -> list[tuple[str, int]]:
        """Score suspicious attachments, filenames, MIME types and archives."""
        if not gc.get("attachment_scan_enabled", True):
            return []
        suspicious = {e.lower() for e in gc.get("suspicious_extensions", [])}
        archives = {e.lower() for e in gc.get("archive_extensions", [])}
        max_total = int(gc.get("attachment_max_score", 40))
        factors: list[tuple[str, int]] = []
        seen: set[str] = set()
        total = 0

        def add(label: str, score: int) -> bool:
            nonlocal total
            score = min(int(score), max_total - total)
            if score <= 0:
                return False
            factors.append((label, score))
            total += score
            return True

        for att in message.attachments:
            for label, score in attachment_metadata_signals(att, gc):
                add(label, score)
                if total >= max_total:
                    break
            if total >= max_total:
                break

            ext = Path(att.filename.lower()).suffix
            if ext not in seen:
                if ext in suspicious:
                    if add(f"attachment_{ext.lstrip('.')}", int(gc.get("attachment_score", 30))):
                        seen.add(ext)
                        log.debug("Attachment %s in msg=%d (+%d)", ext, message.id, factors[-1][1])
                elif ext in archives:
                    if add(f"archive_{ext.lstrip('.')}", int(gc.get("archive_score", 10))):
                        seen.add(ext)
                        log.debug("Archive %s in msg=%d (+%d)", ext, message.id, factors[-1][1])

            if ext in archives and gc.get("archive_inspect_enabled", False):
                max_archive = int(gc.get("archive_max_size", 10485760))
                if att.size <= max_archive:
                    try:
                        data = await att.read()
                    except (discord.HTTPException, OSError, AttributeError):
                        data = b""
                    if data:
                        for label, score in inspect_archive(data, att.filename, gc):
                            add(label, score)
                            if total >= max_total:
                                break
            if total >= max_total:
                break

        if gc.get("virustotal_enabled", False) and os.environ.get("VIRUSTOTAL_API_KEY"):
            max_size = int(gc.get("attachment_max_size", 33554432))
            for att in message.attachments[:3]:
                if att.size > max_size:
                    continue
                try:
                    data = await att.read()
                except discord.HTTPException:
                    continue
                digest = hashlib.sha256(data).hexdigest()
                score = await self._virustotal_check(digest, gc)
                if score:
                    factors.append((f"virustotal_{digest[:8]}", score))
        return factors

    async def _virustotal_check(self, digest: str, gc: GuildConfig) -> int:
        key = os.environ.get("VIRUSTOTAL_API_KEY")
        if not key:
            return 0
        now = time.time()
        cached = _vt_cache.get(digest)
        if cached is not None and now - cached[1] < _VT_CACHE_TTL:
            return cached[0]
        score = 0
        try:
            async with self.session.get(
                f"https://www.virustotal.com/api/v3/files/{digest}",
                headers={"x-apikey": key},
            ) as resp:
                if resp.status == 200:
                    payload = await resp.json()
                    stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    if stats.get("malicious", 0) or stats.get("suspicious", 0):
                        score = int(gc.get("virustotal_score", 50))
                        log.warning("VirusTotal flagged %s", digest[:12])
                elif resp.status == 404:
                    pass
                else:
                    return 0
        except (aiohttp.ClientError, ValueError):
            return 0
        _vt_cache[digest] = (score, now)
        while len(_vt_cache) > _VT_CACHE_MAX:
            _vt_cache.pop(next(iter(_vt_cache)))
        return score

    # ── Banned image hashes (phash) ──────────────────────────────────

    def invalidate_banned_cache(self) -> None:
        self._banned_hashes_cache.clear()

    def _banned_hashes(self, gc: GuildConfig):
        banned_dir = str(gc.get("banned_images_dir", "banned_images"))
        cached = self._banned_hashes_cache.get(banned_dir)
        if cached is not None:
            return cached
        hashes: list = []
        p = Path(banned_dir)
        if p.is_dir():
            try:
                from PIL import Image
                import imagehash
                for f in sorted(p.iterdir()):
                    if f.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"):
                        try:
                            img = Image.open(f)
                            h = imagehash.phash(img)
                            hashes.append((f.name, h))
                        except Exception as exc:
                            log.debug("Skipping %s: %s", f.name, exc)
            except Exception as exc:
                log.warning("Failed to load banned images: %s", exc)
        log.debug("Loaded %d banned hashes from %s", len(hashes), banned_dir)
        self._banned_hashes_cache[banned_dir] = hashes
        return hashes

    async def check_banned_image(self, image_bytes: bytes, gc: GuildConfig) -> Optional[dict]:
        banned = self._banned_hashes(gc)
        if not banned:
            return None
        try:
            from PIL import Image
            import imagehash

            img = Image.open(io.BytesIO(image_bytes))
            h = imagehash.phash(img)
            threshold = gc.get("banned_images_threshold", 20)
            for fname, bh in banned:
                d = h - bh
                if d <= threshold:
                    sim = max(0, 100 - (d / 64) * 100)
                    return {"matched": fname, "distance": int(d), "similarity": round(sim, 1)}
        except Exception as exc:
            log.debug("phash failed: %s", exc)
        return None

    # ── Image helpers ────────────────────────────────────────────────

    async def _is_safe_url(self, url: str) -> bool:
        """Reject non-HTTP(S) URLs and hosts that resolve to non-public IPs."""
        try:
            parsed = urlparse(url)
            host = parsed.hostname
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https") or not host:
            return False
        return await _host_is_public(host, self.bot.loop)

    async def _download(self, url: str, max_size: int = 5242880, timeout: int = 30) -> Optional[bytes]:
        current = url
        for _ in range(_DOWNLOAD_MAX_REDIRECTS + 1):
            if not await self._is_safe_url(current):
                log.debug("Blocked non-public URL: %s", current)
                return None
            try:
                async with self.session.get(
                    current,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                    allow_redirects=False,
                ) as resp:
                    if resp.status in (301, 302, 303, 307, 308):
                        location = resp.headers.get("Location")
                        if not location:
                            return None
                        current = urljoin(current, location)
                        continue
                    if resp.status != 200:
                        return None
                    length = resp.headers.get("Content-Length")
                    if length:
                        try:
                            if int(length) > max_size:
                                return None
                        except ValueError:
                            pass
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.content.iter_chunked(65536):
                        total += len(chunk)
                        if total > max_size:
                            return None
                        chunks.append(chunk)
                    return b"".join(chunks)
            except (asyncio.TimeoutError, aiohttp.ClientError):
                return None
        return None

    async def _get_image_urls(self, msg: discord.Message, gc: GuildConfig) -> list[str]:
        exts = tuple(gc.get("supported_extensions", [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"]))
        urls = list(dict.fromkeys(a.url for a in msg.attachments if any(a.filename.lower().endswith(e) for e in exts)))
        for e in msg.embeds:
            if e.image and e.image.url and e.image.url not in urls:
                urls.append(e.image.url)
            if e.thumbnail and e.thumbnail.url and e.thumbnail.url not in urls:
                urls.append(e.thumbnail.url)
        if msg.content:
            img_re = gc.get("image_url_regex", r"(https?://[^\s]+\.(?:png|jpg|jpeg|gif|webp))")
            import re
            for m in re.finditer(img_re, msg.content, re.I):
                if m.group(1) not in urls:
                    urls.append(m.group(1))
        return urls

    # ── URL reputation ────────────────────────────────────────────────

    async def _fetch_invite(self, code: str) -> dict | None:
        now = time.time()
        cached = _invite_cache.get(code)
        if cached is not None and now - cached[1] < _INVITE_CACHE_TTL:
            return cached[0]
        info = None
        try:
            invite = await self.bot.fetch_invite(code, with_counts=True)
            guild = invite.guild
            age_days = None
            if guild is not None and guild.created_at is not None:
                age = dt.datetime.now(dt.timezone.utc) - guild.created_at
                age_days = max(0, int(age.total_seconds() // 86400))
            info = {"age_days": age_days, "members": invite.approximate_member_count}
        except discord.NotFound:
            pass
        except discord.HTTPException as exc:
            log.debug("Invite fetch failed for %s: %s", code, exc)
            return None
        _invite_cache[code] = (info, now)
        while len(_invite_cache) > _INVITE_CACHE_MAX:
            _invite_cache.pop(next(iter(_invite_cache)))
        return info

    async def _check_invite(self, code: str, factors: list[tuple[str, int]], gc: GuildConfig) -> None:
        if not gc.get("invite_check_enabled", True):
            return
        info = await self._fetch_invite(code)
        if not info:
            return
        max_score = int(gc.get("invite_max_score", 30))
        added = 0
        age_days = info.get("age_days")
        if age_days is not None and age_days < int(gc.get("invite_new_server_days", 30)):
            score = min(int(gc.get("invite_new_server_score", 20)), max_score - added)
            if score > 0:
                factors.append((f"invite_new_server_{age_days}d", score))
                added += score
                log.debug("Invite %s: guild age %dd (+%d)", code, age_days, score)
        members = info.get("members")
        if members is not None and members < int(gc.get("invite_small_server_members", 50)):
            score = min(int(gc.get("invite_small_server_score", 10)), max_score - added)
            if score > 0:
                factors.append((f"invite_small_server_{members}", score))
                added += score
                log.debug("Invite %s: %d members (+%d)", code, members, score)

    async def _check_urls(self, message: discord.Message, gc: GuildConfig, extra_text: str = "") -> list[tuple[str, int]]:
        """Check URLs, redirects, punycode/homoglyphs, shorteners and domain age."""
        factors: list[tuple[str, int]] = []
        text = message.content
        if extra_text:
            text = f"{text}\n{extra_text}"
        if not text.strip():
            return factors

        urls = _URL_RE.findall(text)
        if not urls:
            return factors

        whitelisted = {d.lower() for d in gc.get_whitelisted_domains()}
        trusted = {d.lower() for d in gc.get("trusted_domains", [])}
        shorteners = gc.get("url_shorteners", [])
        suspect_tlds = gc.get("suspect_tlds", [])
        max_total = int(gc.get("url_max_score", 50))
        new_domain_days = gc.get("url_new_domain_days", 30)
        redirect_budget = int(gc.get("url_redirect_max_urls", 3))
        redirects_done = 0
        seen_domains: set[str] = set()

        def add(label: str, score: int) -> bool:
            score = min(int(score), max_total - sum(s for _, s in factors))
            if score <= 0:
                return False
            factors.append((label, score))
            return True

        for url in urls[:5]:
            invite = _INVITE_RE.match(url)
            if invite:
                try:
                    await self._check_invite(invite.group(1), factors, gc)
                except Exception:
                    log.debug("Invite check failed for %s", url, exc_info=True)
                continue
            try:
                parsed = urlparse(url)
                domain = (parsed.hostname or "").lower().rstrip(".")
                if domain.startswith("www."):
                    domain = domain[4:]
                if not domain or domain in seen_domains:
                    continue
                seen_domains.add(domain)
                if domain in whitelisted or domain in trusted:
                    continue

                for label, score in domain_signals(url, gc):
                    add(label, score)

                is_shortener = domain in shorteners

                # URL shortener → resolve redirect, check final domain.
                if is_shortener:
                    add(f"url_shortener_{domain}", int(gc.get("url_shortener_score", 15)))
                    final_url = await self._resolve_short_url(url)
                    if final_url:
                        final_domain = (urlparse(final_url).hostname or "").lower().rstrip(".")
                        if final_domain.startswith("www."):
                            final_domain = final_domain[4:]
                        if final_domain and final_domain != domain and final_domain not in seen_domains:
                            seen_domains.add(final_domain)
                            if final_domain in whitelisted or final_domain in trusted:
                                continue
                            for label, score in domain_signals(final_url, gc):
                                add(label, score)
                            await self._analyze_domain(
                                final_domain, factors, sum(s for _, s in factors), gc, suspect_tlds, max_total, new_domain_days
                            )
                    continue

                # Follow normal redirects when enabled, then analyse the destination.
                if gc.get("url_redirect_enabled", True) and redirects_done < redirect_budget:
                    redirects_done += 1
                    result = await resolve_redirect_chain(
                        self.session,
                        url,
                        self._is_safe_url,
                        max_hops=int(gc.get("url_redirect_max_hops", 5)),
                        timeout=float(gc.get("url_redirect_timeout", 3.0)),
                    )
                    for label, score in redirect_signals(result, gc):
                        add(label, score)
                    final_domain = (result.final_domain or "").lower().rstrip(".")
                    if final_domain.startswith("www."):
                        final_domain = final_domain[4:]
                    if final_domain and final_domain != domain and final_domain not in seen_domains:
                        seen_domains.add(final_domain)
                        if final_domain not in whitelisted and final_domain not in trusted and result.final_url:
                            for label, score in domain_signals(result.final_url, gc):
                                add(label, score)
                            await self._analyze_domain(
                                final_domain, factors, sum(s for _, s in factors), gc, suspect_tlds, max_total, new_domain_days
                            )

                # Domain checks (IP, TLD, age)
                await self._analyze_domain(domain, factors, sum(s for _, s in factors), gc, suspect_tlds, max_total, new_domain_days)

            except Exception:
                log.debug("URL check failed for %s", url, exc_info=True)

        return factors

    async def _analyze_domain(self, domain: str, factors: list, total: int, gc, suspect_tlds: list, max_total: int, new_domain_days: int) -> None:
        """Apply domain-level checks (IP, TLD, age) to a domain."""
        # IP-based
        score = gc.get("url_ip_score", 20)
        if score and total < max_total:
            try:
                ipaddress.ip_address(domain)
                factors.append((f"url_ip_{domain}", score))
                total += score
                log.debug("URL: IP-based domain %s (+%d)", domain, score)
            except ValueError:
                pass

        # Suspicious TLD
        score = gc.get("url_suspect_tld_score", 10)
        if score and total < max_total:
            for tld in suspect_tlds:
                if domain.endswith(tld):
                    factors.append((f"url_tld_{tld}", score))
                    total += score
                    log.debug("URL: suspect TLD %s (%s) (+%d)", domain, tld, score)
                    break

        # Domain age
        score = gc.get("url_new_domain_score", 25)
        if score and total < max_total:
            age = await self._get_domain_age(domain)
            if age is not None and age < new_domain_days:
                factors.append((f"url_new_domain_{domain}_{age}d", score))
                log.debug("URL: new domain %s %dd (+%d)", domain, age, score)

    async def _resolve_short_url(self, url: str) -> str | None:
        """Follow redirects to resolve a shortened URL. Returns final URL or None."""
        cached = _resolve_cache.get(url)
        if cached is not None:
            return cached if cached else None

        current = url
        try:
            for _ in range(_RESOLVE_MAX_REDIRECTS + 1):
                if not await self._is_safe_url(current):
                    log.debug("Blocked non-public redirect: %s", current)
                    _resolve_cache[url] = None
                    return None
                async with self.session.get(
                    current,
                    timeout=aiohttp.ClientTimeout(total=_RESOLVE_TIMEOUT),
                    allow_redirects=False,
                ) as resp:
                    if resp.status not in (301, 302, 303, 307, 308):
                        break
                    location = resp.headers.get("Location")
                    if not location:
                        break
                    current = urljoin(current, location)
            _resolve_cache[url] = current if current != url else None
            return _resolve_cache[url]
        except Exception:
            log.debug("URL resolve failed for %s", url)
            _resolve_cache[url] = None
            return None

    async def _get_domain_age(self, domain: str) -> int | None:
        """Return domain age in days, from cache or whois. Returns None on failure."""
        now = time.time()
        cached = _domain_age_cache.get(domain)
        if cached and now - cached[1] < _DOMAIN_CACHE_TTL:
            return cached[0]

        try:
            import whois
            w = await self.bot.loop.run_in_executor(None, lambda: whois.query(domain, timeout=30))
            if w and w.creation_date:
                creation = w.creation_date
                if isinstance(creation, list):
                    creation = creation[0]
                if isinstance(creation, dt.datetime):
                    if creation.tzinfo is None:
                        creation = creation.replace(tzinfo=dt.timezone.utc)
                    age = (discord.utils.utcnow() - creation).days
                    _domain_age_cache[domain] = (age, now)
                    return age
        except Exception:
            _domain_age_cache[domain] = (None, now)
            log.debug("whois lookup failed for %s", domain)
        return None

    # ── Context and profile signals ──────────────────────────────────

    def scan_status(self, text: str, gc: GuildConfig) -> list[tuple[str, int]]:
        """Scan a custom status without running full message analysis."""
        if not text.strip():
            return []
        normalized = normalize_text(text).lower()
        factors: dict[str, int] = {}
        keyword_score = int(gc.get("status_keyword_score", 10))
        if keyword_score:
            compiled = getattr(gc, "get_compiled_keywords", lambda: [])()
            if any(normalize_text(word).lower() in normalized for word, _, _ in compiled):
                factors["status_keyword"] = keyword_score

        url_score = int(gc.get("status_url_score", 10))
        invite_score = int(gc.get("status_invite_score", 10))
        lookalike_score = int(gc.get("status_lookalike_score", 15))
        for url in _URL_RE.findall(text)[:3]:
            if _INVITE_RE.match(url):
                if invite_score:
                    factors["status_invite"] = invite_score
                continue
            if url_score:
                factors["status_url"] = url_score
            if lookalike_score and any(
                name.startswith(("url_lookalike", "url_mixed_script", "url_punycode", "url_userinfo"))
                for name, _ in domain_signals(url, gc)
            ):
                factors["status_lookalike_url"] = lookalike_score
        return list(factors.items())

    def _compute_context_signals(self, message: discord.Message, gc: GuildConfig) -> list[tuple[str, int]]:
        signals: list[tuple[str, int]] = []
        webhook_id = getattr(message, "webhook_id", None)
        if webhook_id:
            trusted = {int(value) for value in (gc.get("trusted_webhook_ids", []) or [])}
            score = int(gc.get("webhook_score", 10))
            if score and int(webhook_id) not in trusted:
                signals.append(("webhook_message", score))

        if getattr(message, "mention_everyone", False):
            score = int(gc.get("everyone_mention_score", 10))
            if score:
                signals.append(("everyone_mention", score))

        staff_roles = {int(value) for value in (gc.get("staff_role_ids", []) or [])}
        staff_score = int(gc.get("staff_mention_score", 10))
        if staff_roles and staff_score:
            role_ids = {role.id for role in getattr(message, "role_mentions", [])}
            member_ids = {
                member.id
                for member in getattr(message, "mentions", [])
                if member.id == getattr(getattr(message, "guild", None), "owner_id", None)
                or any(role.id in staff_roles for role in getattr(member, "roles", []))
            }
            if role_ids & staff_roles or member_ids:
                signals.append(("staff_mention", staff_score))
        return signals

    # ── User signals ──────────────────────────────────────────────────

    def _compute_user_signals(
        self,
        message: discord.Message,
        gc: GuildConfig,
        has_urls: bool,
        *,
        event: str = "create",
    ) -> list[tuple[str, int]]:
        """Compute behavioural signals about the user/message for bonus score."""
        signals: list[tuple[str, int]] = []
        now = discord.utils.utcnow()
        gid = message.guild.id if message.guild else 0
        cid = message.channel.id if message.channel else 0
        uid = message.author.id
        first_seen = uid not in _seen_users
        if first_seen:
            _seen_users.add(uid)

        created_at = getattr(message.author, "created_at", None)
        account_age_days = (now - created_at).days if created_at else None

        if event == "create":
            message_ts = getattr(message, "created_at", None)
            typing_started = consume_typing(gid, cid, uid)
            signals.extend(
                typing_signals(
                    gc,
                    typing_started=typing_started.timestamp() if hasattr(typing_started, "timestamp") else typing_started,
                    message_ts=message_ts.timestamp() if hasattr(message_ts, "timestamp") else message_ts,
                    has_url=has_urls or bool(urls_in_text(message.content)),
                    account_age_days=account_age_days,
                )
            )
            signals.extend(status_signals(gid, uid, gc))
            signals.extend(graph_signals(gid, uid, gc))

        # Account age
        min_days = gc.get("signal_account_age_days", 30)
        score = gc.get("signal_account_age_score", 15)
        if score and min_days:
            age = (now - message.author.created_at).days
            if age < min_days:
                signals.append((f"account_age_{age}d", score))
                log.debug("Signal: account age %dd < %dd (+%d) uid=%d", age, min_days, score, uid)

        # Server join age
        min_days = gc.get("signal_join_age_days", 7)
        score = gc.get("signal_join_age_score", 15)
        if score and min_days and message.author.joined_at:
            age = (now - message.author.joined_at).days
            if age < min_days:
                signals.append((f"join_age_{age}d", score))
                log.debug("Signal: join age %dd < %dd (+%d) uid=%d", age, min_days, score, uid)

        # First interaction and first message shortly after joining.
        score = gc.get("signal_first_interaction_score", 10)
        if score and first_seen:
            signals.append(("first_interaction", score))
            log.debug("Signal: first interaction (+%d) uid=%d", score, uid)

        if event == "create" and first_seen and message.author.joined_at:
            seconds = gc.get("signal_first_message_seconds", 60)
            score = gc.get("signal_first_message_score", 8)
            if score and seconds and (now - message.author.joined_at).total_seconds() <= seconds:
                signals.append(("first_message_fast", score))
                log.debug("Signal: first message within %ds (+%d) uid=%d", seconds, score, uid)

        # Image/URL-only (no author text)
        score = gc.get("signal_image_only_score", 10)
        if score and has_urls and not message.content.strip():
            signals.append(("image_only", score))
            log.debug("Signal: image only (+%d) uid=%d", score, uid)

        # Default avatar
        score = gc.get("signal_no_avatar_score", 5)
        if score and message.author.avatar is None:
            signals.append(("no_avatar", score))
            log.debug("Signal: no avatar (+%d) uid=%d", score, uid)

        if event == "edit_added_url":
            score = gc.get("signal_edit_link_score", 20)
            if score:
                signals.append(("edit_added_url", score))
                log.debug("Signal: edit added URL (+%d) uid=%d", score, uid)

        if event == "create":
            ts = time.time()
            # Message burst from one author.
            burst_key = (gid, uid)
            burst_window = gc.get("signal_burst_window", 10)
            burst_count = gc.get("signal_burst_count", 5)
            burst_score = gc.get("signal_burst_score", 12)
            if burst_window and burst_count and burst_score:
                entries = [t for t in _BURSTS.get(burst_key, []) if ts - t <= burst_window]
                entries.append(ts)
                _BURSTS[burst_key] = entries[-100:]
                while len(_BURSTS) > _BEHAVIOUR_MAX:
                    _BURSTS.pop(next(iter(_BURSTS)))
                if len(entries) >= burst_count:
                    signals.append((f"burst_{len(entries)}msg", burst_score))
                    log.debug("Signal: burst %d messages (+%d) uid=%d", len(entries), burst_score, uid)

            # Per-channel rate compared with a slow EWMA baseline.
            channel_key = (gid, cid)
            channel_window = gc.get("signal_channel_burst_window", 60)
            min_count = gc.get("signal_channel_burst_min_count", 8)
            multiplier = float(gc.get("signal_channel_burst_multiplier", 3.0))
            channel_score = gc.get("signal_channel_burst_score", 10)
            if channel_window and min_count and channel_score:
                entries = [t for t in _CHANNEL_TIMES.get(channel_key, []) if ts - t <= channel_window]
                entries.append(ts)
                _CHANNEL_TIMES[channel_key] = entries[-500:]
                current = len(entries)
                baseline, samples = _CHANNEL_BASELINES.get(channel_key, (0.0, 0))
                if (
                    samples >= 20
                    and current >= min_count
                    and current >= baseline * multiplier
                    and ts - _CHANNEL_LAST_SIGNAL.get(channel_key, 0) >= channel_window
                ):
                    signals.append((f"channel_burst_{current}msg", channel_score))
                    _CHANNEL_LAST_SIGNAL[channel_key] = ts
                    log.debug("Signal: channel burst %d messages (+%d) channel=%d", current, channel_score, cid)
                _CHANNEL_BASELINES[channel_key] = (baseline * 0.98 + current * 0.02, samples + 1)

            # Join burst, only for members who joined recently.
            if message.author.joined_at and (now - message.author.joined_at).total_seconds() <= 600:
                join_window = gc.get("signal_join_burst_window", 60)
                threshold = gc.get("signal_join_burst_threshold", 5)
                join_score = gc.get("signal_join_burst_score", 12)
                if join_window and threshold and join_score:
                    joins = [t for t in _JOINS.get(gid, []) if ts - t <= join_window]
                    if len(joins) >= threshold:
                        signals.append((f"join_burst_{len(joins)}", join_score))
                        log.debug("Signal: join burst %d (+%d) guild=%d", len(joins), join_score, gid)

            # Same template in another guild, ignoring the URL payload.
            text = message.content.strip()
            min_length = gc.get("signal_template_reuse_min_length", 40)
            template_score = gc.get("signal_template_reuse_score", 25)
            template_window = gc.get("signal_template_reuse_window", 86400)
            if (has_urls or urls_in_text(text)) and template_score and len(text) >= min_length:
                template_key = _template_hash(text)
                entries = [
                    (other_gid, other_uid, seen_at)
                    for other_gid, other_uid, seen_at in _TEMPLATES.get(template_key, [])
                    if ts - seen_at <= template_window
                ]
                other_guilds = {other_gid for other_gid, _, _ in entries if other_gid != gid}
                if other_guilds:
                    signals.append((f"template_reuse_{len(other_guilds)}g", template_score))
                    log.debug("Signal: template reuse in %d other guild(s) (+%d)", len(other_guilds), template_score)
                entries.append((gid, uid, ts))
                _TEMPLATES[template_key] = entries[-20:]
                while len(_TEMPLATES) > _TEMPLATE_MAX:
                    _TEMPLATES.pop(next(iter(_TEMPLATES)))

            # Deleted then reposted quickly.
            repost_key = (gid, uid, _content_hash(text)) if text else None
            repost_window = gc.get("signal_delete_repost_window", 300)
            repost_score = gc.get("signal_delete_repost_score", 15)
            if repost_key and repost_score and repost_window:
                deleted_at = _DELETED_REPOSTS.pop(repost_key, None)
                if deleted_at and ts - deleted_at <= repost_window:
                    signals.append(("delete_repost", repost_score))
                    log.debug("Signal: deleted then reposted (+%d) uid=%d", repost_score, uid)

        # Cross-posting detection
        score_pp = gc.get("signal_crosspost_score", 20)
        window = gc.get("signal_crosspost_window", 300)
        min_ch = gc.get("signal_crosspost_min_channels", 2)
        if score_pp and window and message.content.strip():
            h = _content_hash(message.content)
            key = f"{gid}:{uid}:{h}"
            ts = time.time()
            entries = _crosspost.setdefault(key, [])
            entries[:] = [(entry_cid, seen_at) for entry_cid, seen_at in entries if ts - seen_at < window]
            entries.append((cid, ts))
            unique = len({entry_cid for entry_cid, _ in entries})
            if unique >= min_ch:
                signals.append((f"crosspost_{unique}ch", score_pp))
                log.debug("Signal: crosspost %d channels (+%d) uid=%d", unique, score_pp, uid)

        return signals

    # ── AI multimodal ─────────────────────────────────────────────────

    async def _ai_check(self, text: str, gc: GuildConfig) -> int | None:
        """Optional AI second opinion via litellm routing. Returns bonus score or None."""
        if not gc.get("ai_enabled", False):
            return None
        model_name = gc.get("ai_model", "gpt-4o-mini")
        bonus = gc.get("ai_score_bonus", 30)
        mc, pc, prompt = ai_config.resolve_model(model_name)
        if not mc or not pc:
            log.debug("AI: model '%s' or its provider not found in config", model_name)
            return None

        api_key = os.environ.get(pc.env_key)
        if not api_key:
            log.debug("AI: env var '%s' not set for provider '%s'", pc.env_key, mc.provider)
            return None

        try:
            import litellm
            litellm_model = f"{mc.provider}/{mc.model}"

            if mc.endpoint_type == "moderations":
                kwargs = dict(model=mc.model, input=text[:2000], api_key=api_key)
                if mc.provider != "anthropic":
                    kwargs["api_base"] = pc.endpoint
                resp = await litellm.amoderation(**kwargs)
                if resp.results and resp.results[0].flagged:
                    log.info("AI flagged scam (moderation)")
                    return bonus
                return None

            kwargs = dict(model=litellm_model, api_key=api_key, temperature=0, max_tokens=100)
            if mc.provider != "anthropic":
                kwargs["api_base"] = pc.endpoint
            if mc.endpoint_type == "messages":
                kwargs["messages"] = [{"role": "user", "content": text[:2000]}]
                if prompt:
                    kwargs["system"] = prompt
            else:
                kwargs["messages"] = [{"role": "system", "content": prompt}, {"role": "user", "content": text[:2000]}]

            resp = await litellm.acompletion(**kwargs)
            raw = resp.choices[0].message.content
            if not raw:
                return None
            m = _JSON_RE.search(raw)
            if m:
                raw = m.group(0)
            parsed = json.loads(raw)
            if parsed.get("scam"):
                log.info("AI flagged scam: %s", parsed.get("reason", ""))
                return bonus
        except Exception:
            log.debug("AI check failed", exc_info=True)
        return None

    # ── Main analysis ────────────────────────────────────────────────

    async def analyze_message(self, message: discord.Message, gc: GuildConfig, *, event: str = "create") -> dict:
        """Score message against guild keywords + OCR + banned image check."""
        result = {
            "is_scam": False,
            "score": 0,
            "reason": "",
            "details": "",
            "ocr_text": "",
            "qr_text": "",
            "images": [],
            "factors": [],
            "signal_breakdown": {},
            "image_flag": None,
        }
        factors: list[tuple[str, int]] = []
        details: list[str] = []

        all_text = (message.content.strip() + "\n") if message.content.strip() else ""
        urls = await self._get_image_urls(message, gc)
        max_size = gc.get("image_max_size", 5242880)
        dl_timeout = gc.get("image_download_timeout", 30)
        ocr_max = gc.get("max_ocr_length", 10000)
        qr_texts: list[str] = []

        log.debug("analyze msg=%d guild=%d text_len=%d images=%d", message.id, message.guild.id if message.guild else 0, len(all_text.strip()), len(urls))

        if urls:
            download_sem = asyncio.Semaphore(10)

            async def _dl(url: str) -> tuple[str, bytes | None]:
                async with download_sem:
                    return url, await self._download(url, max_size, dl_timeout)

            downloaded = await asyncio.gather(*[_dl(u) for u in urls])
            # OCR in parallel
            ocr_tasks = [self._ocr_bytes(d, ocr_max) for _, d in downloaded if d is not None]
            ocr_results = await asyncio.gather(*ocr_tasks) if ocr_tasks else []
            for text in ocr_results:
                if text:
                    result["ocr_text"] += text + "\n"
                    all_text += text + "\n"

            if gc.get("qr_enabled", True):
                qr_tasks = [
                    self.bot.loop.run_in_executor(None, self._decode_qr, d)
                    for _, d in downloaded if d is not None
                ]
                qr_results = await asyncio.gather(*qr_tasks) if qr_tasks else []
                for texts in qr_results:
                    for text in texts:
                        if text:
                            qr_texts.append(text)
                            all_text += text + "\n"
                if qr_texts:
                    result["qr_text"] = "\n".join(qr_texts)

            # Banned image check in parallel
            banned_tasks = [self.check_banned_image(d, gc) for _, d in downloaded if d is not None]
            banned_results = [m for m in await asyncio.gather(*banned_tasks) if m]
            if banned_results:
                match = banned_results[0]
                result["image_flag"] = {"banned": match}
                banned_score = int(gc.get("banned_images_score", 50))
                factors.append(("banned_image", banned_score))
                details.append(f"banned_image ({match['matched']}, {match['similarity']}%) (+{banned_score})")
                log.warning("Banned image msg=%d matched=%s sim=%s", message.id, match["matched"], match["similarity"])

        attachment_factors = await self._check_attachments(message, gc)
        all_text = all_text.strip()
        if not all_text and not attachment_factors and not factors:
            return result

        factors.extend(attachment_factors)
        details.extend(f"{n} (+{s})" for n, s in attachment_factors)

        # Keyword matching (case-insensitive substring, de-obfuscated)
        normalized_text = normalize_text(all_text)
        all_lower = normalized_text.lower()
        leet_lower = all_lower.translate(_LEET)
        matched = 0

        compiled = gc.get_compiled_keywords()
        for word, weight, desc in compiled:
            needle = normalize_text(word).lower()
            if needle in all_lower or needle in leet_lower:
                factors.append((word.replace(" ", "_"), weight))
                details.append(f"{word} ({weight})")
                matched += 1
                log.debug("Keyword hit msg=%d: '%s' (w=%d)", message.id, word, weight)

        log.debug("Keyword matches for msg=%d: %d/%d", message.id, matched, len(compiled))

        if qr_texts:
            qr_score = int(gc.get("qr_score", 5))
            if qr_score:
                factors.append(("qr_code", qr_score))
                details.append(f"qr_code (+{qr_score})")

        if not message.content.strip() and result["ocr_text"] and factors:
            bonus = gc.get("no_text_bonus", 10)
            factors.append(("no_text", bonus))
            details.append(f"no_text (+{bonus})")

        # User behavioural signals. Webhook authors are not guild members.
        user_signals = (
            []
            if getattr(message, "webhook_id", None)
            else self._compute_user_signals(message, gc, bool(urls), event=event)
        )
        for name, s in user_signals:
            factors.append((name, s))
            details.append(f"{name} (+{s})")

        context_signals = self._compute_context_signals(message, gc)
        for name, s in context_signals:
            factors.append((name, s))
            details.append(f"{name} (+{s})")

        # Historical reputation from prior confirmed/false-positive cases.
        guild_id = message.guild.id if message.guild else 0
        message_ts = getattr(message, "created_at", None)
        before = message_ts.timestamp() if hasattr(message_ts, "timestamp") else None
        rep_factors, trust_discount = reputation_signals(gc, guild_id, message.author.id, before=before)
        for name, s in rep_factors:
            factors.append((name, s))
            details.append(f"{name} (+{s})")

        # URL reputation checks (message text + decoded QR payloads)
        url_factors = await self._check_urls(message, gc, "\n".join(qr_texts))
        for name, s in url_factors:
            factors.append((name, s))
            details.append(f"{name} (+{s})")

        # AI second opinion (optional)
        if all_text:
            ai_bonus = await self._ai_check(normalized_text, gc)
            if ai_bonus:
                factors.append(("ai_verdict", ai_bonus))
                details.append(f"ai_verdict (+{ai_bonus})")

        breakdown = score_factors(factors, gc)
        total = max(0, breakdown.total - trust_discount)
        result["score"] = total
        result["signal_breakdown"] = breakdown.as_dict()
        result["signal_breakdown"]["adjustments"] = (
            [{"name": "reputation_trusted", "points": -trust_discount}] if trust_discount else []
        )
        result["signal_breakdown"]["final_total"] = total
        result["factors"].extend(f"{n} (+{p})" for n, p in factors)
        if trust_discount:
            result["factors"].append(f"reputation_trusted (-{trust_discount})")
            details.append(f"reputation_trusted (-{trust_discount})")
        result["factors"].extend(breakdown.summary_lines())
        details.extend(breakdown.summary_lines())

        score_alert = gc.get("score_alert", 50)
        score_warn = gc.get("score_warn", 30)

        if total >= score_alert:
            result["is_scam"] = True
            result["reason"] = f"Score {total}\n" + "\n".join(details)
            result["details"] = "\n".join(details)
            log.info("SCAM msg=%d score=%d/%d keywords=%d", message.id, total, score_alert, matched)
        elif total >= score_warn:
            result["reason"] = f"Score {total} (warning)"
            result["details"] = "\n".join(details)
        else:
            result["reason"] = f"Score {total}"

        return result
