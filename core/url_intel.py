"""URL intelligence: redirect chains, punycode and homoglyph domains."""

from __future__ import annotations

import logging
import re
import time
import unicodedata
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

log = logging.getLogger("core.url_intel")

_INVISIBLE_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i",
    "ј": "j", "ԁ": "d", "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y",
})
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]+content\s*=\s*["\'][^"\']*url\s*=\s*([^"\'>\s]+)',
    re.I,
)
_JS_REDIRECT_RE = re.compile(
    r'(?:window\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']',
    re.I,
)
_REDIRECT_CODES = {301, 302, 303, 307, 308}
_REDIRECT_CACHE: dict[str, tuple[RedirectResult, float]] = {}
_REDIRECT_CACHE_TTL = 3600
_REDIRECT_CACHE_MAX = 1000


@dataclass(frozen=True)
class RedirectResult:
    chain: tuple[str, ...]
    final_url: str | None
    final_domain: str | None
    cross_domain: bool
    loop: bool
    meta_refresh: bool

    def as_dict(self) -> dict:
        return {
            "chain": list(self.chain),
            "final_url": self.final_url,
            "final_domain": self.final_domain,
            "cross_domain": self.cross_domain,
            "loop": self.loop,
            "meta_refresh": self.meta_refresh,
        }


def clear_url_intel_cache() -> None:
    _REDIRECT_CACHE.clear()


def domain_from_url(url: str) -> str | None:
    try:
        host = urlparse(url).hostname
    except ValueError:
        return None
    return normalize_domain(host) if host else None


def normalize_domain(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, UnicodeDecodeError):
                pass
        labels.append(label)
    return ".".join(labels)


def _script_of(char: str) -> str | None:
    try:
        return unicodedata.name(char).split()[0]
    except (ValueError, IndexError):
        return None


def domain_scripts(host: str) -> set[str]:
    scripts = set()
    for char in normalize_domain(host):
        if char.isalpha():
            script = _script_of(char)
            if script:
                scripts.add(script)
    return scripts


def skeleton(host: str) -> str:
    """Reduce a domain to a confusable-resistant skeleton for lookalike checks."""
    text = unicodedata.normalize("NFKC", normalize_domain(host)).casefold()
    text = _INVISIBLE_RE.sub("", text)
    text = text.translate(_CONFUSABLES).translate(_LEET)
    text = text.replace("rn", "m").replace("vv", "w")
    return "".join(ch for ch in text if ch.isalnum())


def _within_one_edit(left: str, right: str) -> bool:
    if abs(len(left) - len(right)) > 1:
        return False
    if len(left) > len(right):
        left, right = right, left
    i = j = edits = 0
    while i < len(left) and j < len(right):
        if left[i] == right[j]:
            i += 1
            j += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(left) == len(right):
            i += 1
            j += 1
        else:
            j += 1
    return edits + (len(right) - j) + (len(left) - i) <= 1


def _candidate_domains(gc) -> list[str]:
    trusted = list(gc.get("trusted_domains", []) or [])
    brands = list(gc.get("brand_domains", []) or [])
    return list(dict.fromkeys(trusted + brands))


def domain_signals(url: str, gc) -> list[tuple[str, int]]:
    """Return link-family factors for a URL's hostname."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return []
    raw_host = parsed.hostname
    if not raw_host:
        return []
    host = normalize_domain(raw_host)
    signals: list[tuple[str, int]] = []

    if "@" in parsed.netloc or parsed.username is not None:
        score = int(gc.get("url_userinfo_score", 20))
        if score:
            signals.append(("url_userinfo", score))

    if any(label.startswith("xn--") for label in raw_host.lower().split(".")):
        score = int(gc.get("url_punycode_score", 10))
        if score:
            signals.append(("url_punycode", score))

    scripts = domain_scripts(host)
    if len(scripts & {"LATIN", "CYRILLIC", "GREEK"}) > 1:
        score = int(gc.get("url_mixed_script_score", 15))
        if score:
            signals.append(("url_mixed_script", score))

    host_skeleton = skeleton(host)
    for candidate in _candidate_domains(gc):
        candidate = normalize_domain(candidate)
        if not candidate or candidate == host:
            continue
        candidate_skeleton = skeleton(candidate)
        if not candidate_skeleton:
            continue
        if host_skeleton == candidate_skeleton or _within_one_edit(host_skeleton, candidate_skeleton):
            score = int(gc.get("url_lookalike_score", 20))
            if score:
                signals.append((f"url_lookalike_{candidate.split('.')[0]}", score))
            break

    return signals


def redirect_signals(result: RedirectResult, gc) -> list[tuple[str, int]]:
    if not result.final_url:
        return []
    trusted = {normalize_domain(d) for d in (gc.get("trusted_domains", []) or [])}
    if result.final_domain and normalize_domain(result.final_domain) in trusted:
        return []
    signals: list[tuple[str, int]] = []
    if result.loop:
        score = int(gc.get("url_redirect_loop_score", 10))
        if score:
            signals.append(("url_redirect_loop", score))
    if result.meta_refresh:
        score = int(gc.get("url_redirect_meta_refresh_score", 15))
        if score:
            signals.append(("url_redirect_meta_refresh", score))
    if len(result.chain) >= 3:
        score = int(gc.get("url_redirect_chain_score", 5))
        if score:
            signals.append((f"url_redirect_chain_{len(result.chain) - 1}", score))
    if result.cross_domain:
        score = int(gc.get("url_redirect_cross_domain_score", 10))
        if score:
            signals.append(("url_redirect_cross_domain", score))
    final_domain = result.final_domain or ""
    try:
        import ipaddress
        ipaddress.ip_address(final_domain)
        score = int(gc.get("url_redirect_to_ip_score", 10))
        if score:
            signals.append(("url_redirect_to_ip", score))
    except ValueError:
        pass
    return signals


async def resolve_redirect_chain(
    session,
    url: str,
    is_safe_url,
    *,
    max_hops: int = 5,
    timeout: float = 3.0,
    inspect_html: bool = True,
) -> RedirectResult:
    """Follow HTTP redirects without executing JavaScript."""
    now = time.time()
    cached = _REDIRECT_CACHE.get(url)
    if cached is not None and now - cached[1] < _REDIRECT_CACHE_TTL:
        return cached[0]

    chain: list[str] = [url]
    current = url
    final_url: str | None = None
    cross_domain = False
    loop = False
    meta_refresh = False
    initial_domain = domain_from_url(url)

    try:
        for _ in range(max_hops + 1):
            if current in chain[:-1]:
                loop = True
                break
            if not await is_safe_url(current):
                break
            async with session.get(
                current,
                timeout=_timeout(timeout),
                allow_redirects=False,
            ) as resp:
                if resp.status in _REDIRECT_CODES:
                    location = resp.headers.get("Location")
                    if not location:
                        final_url = current
                        break
                    nxt = urljoin(current, location)
                    if domain_from_url(nxt) != initial_domain:
                        cross_domain = True
                    chain.append(nxt)
                    current = nxt
                    continue

                final_url = current
                if inspect_html and resp.status == 200:
                    content_type = resp.headers.get("Content-Type", "")
                    if "text/html" in content_type.lower():
                        body = await _read_small_body(resp)
                        if _META_REFRESH_RE.search(body) or _JS_REDIRECT_RE.search(body):
                            meta_refresh = True
                break
    except Exception as exc:
        log.debug("Redirect resolution failed for %s: %s", url, exc)

    result = RedirectResult(
        chain=tuple(chain),
        final_url=final_url,
        final_domain=domain_from_url(final_url) if final_url else None,
        cross_domain=cross_domain,
        loop=loop,
        meta_refresh=meta_refresh,
    )
    _REDIRECT_CACHE[url] = (result, now)
    while len(_REDIRECT_CACHE) > _REDIRECT_CACHE_MAX:
        _REDIRECT_CACHE.pop(next(iter(_REDIRECT_CACHE)))
    return result


def _timeout(seconds: float):
    import aiohttp

    return aiohttp.ClientTimeout(total=seconds)


async def _read_small_body(resp) -> str:
    try:
        read = getattr(resp.content, "read", None)
        if read is not None:
            data = await read(65536)
        else:
            data = b""
        if isinstance(data, bytes):
            return data.decode("utf-8", errors="ignore")
        return str(data)
    except Exception:
        return ""
