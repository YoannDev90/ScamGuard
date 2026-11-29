"""In-memory presence, typing and custom-status signals."""

from __future__ import annotations

import time

_TYPING: dict[tuple[int, int, int], float] = {}
_STATUS_RISK: dict[tuple[int, int], tuple[tuple[tuple[str, int], ...], float]] = {}
_STATUS_LAST_SCAN: dict[tuple[int, int], float] = {}
_RUNTIME_MAX = 5000


def reset_runtime_state() -> None:
    _TYPING.clear()
    _STATUS_RISK.clear()
    _STATUS_LAST_SCAN.clear()


def status_scan_allowed(guild_id: int, user_id: int, gc, *, now: float | None = None) -> bool:
    key = (guild_id, user_id)
    current = time.time() if now is None else now
    cooldown = int(gc.get("status_scan_cooldown", 300))
    last = _STATUS_LAST_SCAN.get(key)
    if last is not None and current - last < cooldown:
        return False
    _STATUS_LAST_SCAN[key] = current
    while len(_STATUS_LAST_SCAN) > _RUNTIME_MAX:
        _STATUS_LAST_SCAN.pop(next(iter(_STATUS_LAST_SCAN)))
    return True


def record_typing(guild_id: int, channel_id: int, user_id: int, when: float) -> None:
    key = (guild_id, channel_id, user_id)
    if key not in _TYPING:
        _TYPING[key] = when
        while len(_TYPING) > _RUNTIME_MAX:
            _TYPING.pop(next(iter(_TYPING)))


def consume_typing(guild_id: int, channel_id: int, user_id: int) -> float | None:
    return _TYPING.pop((guild_id, channel_id, user_id), None)


def typing_signals(
    gc,
    *,
    typing_started: float | None,
    message_ts: float | None,
    has_url: bool,
    account_age_days: int | None,
) -> list[tuple[str, int]]:
    if not gc.get("signal_typing_enabled", False):
        return []
    signals: list[tuple[str, int]] = []
    if typing_started is None:
        score = int(gc.get("typing_absent_score", 3))
        if score and has_url and account_age_days is not None:
            if account_age_days <= int(gc.get("typing_new_account_days", 30)):
                signals.append(("typing_absent", score))
        return signals

    if message_ts is None:
        return signals
    delay = max(0.0, message_ts - typing_started)
    if delay <= float(gc.get("typing_fast_seconds", 1.5)):
        score = int(gc.get("typing_fast_score", 2))
        if score:
            signals.append(("typing_fast", score))
    elif delay >= float(gc.get("typing_stale_seconds", 120)):
        score = int(gc.get("typing_stale_score", 1))
        if score:
            signals.append(("typing_stale", score))
    return signals


def record_status_risk(
    guild_id: int,
    user_id: int,
    factors: list[tuple[str, int]],
    *,
    now: float | None = None,
) -> None:
    key = (guild_id, user_id)
    if not factors:
        _STATUS_RISK.pop(key, None)
        return
    _STATUS_RISK[key] = (tuple(factors), time.time() if now is None else now)
    while len(_STATUS_RISK) > _RUNTIME_MAX:
        _STATUS_RISK.pop(next(iter(_STATUS_RISK)))


def status_signals(guild_id: int, user_id: int, gc, *, now: float | None = None) -> list[tuple[str, int]]:
    entry = _STATUS_RISK.get((guild_id, user_id))
    if not entry:
        return []
    factors, seen_at = entry
    ttl = int(gc.get("status_scan_ttl", 3600))
    current = time.time() if now is None else now
    if current - seen_at > ttl:
        _STATUS_RISK.pop((guild_id, user_id), None)
        return []
    return list(factors)
