"""In-memory invite and account-cluster graph signals."""

from __future__ import annotations

import time

from core.cases import get_user_case_stats

_JOIN_GRAPH: dict[tuple[int, int], tuple[float, float, int | None]] = {}
_INVITE_JOINS: dict[tuple[int, int], list[float]] = {}
_GRAPH_MAX = 5000


def reset_graph_state() -> None:
    _JOIN_GRAPH.clear()
    _INVITE_JOINS.clear()


def record_graph_join(
    guild_id: int,
    user_id: int,
    *,
    created_at: float | None = None,
    inviter_id: int | None = None,
    timestamp: float | None = None,
) -> None:
    now = time.time() if timestamp is None else timestamp
    _JOIN_GRAPH[(guild_id, user_id)] = (now, created_at or now, inviter_id)
    if inviter_id is not None:
        joins = [ts for ts in _INVITE_JOINS.get((guild_id, inviter_id), []) if now - ts <= 3600]
        joins.append(now)
        _INVITE_JOINS[(guild_id, inviter_id)] = joins[-100:]
        while len(_INVITE_JOINS) > _GRAPH_MAX:
            _INVITE_JOINS.pop(next(iter(_INVITE_JOINS)))
    while len(_JOIN_GRAPH) > _GRAPH_MAX:
        _JOIN_GRAPH.pop(next(iter(_JOIN_GRAPH)))


def graph_signals(guild_id: int, user_id: int, gc, *, now: float | None = None) -> list[tuple[str, int]]:
    current = time.time() if now is None else now
    entry = _JOIN_GRAPH.get((guild_id, user_id))
    if not entry:
        return []
    _, _created_at, inviter_id = entry
    signals: list[tuple[str, int]] = []

    if gc.get("account_cluster_enabled", True):
        window = int(gc.get("account_cluster_window", 600))
        threshold = int(gc.get("account_cluster_threshold", 3))
        max_age = int(gc.get("account_cluster_max_age_days", 7)) * 86400
        recent = [
            1
            for (gid, _uid), (joined_at, other_created, _inviter) in _JOIN_GRAPH.items()
            if gid == guild_id
            and current - joined_at <= window
            and current - other_created <= max_age
        ]
        if threshold and len(recent) >= threshold:
            score = int(gc.get("account_cluster_score", 10))
            if score:
                signals.append((f"account_cluster_{len(recent)}", score))

    if inviter_id is not None and gc.get("invite_graph_enabled", False):
        window = int(gc.get("invite_graph_window", 600))
        threshold = int(gc.get("invite_cluster_threshold", 3))
        joins = [ts for ts in _INVITE_JOINS.get((guild_id, inviter_id), []) if current - ts <= window]
        if threshold and len(joins) >= threshold:
            score = int(gc.get("invite_cluster_score", 10))
            if score:
                signals.append((f"invite_cluster_{len(joins)}", score))

        if gc.get("reputation_enabled", True):
            stats = get_user_case_stats(guild_id, inviter_id, current)
            if stats.get("confirmed", 0) >= int(gc.get("reputation_min_cases", 1)):
                score = int(gc.get("inviter_flagged_score", 15))
                if score:
                    signals.append(("inviter_flagged", score))

    return signals
