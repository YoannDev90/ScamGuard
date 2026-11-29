"""Historical reputation derived from prior moderation cases."""

from __future__ import annotations

from core.cases import get_user_case_stats


def reputation_signals(
    gc,
    guild_id: int,
    user_id: int,
    *,
    before: float | None = None,
) -> tuple[list[tuple[str, int]], int]:
    """Return reputation factors and a trust discount applied after family caps."""
    if not gc.get("reputation_enabled", True):
        return [], 0
    stats = get_user_case_stats(guild_id, user_id, before)
    confirmed = stats.get("confirmed", 0)
    false_positives = stats.get("false_positive", 0)
    factors: list[tuple[str, int]] = []
    min_cases = int(gc.get("reputation_min_cases", 1))
    if confirmed >= min_cases:
        per_case = int(gc.get("reputation_prior_scam_score", 10))
        maximum = int(gc.get("reputation_max_score", 20))
        score = min(maximum, confirmed * per_case)
        if score > 0:
            factors.append((f"reputation_confirmed_{confirmed}", score))
    discount = 0
    if false_positives:
        discount = min(
            int(gc.get("reputation_trust_max_discount", 15)),
            false_positives * int(gc.get("reputation_trust_discount", 5)),
        )
    return factors, discount
