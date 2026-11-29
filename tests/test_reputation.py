from __future__ import annotations

import time

from core.cases import create_case, get_user_case_stats, set_status
from core.reputation import reputation_signals


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


def _gc(**values):
    defaults = dict(
        reputation_enabled=True,
        reputation_prior_scam_score=10,
        reputation_max_score=20,
        reputation_trust_discount=5,
        reputation_trust_max_discount=15,
        reputation_min_cases=1,
    )
    defaults.update(values)
    return ConfigStub(**defaults)


def _case(guild_id: int, user_id: int, status: str) -> int:
    case_id = create_case(guild_id, user_id, score=60, reason="test")
    set_status(case_id, status)
    return case_id


def test_case_stats_only_count_confirmed_and_false_positive() -> None:
    _case(10, 20, "confirmed")
    _case(10, 20, "false_positive")
    _case(10, 20, "open")

    assert get_user_case_stats(10, 20) == {"confirmed": 1, "false_positive": 1}


def test_reputation_adds_confirmed_cases_and_discounts_false_positives() -> None:
    _case(10, 20, "confirmed")
    _case(10, 20, "confirmed")
    _case(10, 20, "false_positive")

    factors, discount = reputation_signals(_gc(), 10, 20, before=time.time() + 1)

    assert factors == [("reputation_confirmed_2", 20)]
    assert discount == 5


def test_reputation_can_be_disabled() -> None:
    _case(10, 20, "confirmed")
    assert reputation_signals(_gc(reputation_enabled=False), 10, 20) == ([], 0)
