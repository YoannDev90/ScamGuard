from __future__ import annotations

import time

from cogs._graph import graph_signals, record_graph_join, reset_graph_state
from core.cases import create_case, set_status


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


def _gc(**values):
    defaults = dict(
        account_cluster_enabled=True,
        account_cluster_window=600,
        account_cluster_threshold=3,
        account_cluster_score=10,
        account_cluster_max_age_days=7,
        invite_graph_enabled=True,
        invite_graph_window=600,
        invite_cluster_threshold=3,
        invite_cluster_score=10,
        inviter_flagged_score=15,
        reputation_enabled=True,
        reputation_min_cases=1,
    )
    defaults.update(values)
    return ConfigStub(**defaults)


def setup_function() -> None:
    reset_graph_state()


def test_account_cluster_of_new_accounts_is_detected() -> None:
    now = time.time()
    for user_id in (1, 2, 3):
        record_graph_join(10, user_id, created_at=now - 86400, timestamp=now)

    signals = dict(graph_signals(10, 1, _gc(), now=now + 1))

    assert signals["account_cluster_3"] == 10


def test_invite_cluster_and_flagged_inviter_are_detected() -> None:
    now = time.time()
    for user_id in (1, 2, 3):
        record_graph_join(10, user_id, created_at=now, inviter_id=99, timestamp=now)

    case_id = create_case(10, 99, score=80, reason="known scammer")
    set_status(case_id, "confirmed")

    signals = dict(graph_signals(10, 1, _gc(), now=now + 1))

    assert signals["invite_cluster_3"] == 10
    assert signals["inviter_flagged"] == 15


def test_invite_graph_can_be_disabled() -> None:
    now = time.time()
    for user_id in (1, 2, 3):
        record_graph_join(10, user_id, created_at=now, inviter_id=99, timestamp=now)

    signals = dict(graph_signals(10, 1, _gc(invite_graph_enabled=False), now=now + 1))

    assert "invite_cluster_3" not in signals
    assert "inviter_flagged" not in signals
