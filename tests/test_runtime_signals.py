from __future__ import annotations

from cogs._runtime_signals import (
    consume_typing,
    record_status_risk,
    record_typing,
    reset_runtime_state,
    status_scan_allowed,
    status_signals,
    typing_signals,
)


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


def _gc(**values):
    defaults = dict(
        signal_typing_enabled=True,
        typing_absent_score=3,
        typing_fast_score=2,
        typing_stale_score=1,
        typing_fast_seconds=1.5,
        typing_stale_seconds=120,
        typing_new_account_days=30,
        status_scan_ttl=3600,
    )
    defaults.update(values)
    return ConfigStub(**defaults)


def setup_function() -> None:
    reset_runtime_state()


def test_typing_absent_only_for_url_and_new_account() -> None:
    assert dict(
        typing_signals(
            _gc(),
            typing_started=None,
            message_ts=100.0,
            has_url=True,
            account_age_days=2,
        )
    )["typing_absent"] == 3
    assert typing_signals(
        _gc(),
        typing_started=None,
        message_ts=100.0,
        has_url=True,
        account_age_days=90,
    ) == []
    assert typing_signals(
        _gc(),
        typing_started=None,
        message_ts=100.0,
        has_url=False,
        account_age_days=2,
    ) == []


def test_typing_fast_and_stale_delays() -> None:
    assert dict(
        typing_signals(
            _gc(),
            typing_started=10.0,
            message_ts=10.5,
            has_url=False,
            account_age_days=1,
        )
    )["typing_fast"] == 2
    assert dict(
        typing_signals(
            _gc(),
            typing_started=10.0,
            message_ts=200.0,
            has_url=False,
            account_age_days=1,
        )
    )["typing_stale"] == 1


def test_typing_cache_keeps_the_first_timestamp() -> None:
    record_typing(1, 2, 3, 10.0)
    record_typing(1, 2, 3, 20.0)
    assert consume_typing(1, 2, 3) == 10.0
    assert consume_typing(1, 2, 3) is None


def test_status_risk_is_cached_and_expires() -> None:
    record_status_risk(1, 2, [("status_url", 10)], now=100.0)
    assert status_signals(1, 2, _gc(), now=200.0) == [("status_url", 10)]
    assert status_signals(1, 2, _gc(), now=5000.0) == []


def test_status_scans_are_rate_limited() -> None:
    assert status_scan_allowed(1, 2, _gc(status_scan_cooldown=300), now=100.0) is True
    assert status_scan_allowed(1, 2, _gc(status_scan_cooldown=300), now=200.0) is False
    assert status_scan_allowed(1, 2, _gc(status_scan_cooldown=300), now=500.0) is True


def test_typing_can_be_disabled() -> None:
    assert typing_signals(
        _gc(signal_typing_enabled=False),
        typing_started=None,
        message_ts=100.0,
        has_url=True,
        account_age_days=1,
    ) == []
