from __future__ import annotations

import pytest

import core.cases
import core.config
import core.stats


@pytest.fixture(autouse=True)
def isolated_runtime_data(tmp_path, monkeypatch):
    """Keep every test away from the real data/, logs/ and SQLite files."""
    monkeypatch.setattr(core.cases, "DB_PATH", tmp_path / "cases.sqlite3")
    monkeypatch.setattr(core.config, "DATA_DIR", tmp_path / "guilds")
    monkeypatch.setattr(core.stats, "STATS_DIR", tmp_path / "stats")
    core.config.clear_guild_config_cache()
    core.stats._stats_cache.clear()
    yield
    core.config.clear_guild_config_cache()
    core.stats._stats_cache.clear()
