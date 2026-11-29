"""SQLite case records and temporary moderation actions."""

from __future__ import annotations

import logging
import sqlite3
import time
from pathlib import Path

log = logging.getLogger("core.cases")

DB_PATH = Path("data/cases.sqlite3")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    message_id INTEGER,
    channel_id INTEGER,
    score INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    actions TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    notes TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL
);
CREATE INDEX IF NOT EXISTS idx_cases_guild ON cases (guild_id, id DESC);
CREATE TABLE IF NOT EXISTS temp_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_temp_expiry ON temp_actions (expires_at);
"""


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def _run(query: str, params: tuple = (), *, fetch: str | None = None):
    conn = _connect()
    try:
        cur = conn.execute(query, params)
        conn.commit()
        if fetch == "one":
            return cur.fetchone()
        if fetch == "all":
            return cur.fetchall()
        return cur.lastrowid
    finally:
        conn.close()


def create_case(
    guild_id: int,
    user_id: int,
    *,
    message_id: int | None = None,
    channel_id: int | None = None,
    score: int = 0,
    reason: str = "",
    actions: list[str] | None = None,
    expires_at: float | None = None,
) -> int:
    now = time.time()
    return int(_run(
        "INSERT INTO cases (guild_id, user_id, message_id, channel_id, score, reason, actions, created_at, updated_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (guild_id, user_id, message_id, channel_id, score, reason[:4000], ",".join(actions or []), now, now, expires_at),
    ))


def get_case(case_id: int) -> dict | None:
    row = _run("SELECT * FROM cases WHERE id = ?", (case_id,), fetch="one")
    return dict(row) if row else None


def list_cases(guild_id: int, status: str | None = None, limit: int = 10) -> list[dict]:
    if status:
        rows = _run(
            "SELECT * FROM cases WHERE guild_id = ? AND status = ? ORDER BY id DESC LIMIT ?",
            (guild_id, status, limit),
            fetch="all",
        )
    else:
        rows = _run(
            "SELECT * FROM cases WHERE guild_id = ? ORDER BY id DESC LIMIT ?",
            (guild_id, limit),
            fetch="all",
        )
    return [dict(r) for r in rows]


def add_note(case_id: int, author_id: int, note: str) -> bool:
    case = get_case(case_id)
    if not case:
        return False
    line = f"[{time.strftime('%Y-%m-%d %H:%M')}] <@{author_id}>: {note.strip()}"
    notes = f"{case['notes']}\n{line}".strip()
    _run("UPDATE cases SET notes = ?, updated_at = ? WHERE id = ?", (notes, time.time(), case_id))
    return True


def set_status(case_id: int, status: str) -> bool:
    if get_case(case_id) is None:
        return False
    _run("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (status, time.time(), case_id))
    return True


def add_temp_action(guild_id: int, user_id: int, action: str, expires_at: float) -> int:
    return int(_run(
        "INSERT INTO temp_actions (guild_id, user_id, action, expires_at) VALUES (?, ?, ?, ?)",
        (guild_id, user_id, action, expires_at),
    ))


def due_temp_actions(now: float) -> list[dict]:
    rows = _run("SELECT * FROM temp_actions WHERE expires_at <= ? ORDER BY expires_at", (now,), fetch="all")
    return [dict(r) for r in rows]


def delete_temp_action(action_id: int) -> None:
    _run("DELETE FROM temp_actions WHERE id = ?", (action_id,))
