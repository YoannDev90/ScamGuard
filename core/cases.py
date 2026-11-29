"""SQLite case records and temporary moderation actions."""

from __future__ import annotations

import logging
import sqlite3
import time
from pathlib import Path

log = logging.getLogger("core.cases")

AUDIT_MAX_ROWS = 500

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
CREATE INDEX IF NOT EXISTS idx_cases_user ON cases (guild_id, user_id, status, created_at);
CREATE TABLE IF NOT EXISTS temp_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_temp_expiry ON temp_actions (expires_at);
CREATE TABLE IF NOT EXISTS quarantine_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    quarantine_role_id INTEGER,
    role_ids TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quarantine_user ON quarantine_snapshots (guild_id, user_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_guild ON audit_log (guild_id, id DESC);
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


def get_user_case_stats(guild_id: int, user_id: int, before: float | None = None) -> dict[str, int]:
    """Return prior case counts used by the reputation signal."""
    query = "SELECT status, COUNT(*) AS count FROM cases WHERE guild_id = ? AND user_id = ?"
    params: tuple = (guild_id, user_id)
    if before is not None:
        query += " AND created_at < ?"
        params += (before,)
    query += " AND status IN ('confirmed', 'false_positive') GROUP BY status"
    rows = _run(query, params, fetch="all")
    stats = {"confirmed": 0, "false_positive": 0}
    for row in rows:
        stats[row["status"]] = int(row["count"])
    return stats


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


def save_quarantine_snapshot(
    guild_id: int,
    user_id: int,
    quarantine_role_id: int | None,
    role_ids: list[int],
) -> None:
    """Remember the member's roles so a false positive can undo the quarantine."""
    _run("DELETE FROM quarantine_snapshots WHERE guild_id = ? AND user_id = ?", (guild_id, user_id))
    _run(
        "INSERT INTO quarantine_snapshots (guild_id, user_id, quarantine_role_id, role_ids, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (guild_id, user_id, quarantine_role_id, ",".join(str(r) for r in role_ids), time.time()),
    )


def get_quarantine_snapshot(guild_id: int, user_id: int) -> dict | None:
    row = _run(
        "SELECT * FROM quarantine_snapshots WHERE guild_id = ? AND user_id = ? ORDER BY id DESC LIMIT 1",
        (guild_id, user_id),
        fetch="one",
    )
    if not row:
        return None
    snapshot = dict(row)
    snapshot["role_ids"] = [int(r) for r in snapshot["role_ids"].split(",") if r]
    return snapshot


def delete_quarantine_snapshot(guild_id: int, user_id: int) -> None:
    _run("DELETE FROM quarantine_snapshots WHERE guild_id = ? AND user_id = ?", (guild_id, user_id))


def add_audit(guild_id: int, actor: str, action: str, details: str = "", keep: int = AUDIT_MAX_ROWS) -> int:
    audit_id = int(_run(
        "INSERT INTO audit_log (guild_id, actor, action, details, created_at) VALUES (?, ?, ?, ?, ?)",
        (guild_id, actor, action, details, time.time()),
    ))
    _run(
        "DELETE FROM audit_log WHERE guild_id = ? AND id NOT IN "
        "(SELECT id FROM audit_log WHERE guild_id = ? ORDER BY id DESC LIMIT ?)",
        (guild_id, guild_id, keep),
    )
    return audit_id


def list_audit(guild_id: int, limit: int = 50) -> list[dict]:
    rows = _run(
        "SELECT * FROM audit_log WHERE guild_id = ? ORDER BY id DESC LIMIT ?",
        (guild_id, limit),
        fetch="all",
    )
    return [dict(r) for r in rows]
