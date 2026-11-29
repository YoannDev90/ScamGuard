from __future__ import annotations

import time

from core.cases import (
    add_audit,
    add_note,
    add_temp_action,
    create_case,
    delete_quarantine_snapshot,
    delete_temp_action,
    due_temp_actions,
    get_case,
    get_quarantine_snapshot,
    list_audit,
    list_cases,
    save_quarantine_snapshot,
    set_status,
)


def test_case_lifecycle() -> None:
    case_id = create_case(
        10,
        20,
        message_id=30,
        channel_id=40,
        score=85,
        reason="x" * 5000,
        actions=["delete", "ban"],
    )
    record = get_case(case_id)

    assert record is not None
    assert record["guild_id"] == 10
    assert record["user_id"] == 20
    assert record["score"] == 85
    assert record["status"] == "open"
    assert record["actions"] == "delete,ban"
    assert len(record["reason"]) == 4000

    assert set_status(case_id, "confirmed") is True
    assert get_case(case_id)["status"] == "confirmed"
    assert [c["id"] for c in list_cases(10, "confirmed")] == [case_id]
    assert list_cases(10, "open") == []

    assert add_note(case_id, 99, "looks legitimate") is True
    assert "<@99>: looks legitimate" in get_case(case_id)["notes"]


def test_unknown_case_operations_are_noops() -> None:
    assert get_case(999) is None
    assert set_status(999, "closed") is False
    assert add_note(999, 1, "nope") is False


def test_temp_actions_are_due_and_deletable() -> None:
    action_id = add_temp_action(10, 20, "ban", time.time() - 1)
    due = due_temp_actions(time.time())

    assert [row["id"] for row in due] == [action_id]
    delete_temp_action(action_id)
    assert due_temp_actions(time.time()) == []


def test_audit_log_rotates_per_guild() -> None:
    for index in range(5):
        add_audit(10, "alice", f"event-{index}", keep=3)
    add_audit(11, "bob", "other-guild", keep=3)

    rows = list_audit(10)
    assert [row["action"] for row in rows] == ["event-4", "event-3", "event-2"]
    assert [row["action"] for row in list_audit(11)] == ["other-guild"]


def test_quarantine_snapshot_is_replaced_and_deleted() -> None:
    save_quarantine_snapshot(10, 20, 99, [1, 2])
    snapshot = get_quarantine_snapshot(10, 20)

    assert snapshot is not None
    assert snapshot["quarantine_role_id"] == 99
    assert snapshot["role_ids"] == [1, 2]

    save_quarantine_snapshot(10, 20, 100, [3])
    assert get_quarantine_snapshot(10, 20)["role_ids"] == [3]

    delete_quarantine_snapshot(10, 20)
    assert get_quarantine_snapshot(10, 20) is None
