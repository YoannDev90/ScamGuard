from __future__ import annotations

import cogs._actions as actions
import cogs.monitor as monitor_module
from cogs._feedback import FeedbackView
from cogs.monitor import Monitor
from core.cases import get_quarantine_snapshot, save_quarantine_snapshot


class RoleStub:
    def __init__(self, role_id: int, managed: bool = False) -> None:
        self.id = role_id
        self.managed = managed
        self.name = f"role-{role_id}"

    def is_default(self) -> bool:
        return self.id == 1

    def __eq__(self, other) -> bool:
        return isinstance(other, RoleStub) and self.id == other.id

    def __hash__(self) -> int:
        return hash(self.id)

    def __gt__(self, other) -> bool:
        return self.id > other.id

    def __lt__(self, other) -> bool:
        return self.id < other.id


class MemberStub:
    def __init__(self, member_id: int = 20, roles: list[RoleStub] | None = None, fail_edit: bool = False) -> None:
        self.id = member_id
        self.mention = f"<@{member_id}>"
        self.roles = roles or []
        self.fail_edit = fail_edit
        self.edited_roles: list[RoleStub] | None = None
        self.removed_roles: list[RoleStub] = []

    async def edit(self, roles=None, reason=None) -> None:
        if self.fail_edit:
            raise RuntimeError("edit failed")
        self.edited_roles = roles

    async def remove_roles(self, role, reason=None) -> None:
        self.removed_roles.append(role)


class GuildStub:
    def __init__(self, member: MemberStub) -> None:
        self.id = 10
        self.name = "Test Guild"
        self.owner_id = 1
        self.default_role = RoleStub(1)
        self.me = type("Me", (), {"top_role": RoleStub(100)})()
        self._roles = {1: self.default_role, 11: RoleStub(11), 12: RoleStub(12), 13: RoleStub(13), 99: RoleStub(99)}
        self.member = member

    def get_role(self, role_id):
        return self._roles.get(role_id)

    def get_member(self, _user_id):
        return self.member

    async def fetch_member(self, _user_id):
        return self.member


class ChannelStub:
    mention = "#general"


class MessageStub:
    id = 30
    content = "free crypto"

    def __init__(self, author: MemberStub) -> None:
        self.author = author
        self.channel = ChannelStub()
        self.guild = GuildStub(author)
        self.deleted = False

    async def delete(self) -> None:
        self.deleted = True


class GuildConfigStub:
    def __init__(self) -> None:
        self.values = {
            "ui_language": "en",
            "quarantine_role_id": 99,
            "embed_colors": {},
            "embed_dark_red_threshold": 70,
            "score_alert": 50,
        }

    def get(self, key, default=None):
        return self.values.get(key, default)

    def get_actions(self, _trigger):
        return [{"type": "quarantine"}]


async def test_tempban_sweep_keeps_rows_when_guild_is_unavailable(monkeypatch) -> None:
    deleted: list[int] = []
    monkeypatch.setattr(
        monitor_module,
        "due_temp_actions",
        lambda _now: [{"id": 7, "guild_id": 10, "user_id": 20, "action": "ban"}],
    )
    monkeypatch.setattr(monitor_module, "delete_temp_action", deleted.append)

    monitor = Monitor.__new__(Monitor)
    monitor.bot = type("Bot", (), {"get_guild": lambda _self, _gid: None})()

    await Monitor._temp_sweep.coro(monitor)
    assert deleted == []


async def test_tempban_sweep_unbans_when_guild_is_available(monkeypatch) -> None:
    deleted: list[int] = []
    unbanned: list[int] = []

    class Guild:
        id = 10

        async def unban(self, user, reason=None):
            unbanned.append(user.id)

    monkeypatch.setattr(
        monitor_module,
        "due_temp_actions",
        lambda _now: [{"id": 7, "guild_id": 10, "user_id": 20, "action": "ban"}],
    )
    monkeypatch.setattr(monitor_module, "delete_temp_action", deleted.append)

    monitor = Monitor.__new__(Monitor)
    monitor.bot = type("Bot", (), {"get_guild": lambda _self, _gid: Guild()})()

    await Monitor._temp_sweep.coro(monitor)
    assert unbanned == [20]
    assert deleted == [7]


async def test_false_positive_restores_snapshot_roles() -> None:
    roles = {1: RoleStub(1), 11: RoleStub(11), 12: RoleStub(12), 13: RoleStub(13), 99: RoleStub(99)}
    member = MemberStub(roles=[roles[1], roles[99], roles[12], roles[13]])
    guild = GuildStub(member)
    save_quarantine_snapshot(guild.id, member.id, 99, [11, 12])

    class Embed:
        footer = type("Footer", (), {"text": "ID: 30 | user:20 | actions:quarantine | case:1"})()

    interaction = type(
        "Interaction",
        (),
        {"guild": guild, "message": type("Message", (), {"embeds": [Embed()]})()},
    )()

    await FeedbackView()._undo(interaction, None)

    assert sorted(role.id for role in member.edited_roles) == [11, 12, 13]
    assert get_quarantine_snapshot(guild.id, member.id) is None


async def test_false_positive_without_snapshot_removes_quarantine_role() -> None:
    roles = {1: RoleStub(1), 99: RoleStub(99)}
    member = MemberStub(roles=[roles[1], roles[99]])
    guild = GuildStub(member)

    class Embed:
        footer = type("Footer", (), {"text": "ID: 30 | user:20 | actions:quarantine | case:1"})()

    interaction = type(
        "Interaction",
        (),
        {"guild": guild, "message": type("Message", (), {"embeds": [Embed()]})()},
    )()

    await FeedbackView()._undo(interaction, GuildConfigStub())
    assert [role.id for role in member.removed_roles] == [99]


async def test_quarantine_action_saves_snapshot(monkeypatch) -> None:
    roles = {1: RoleStub(1), 11: RoleStub(11), 12: RoleStub(12), 99: RoleStub(99)}
    member = MemberStub(roles=[roles[1], roles[11], roles[12]])
    message = MessageStub(member)
    monkeypatch.setattr(actions, "get_guild_config", lambda _gid: GuildConfigStub())
    monkeypatch.setattr(actions, "_has_perm", lambda _guild, _atype: True)

    executed = await actions.execute_actions("scam", message, {"score": 80, "factors": []})

    snapshot = get_quarantine_snapshot(message.guild.id, member.id)
    assert executed == ["quarantine"]
    assert snapshot is not None
    assert snapshot["quarantine_role_id"] == 99
    assert snapshot["role_ids"] == [11, 12]
    assert [role.id for role in member.edited_roles] == [99]


async def test_temporary_quarantine_schedules_restore(monkeypatch) -> None:
    roles = {1: RoleStub(1), 11: RoleStub(11), 99: RoleStub(99)}
    member = MemberStub(roles=[roles[1], roles[11]])
    message = MessageStub(member)

    class TimedConfig(GuildConfigStub):
        def get_actions(self, _trigger):
            return [{"type": "quarantine", "duration": 5}]

    scheduled: list[tuple] = []
    monkeypatch.setattr(actions, "get_guild_config", lambda _gid: TimedConfig())
    monkeypatch.setattr(actions, "_has_perm", lambda _guild, _atype: True)
    monkeypatch.setattr(actions, "add_temp_action", lambda *args: scheduled.append(args))

    executed = await actions.execute_actions("scam", message, {"score": 80, "factors": []})

    assert executed == ["quarantine"]
    assert scheduled[0][:3] == (message.guild.id, member.id, "quarantine")


async def test_quarantine_sweep_restores_member(monkeypatch) -> None:
    deleted: list[int] = []
    restored: list[tuple] = []

    class Guild:
        id = 10

        def get_member(self, _user_id):
            return "member"

    async def fake_restore(guild, member, *, reason):
        restored.append((guild.id, member, reason))
        return True

    monkeypatch.setattr(
        monitor_module,
        "due_temp_actions",
        lambda _now: [{"id": 8, "guild_id": 10, "user_id": 20, "action": "quarantine"}],
    )
    monkeypatch.setattr(monitor_module, "restore_quarantine", fake_restore)
    monkeypatch.setattr(monitor_module, "delete_temp_action", deleted.append)

    monitor = Monitor.__new__(Monitor)
    monitor.bot = type("Bot", (), {"get_guild": lambda _self, _gid: Guild()})()

    await Monitor._temp_sweep.coro(monitor)
    assert restored[0][:2] == (10, "member")
    assert deleted == [8]


async def test_quarantine_sweep_keeps_row_when_restore_fails(monkeypatch) -> None:
    deleted: list[int] = []

    class Guild:
        id = 10

        def get_member(self, _user_id):
            return "member"

    async def fake_restore(guild, member, *, reason):
        return False

    monkeypatch.setattr(
        monitor_module,
        "due_temp_actions",
        lambda _now: [{"id": 9, "guild_id": 10, "user_id": 20, "action": "quarantine"}],
    )
    monkeypatch.setattr(monitor_module, "restore_quarantine", fake_restore)
    monkeypatch.setattr(monitor_module, "delete_temp_action", deleted.append)

    monitor = Monitor.__new__(Monitor)
    monitor.bot = type("Bot", (), {"get_guild": lambda _self, _gid: Guild()})()

    await Monitor._temp_sweep.coro(monitor)
    assert deleted == []


async def test_quarantine_action_discards_snapshot_when_edit_fails(monkeypatch) -> None:
    roles = {1: RoleStub(1), 11: RoleStub(11), 99: RoleStub(99)}
    member = MemberStub(roles=[roles[1], roles[11]], fail_edit=True)
    message = MessageStub(member)
    monkeypatch.setattr(actions, "get_guild_config", lambda _gid: GuildConfigStub())
    monkeypatch.setattr(actions, "_has_perm", lambda _guild, _atype: True)

    executed = await actions.execute_actions("scam", message, {"score": 80, "factors": []})

    assert executed == []
    assert get_quarantine_snapshot(message.guild.id, member.id) is None
