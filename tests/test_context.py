from __future__ import annotations

from cogs._detection import Detector


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)

    def get_compiled_keywords(self):
        return self.values.get("keywords", [])


class RoleStub:
    def __init__(self, role_id: int) -> None:
        self.id = role_id


class MemberStub:
    def __init__(self, member_id: int, roles: list[RoleStub] | None = None) -> None:
        self.id = member_id
        self.roles = roles or []


class GuildStub:
    owner_id = 999


class MessageStub:
    def __init__(
        self,
        *,
        webhook_id: int | None = None,
        mention_everyone: bool = False,
        mentions: list[MemberStub] | None = None,
        role_mentions: list[RoleStub] | None = None,
    ) -> None:
        self.webhook_id = webhook_id
        self.mention_everyone = mention_everyone
        self.mentions = mentions or []
        self.role_mentions = role_mentions or []
        self.guild = GuildStub()


def _gc(**values):
    defaults = dict(
        trusted_webhook_ids=[],
        webhook_score=10,
        everyone_mention_score=10,
        staff_role_ids=[77],
        staff_mention_score=10,
        status_keyword_score=10,
        status_url_score=10,
        status_invite_score=10,
        status_lookalike_score=15,
        trusted_domains=["discord.com"],
        brand_domains=["paypal.com"],
        url_userinfo_score=20,
        url_punycode_score=10,
        url_mixed_script_score=15,
        url_lookalike_score=20,
    )
    defaults.update(values)
    return ConfigStub(**defaults)


def test_webhook_and_everyone_mentions_are_context_signals() -> None:
    detector = Detector.__new__(Detector)
    signals = dict(
        detector._compute_context_signals(
            MessageStub(webhook_id=123, mention_everyone=True),
            _gc(),
        )
    )
    assert signals["webhook_message"] == 10
    assert signals["everyone_mention"] == 10


def test_trusted_webhook_is_ignored() -> None:
    detector = Detector.__new__(Detector)
    signals = dict(
        detector._compute_context_signals(
            MessageStub(webhook_id=123),
            _gc(trusted_webhook_ids=[123]),
        )
    )
    assert "webhook_message" not in signals


def test_staff_role_and_member_mentions_are_detected() -> None:
    detector = Detector.__new__(Detector)
    by_role = dict(detector._compute_context_signals(MessageStub(role_mentions=[RoleStub(77)]), _gc()))
    by_member = dict(
        detector._compute_context_signals(
            MessageStub(mentions=[MemberStub(1, [RoleStub(77)])]),
            _gc(),
        )
    )
    assert by_role["staff_mention"] == 10
    assert by_member["staff_mention"] == 10


def test_custom_status_scans_keywords_urls_and_lookalikes() -> None:
    detector = Detector.__new__(Detector)
    gc = _gc(keywords=[("free crypto", 50, "")])
    signals = dict(detector.scan_status("free crypto at https://paypa1.com", gc))

    assert signals["status_keyword"] == 10
    assert signals["status_url"] == 10
    assert signals["status_lookalike_url"] == 15


def test_custom_status_detects_discord_invites() -> None:
    detector = Detector.__new__(Detector)
    signals = dict(detector.scan_status("join https://discord.gg/abc", _gc()))
    assert signals["status_invite"] == 10
