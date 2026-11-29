from __future__ import annotations

import datetime as dt
import io

import pytest

from cogs._detection import (
    Detector,
    normalize_text,
    record_deleted_message,
    record_member_join,
    reset_signal_state,
)


class GuildConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


class AttachmentStub:
    def __init__(self, filename: str, size: int = 10) -> None:
        self.filename = filename
        self.size = size


class MessageStub:
    def __init__(self, attachments: list[AttachmentStub]) -> None:
        self.id = 1
        self.attachments = attachments


def test_normalize_text_removes_spacing_and_homoglyphs() -> None:
    assert normalize_text("s.c.a.m") == "scam"
    assert normalize_text("ѕсам") == "scam"
    assert normalize_text("p r i v a t e   k e y") == "privatekey"


def test_normalize_text_can_apply_leetspeak() -> None:
    assert normalize_text("fr33", leet=True) == "free"


async def test_suspicious_and_archive_attachments_are_scored() -> None:
    detector = Detector.__new__(Detector)
    gc = GuildConfigStub(
        attachment_scan_enabled=True,
        suspicious_extensions=[".exe", ".scr"],
        archive_extensions=[".zip"],
        attachment_max_score=40,
        attachment_score=30,
        archive_score=10,
        virustotal_enabled=False,
    )
    message = MessageStub(
        [
            AttachmentStub("malware.exe"),
            AttachmentStub("second.exe"),
            AttachmentStub("bundle.zip"),
            AttachmentStub("photo.png"),
        ]
    )

    assert await detector._check_attachments(message, gc) == [
        ("attachment_exe", 30),
        ("archive_zip", 10),
    ]


async def test_attachment_scan_can_be_disabled() -> None:
    detector = Detector.__new__(Detector)
    gc = GuildConfigStub(attachment_scan_enabled=False)
    assert await detector._check_attachments(MessageStub([AttachmentStub("x.exe")]), gc) == []


async def test_attachment_metadata_is_wired_into_scanning() -> None:
    detector = Detector.__new__(Detector)
    gc = GuildConfigStub(
        attachment_scan_enabled=True,
        suspicious_extensions=[".exe"],
        archive_extensions=[],
        attachment_max_score=40,
        attachment_score=30,
        archive_score=10,
        attachment_double_ext_score=30,
        attachment_rtlo_score=30,
        attachment_hidden_ext_score=20,
        attachment_mime_mismatch_score=20,
        attachment_no_ext_dangerous_mime_score=20,
        virustotal_enabled=False,
    )
    message = MessageStub([AttachmentStub("invoice.pdf.exe")])

    factors = await detector._check_attachments(message, gc)

    assert factors[0] == ("attachment_double_ext", 30)
    assert ("attachment_exe", 10) in factors


async def test_url_intelligence_is_wired_into_url_checks() -> None:
    detector = Detector.__new__(Detector)
    gc = GuildConfigStub(
        url_redirect_enabled=False,
        url_max_score=50,
        trusted_domains=["discord.com"],
        brand_domains=["paypal.com"],
        url_shorteners=[],
        suspect_tlds=[],
        url_new_domain_days=30,
        url_new_domain_score=0,
        url_shortener_score=15,
        url_ip_score=20,
        url_suspect_tld_score=10,
        url_userinfo_score=20,
        url_punycode_score=10,
        url_mixed_script_score=15,
        url_lookalike_score=20,
    )
    gc.get_whitelisted_domains = lambda: []
    message = SignalMessageStub(content="https://paypa1.com/login")

    async def no_domain(*_args):
        return None

    detector._analyze_domain = no_domain
    factors = await detector._check_urls(message, gc)

    assert ("url_lookalike_paypal", 20) in factors


async def test_attachment_score_respects_the_cap() -> None:
    detector = Detector.__new__(Detector)
    gc = GuildConfigStub(
        attachment_scan_enabled=True,
        suspicious_extensions=[".exe"],
        archive_extensions=[".zip"],
        attachment_max_score=20,
        attachment_score=30,
        archive_score=10,
        virustotal_enabled=False,
    )
    assert await detector._check_attachments(MessageStub([AttachmentStub("x.exe"), AttachmentStub("y.zip")]), gc) == [
        ("attachment_exe", 20),
    ]


def test_qr_code_payload_is_decoded() -> None:
    qrcode = pytest.importorskip("qrcode")
    pytest.importorskip("cv2")

    image = qrcode.make("https://example.com/scam")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")

    decoded = Detector.__new__(Detector)._decode_qr(buffer.getvalue())
    assert "https://example.com/scam" in decoded


class ContentStub:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks

    async def iter_chunked(self, _size: int):
        for chunk in self.chunks:
            yield chunk


class ResponseStub:
    def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None) -> None:
        self.status = 200
        self.headers = headers or {}
        self.content = ContentStub(chunks)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class SessionStub:
    def __init__(self, response: ResponseStub) -> None:
        self.response = response

    def get(self, *_args, **_kwargs):
        return self.response


async def test_download_streams_and_enforces_the_size_cap() -> None:
    detector = Detector.__new__(Detector)

    async def safe_url(_url: str) -> bool:
        return True

    detector._is_safe_url = safe_url

    detector._session = SessionStub(ResponseStub([b"123", b"45"]))
    assert await detector._download("https://example.com/a.png", max_size=5) == b"12345"

    detector._session = SessionStub(ResponseStub([b"123", b"456"]))
    assert await detector._download("https://example.com/a.png", max_size=5) is None

    detector._session = SessionStub(ResponseStub([b"x"], {"Content-Length": "6"}))
    assert await detector._download("https://example.com/a.png", max_size=5) is None


@pytest.fixture(autouse=True)
def clear_signal_state():
    reset_signal_state()
    yield
    reset_signal_state()


class AuthorStub:
    def __init__(self, uid: int, *, account_age_days: int = 365, join_age_seconds: int = 86400) -> None:
        self.id = uid
        self.avatar = None
        self.created_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=account_age_days)
        self.joined_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=join_age_seconds)


class SignalGuildStub:
    def __init__(self, gid: int) -> None:
        self.id = gid


class SignalChannelStub:
    def __init__(self, cid: int) -> None:
        self.id = cid


class SignalMessageStub:
    def __init__(self, *, uid: int = 1, gid: int = 1, cid: int = 1, content: str = "hello", **author) -> None:
        self.id = 1
        self.content = content
        self.guild = SignalGuildStub(gid)
        self.channel = SignalChannelStub(cid)
        self.author = AuthorStub(uid, **author)
        self.attachments = []


def _quiet_gc(**values):
    defaults = dict(
        signal_account_age_days=0,
        signal_join_age_days=0,
        signal_first_interaction_score=0,
        signal_image_only_score=0,
        signal_no_avatar_score=0,
        signal_crosspost_score=0,
        signal_burst_score=0,
        signal_channel_burst_score=0,
        signal_join_burst_score=0,
        signal_template_reuse_score=0,
        signal_delete_repost_score=0,
        signal_edit_link_score=0,
    )
    defaults.update(values)
    return GuildConfigStub(**defaults)


def test_first_message_shortly_after_join_is_a_signal() -> None:
    detector = Detector.__new__(Detector)
    message = SignalMessageStub(join_age_seconds=30)
    gc = _quiet_gc(
        signal_first_interaction_score=10,
        signal_first_message_seconds=60,
        signal_first_message_score=8,
    )

    signals = dict(detector._compute_user_signals(message, gc, False))

    assert signals["first_interaction"] == 10
    assert signals["first_message_fast"] == 8


def test_message_burst_is_detected_after_the_threshold() -> None:
    detector = Detector.__new__(Detector)
    message = SignalMessageStub()
    gc = _quiet_gc(signal_burst_window=10, signal_burst_count=3, signal_burst_score=12)

    results = [dict(detector._compute_user_signals(message, gc, False)) for _ in range(3)]

    assert all("burst_3msg" not in result for result in results[:2])
    assert results[2]["burst_3msg"] == 12


def test_deleted_message_reposted_quickly_is_a_signal() -> None:
    detector = Detector.__new__(Detector)
    message = SignalMessageStub(content="buy my crypto now https://evil.example")
    record_deleted_message(message)
    gc = _quiet_gc(signal_delete_repost_window=300, signal_delete_repost_score=15)

    signals = dict(detector._compute_user_signals(message, gc, False))

    assert signals["delete_repost"] == 15


def test_join_burst_is_a_signal_for_recent_members() -> None:
    detector = Detector.__new__(Detector)
    for _ in range(5):
        record_member_join(7)
    message = SignalMessageStub(gid=7, join_age_seconds=30)
    gc = _quiet_gc(signal_join_burst_window=60, signal_join_burst_threshold=5, signal_join_burst_score=12)

    signals = dict(detector._compute_user_signals(message, gc, False))

    assert signals["join_burst_5"] == 12


def test_cross_guild_template_reuse_ignores_the_url_payload() -> None:
    detector = Detector.__new__(Detector)
    gc = _quiet_gc(
        signal_template_reuse_min_length=20,
        signal_template_reuse_score=25,
        signal_template_reuse_window=86400,
    )
    first = SignalMessageStub(gid=1, uid=10, content="Hello friend, claim your reward at https://one.example")
    second = SignalMessageStub(gid=2, uid=20, content="Hello friend, claim your reward at https://two.example")

    assert "template_reuse_1g" not in dict(detector._compute_user_signals(first, gc, True))
    assert dict(detector._compute_user_signals(second, gc, True))["template_reuse_1g"] == 25


def test_edit_that_adds_a_url_is_a_signal() -> None:
    detector = Detector.__new__(Detector)
    message = SignalMessageStub(content="now with a link")
    gc = _quiet_gc(signal_edit_link_score=20)

    signals = dict(detector._compute_user_signals(message, gc, False, event="edit_added_url"))

    assert signals["edit_added_url"] == 20


def test_channel_rate_anomaly_is_detected_after_warmup(monkeypatch) -> None:
    detector = Detector.__new__(Detector)
    message = SignalMessageStub(cid=99)
    gc = _quiet_gc(
        signal_channel_burst_window=60,
        signal_channel_burst_min_count=8,
        signal_channel_burst_multiplier=3.0,
        signal_channel_burst_score=10,
    )
    clock = [0.0]
    monkeypatch.setattr("cogs._detection.time.time", lambda: clock[0])

    for step in range(20):
        clock[0] = step * 120
        detector._compute_user_signals(message, gc, False)

    results = []
    for step in range(8):
        clock[0] = 2400 + step
        results.append(dict(detector._compute_user_signals(message, gc, False)))

    assert "channel_burst_8msg" in results[-1]


async def test_analyze_message_applies_reputation_trust_discount() -> None:
    from core.cases import create_case, set_status

    for _ in range(2):
        case_id = create_case(1, 1, score=60, reason="prior false positive")
        set_status(case_id, "false_positive")

    detector = Detector.__new__(Detector)

    async def no_images(_message, _gc):
        return []

    async def no_attachments(_message, _gc):
        return []

    async def no_urls(_message, _gc, _extra=""):
        return []

    async def no_ai(_text, _gc):
        return None

    detector._get_image_urls = no_images
    detector._check_attachments = no_attachments
    detector._check_urls = no_urls
    detector._ai_check = no_ai

    gc = _quiet_gc()
    gc.get_compiled_keywords = lambda: [("seed phrase", 50, "")]
    message = SignalMessageStub(content="seed phrase please")

    result = await detector.analyze_message(message, gc, event="manual")

    assert result["score"] == 35
    assert result["signal_breakdown"]["adjustments"] == [{"name": "reputation_trusted", "points": -10}]
    assert result["signal_breakdown"]["final_total"] == 35


async def test_analyze_message_applies_family_caps() -> None:
    detector = Detector.__new__(Detector)

    async def no_images(_message, _gc):
        return []

    async def no_attachments(_message, _gc):
        return []

    async def no_urls(_message, _gc, _extra=""):
        return []

    async def no_ai(_text, _gc):
        return None

    detector._get_image_urls = no_images
    detector._check_attachments = no_attachments
    detector._check_urls = no_urls
    detector._ai_check = no_ai

    gc = _quiet_gc(
        signal_account_age_days=30,
        signal_account_age_score=15,
        signal_join_age_days=7,
        signal_join_age_score=15,
        signal_first_interaction_score=10,
    )
    gc.get_compiled_keywords = lambda: [("seed phrase", 50, "")]
    message = SignalMessageStub(content="seed phrase please", account_age_days=1, join_age_seconds=60)

    result = await detector.analyze_message(message, gc, event="manual")

    assert result["score"] == 70
    families = {family["family"]: family for family in result["signal_breakdown"]["families"]}
    assert families["identity"]["score"] == 25
    assert families["content"]["score"] == 45
