from __future__ import annotations

import io

import pytest

from cogs._detection import Detector, normalize_text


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
