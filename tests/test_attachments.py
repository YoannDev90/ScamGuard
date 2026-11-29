from __future__ import annotations

import io
import zipfile

from core.attachments import attachment_metadata_signals, inspect_archive


class ConfigStub:
    def __init__(self, **values) -> None:
        self.values = values

    def get(self, key: str, default=None):
        return self.values.get(key, default)


class AttachmentStub:
    def __init__(self, filename: str, content_type: str = "") -> None:
        self.filename = filename
        self.content_type = content_type


def _gc(**values):
    defaults = dict(
        suspicious_extensions=[".exe", ".scr"],
        archive_extensions=[".zip"],
        attachment_double_ext_score=30,
        attachment_rtlo_score=30,
        attachment_hidden_ext_score=20,
        attachment_mime_mismatch_score=20,
        attachment_no_ext_dangerous_mime_score=20,
        archive_inspect_enabled=True,
        archive_max_size=10485760,
        archive_max_entries=500,
        archive_max_uncompressed=104857600,
        archive_encrypted_score=20,
        archive_executable_score=25,
        archive_password_hint_score=5,
        archive_nested_score=10,
    )
    defaults.update(values)
    return ConfigStub(**defaults)


def test_double_extension_and_mime_mismatch() -> None:
    signals = dict(attachment_metadata_signals(AttachmentStub("invoice.pdf.exe"), _gc()))
    assert signals["attachment_double_ext"] == 30

    signals = dict(
        attachment_metadata_signals(
            AttachmentStub("invoice.pdf", "application/x-msdownload"),
            _gc(),
        )
    )
    assert signals["attachment_mime_mismatch"] == 20


def test_rtlo_hidden_extension_and_no_extension_mime() -> None:
    assert dict(attachment_metadata_signals(AttachmentStub("invoice\u202egnp.exe"), _gc()))[
        "attachment_rtlo"
    ] == 30
    assert dict(attachment_metadata_signals(AttachmentStub("invoice.pdf "), _gc()))[
        "attachment_hidden_ext"
    ] == 20
    assert dict(
        attachment_metadata_signals(AttachmentStub("invoice", "application/x-dosexec"), _gc())
    )["attachment_no_ext_dangerous_mime"] == 20


def _zip_bytes(names: list[str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "x")
    return buffer.getvalue()


def test_archive_executable_and_password_hint() -> None:
    signals = dict(inspect_archive(_zip_bytes(["readme.txt", "setup.exe"]), "crypto-password.zip", _gc()))
    assert signals["archive_contains_executable"] == 25
    assert signals["archive_password_hint"] == 5


def test_archive_encrypted_flag_is_detected() -> None:
    data = bytearray(_zip_bytes(["readme.txt"]))
    data[6:8] = b"\x01\x00"
    central = data.find(b"PK\x01\x02")
    assert central >= 0
    data[central + 8:central + 10] = b"\x01\x00"

    signals = dict(inspect_archive(bytes(data), "bundle.zip", _gc()))
    assert signals["archive_encrypted"] == 20


def test_archive_inspection_can_be_disabled() -> None:
    assert inspect_archive(_zip_bytes(["setup.exe"]), "bundle.zip", _gc(archive_inspect_enabled=False)) == []
