"""Attachment metadata and archive inspection signals."""

from __future__ import annotations

import io
import logging
import re
import zipfile
from pathlib import Path

log = logging.getLogger("core.attachments")

_SAFE_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".txt", ".csv",
}
_DANGEROUS_MIME = {
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-msdos-program",
    "application/x-msi",
    "application/x-sh",
    "application/x-bat",
}
_RTLO_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_PASSWORD_RE = re.compile(r"(?:password|passwd|mot\s*de\s*passe|pass\b)", re.I)


def attachment_metadata_signals(att, gc) -> list[tuple[str, int]]:
    filename = getattr(att, "filename", "") or ""
    suffixes = [suffix.lower() for suffix in Path(filename).suffixes]
    dangerous = {e.lower() for e in (gc.get("suspicious_extensions", []) or [])}
    archives = {e.lower() for e in (gc.get("archive_extensions", []) or [])}
    signals: list[tuple[str, int]] = []

    if _RTLO_RE.search(filename):
        score = int(gc.get("attachment_rtlo_score", 30))
        if score:
            signals.append(("attachment_rtlo", score))

    stripped = filename.rstrip()
    if stripped != filename or stripped.endswith("."):
        score = int(gc.get("attachment_hidden_ext_score", 20))
        if score:
            signals.append(("attachment_hidden_ext", score))

    if len(suffixes) >= 2:
        last = suffixes[-1]
        earlier = suffixes[:-1]
        suspicious_pair = (
            last in dangerous and any(ext in _SAFE_EXTENSIONS or ext in archives for ext in earlier)
        ) or (
            last in _SAFE_EXTENSIONS and any(ext in dangerous for ext in earlier)
        )
        if suspicious_pair:
            score = int(gc.get("attachment_double_ext_score", 30))
            if score:
                signals.append(("attachment_double_ext", score))

    content_type = (getattr(att, "content_type", "") or "").split(";", 1)[0].strip().lower()
    if content_type in _DANGEROUS_MIME:
        if not suffixes or suffixes[-1] not in dangerous:
            score = int(gc.get("attachment_mime_mismatch_score", 20))
            if score:
                label = "attachment_no_ext_dangerous_mime" if not suffixes else "attachment_mime_mismatch"
                signals.append((label, score))

    return signals


def inspect_archive(data: bytes, filename: str, gc) -> list[tuple[str, int]]:
    if not gc.get("archive_inspect_enabled", False):
        return []
    if len(data) > int(gc.get("archive_max_size", 10485760)):
        return []

    dangerous = {e.lower() for e in (gc.get("suspicious_extensions", []) or [])}
    archives = {e.lower() for e in (gc.get("archive_extensions", []) or [])}
    max_entries = int(gc.get("archive_max_entries", 500))
    max_uncompressed = int(gc.get("archive_max_uncompressed", 104857600))
    signals: list[tuple[str, int]] = []

    if _PASSWORD_RE.search(filename):
        score = int(gc.get("archive_password_hint_score", 5))
        if score:
            signals.append(("archive_password_hint", score))

    names: list[str] = []
    encrypted = False
    if data.startswith(b"PK\x03\x04") or zipfile.is_zipfile(io.BytesIO(data)):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()[:max_entries]
                encrypted = any(info.flag_bits & 0x1 for info in infos)
                names = [info.filename for info in infos]
                if sum(info.file_size for info in infos) > max_uncompressed:
                    log.debug("Archive %s exceeds uncompressed limit; metadata only", filename)
        except (zipfile.BadZipFile, OSError) as exc:
            log.debug("ZIP inspection failed for %s: %s", filename, exc)
    elif data.startswith(b"Rar!\x1a\x07"):
        try:
            import rarfile
            with rarfile.RarFile(io.BytesIO(data)) as archive:
                encrypted = archive.needs_password()
                names = archive.namelist()[:max_entries]
        except Exception as exc:
            log.debug("RAR inspection unavailable for %s: %s", filename, exc)
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        try:
            import py7zr
            with py7zr.SevenZipFile(io.BytesIO(data), mode="r") as archive:
                encrypted = archive.needs_password()
                names = archive.getnames()[:max_entries]
        except Exception as exc:
            log.debug("7z inspection unavailable for %s: %s", filename, exc)

    if encrypted:
        score = int(gc.get("archive_encrypted_score", 20))
        if score:
            signals.append(("archive_encrypted", score))
    if any(Path(name).suffix.lower() in dangerous for name in names):
        score = int(gc.get("archive_executable_score", 25))
        if score:
            signals.append(("archive_contains_executable", score))
    if any(Path(name).suffix.lower() in archives for name in names):
        score = int(gc.get("archive_nested_score", 10))
        if score:
            signals.append(("archive_nested", score))

    return signals
