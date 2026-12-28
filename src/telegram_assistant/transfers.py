"""Bounded stateless reads and in-memory metadata for staged document uploads.

Original ranges never store bytes on the server. Upload bytes are sent directly to
Telegram's temporary file-part API; only hashes and bounded metadata live here.
No attachment URL, disk spool, public endpoint or permission-management surface.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .security import Denied, integer
from .media import MAX_OUTBOUND_CAPTION_UNITS, _safe_outbound_filename, _utf16_units

MAX_ATTACHMENT_BYTES = 4 * 1024**3
MAX_RANGE_BYTES = 1024 * 1024
DEFAULT_RANGE_BYTES = 24 * 1024
MAX_RANGE_RESPONSE_BYTES = 1536 * 1024
UPLOAD_PART_BYTES = 512 * 1024
MAX_DOCUMENT_UPLOAD_BYTES = 256 * 1024**2
MAX_ACTIVE_UPLOADS = 2
UPLOAD_IDLE_SECONDS = 300
UPLOAD_LIFETIME_SECONDS = 60 * 60


def sha256_hex(value, *, required=False):
    if value is None and not required:
        return None
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise Denied("invalid_sha256")
    return value


def safe_download_name(value, fallback):
    """Metadata only, never a server path. Remove controls and path components."""
    if type(value) is not str:
        return fallback
    value = unicodedata.normalize("NFKC", value).replace("\\", "/").rsplit("/", 1)[-1]
    value = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    value = value.strip(" .")[:200]
    return value if value and value not in {".", ".."} else fallback


def upload_name(value):
    if (type(value) is not str or not value or len(value) > 255 or
            any(unicodedata.category(c).startswith("C") for c in value) or
            "/" in value or "\\" in value):
        raise Denied("invalid_media_filename")
    normalized = unicodedata.normalize("NFKC", value)
    if "/" in normalized or "\\" in normalized:
        raise Denied("invalid_media_filename")
    extension = Path(normalized).suffix
    if extension and not re.fullmatch(r"\.[\w-]{1,32}", extension, flags=re.UNICODE):
        raise Denied("invalid_media_filename")
    return _safe_outbound_filename(normalized, extension or ".bin")


def decode_part(encoded, size):
    if type(encoded) is not str or len(encoded) != ((size + 2) // 3) * 4:
        raise Denied("invalid_upload_part_size")
    try:
        data = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, UnicodeError, binascii.Error):
        raise Denied("invalid_media_base64") from None
    if len(data) != size:
        raise Denied("invalid_upload_part_size")
    return data


@dataclass
class DocumentUpload:
    peer_id: int
    filename: str
    size: int
    expected_sha256: str
    caption: str | None
    reply_to: int | None
    topic_id: int | None
    created: float
    touched: float
    telegram_file_id: int = field(default_factory=lambda: secrets.randbelow(2**63 - 1) + 1)
    next_offset: int = 0
    sha256: object = field(default_factory=hashlib.sha256, repr=False)
    md5: object = field(default_factory=lambda: hashlib.md5(usedforsecurity=False), repr=False)
    last_offset: int | None = None
    last_sha256: str | None = None

    @property
    def big(self):
        return self.size > 10 * 1024**2

    @property
    def parts(self):
        return math.ceil(self.size / UPLOAD_PART_BYTES)

    def expired(self, now):
        return now - self.touched >= UPLOAD_IDLE_SECONDS or now - self.created >= UPLOAD_LIFETIME_SECONDS

    @classmethod
    def new(cls, *, target, filename, size, expected_sha256, caption, reply_to, topic_id, now):
        integer(size, 1, MAX_DOCUMENT_UPLOAD_BYTES)
        sha256_hex(expected_sha256, required=True)
        if caption is not None and (type(caption) is not str or _utf16_units(caption) > MAX_OUTBOUND_CAPTION_UNITS):
            raise Denied("invalid_media_caption")
        return cls(target, upload_name(filename), size, expected_sha256, caption,
                   reply_to, topic_id, now, now)
