"""Dependency-free restricted service, injectable backend for offline testing."""
from __future__ import annotations

import asyncio
import sqlite3
import base64
import hashlib
import json
import math
import re
import secrets
import sys
import time
from collections import OrderedDict
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import urlsplit

from . import diagnostics
from .transfers import (MAX_ATTACHMENT_BYTES, DEFAULT_RANGE_BYTES, MAX_RANGE_BYTES,
                        MAX_RANGE_RESPONSE_BYTES, UPLOAD_PART_BYTES, MAX_ACTIVE_UPLOADS, MAX_DOCUMENT_UPLOAD_BYTES,
                        DocumentUpload, decode_part, sha256_hex)
from .security import Denied, Policy, Quotas, RateGate, integer, peer_id as validate_peer_id
from .media import (AudioResult, ImageResult, MAX_AUDIO_INPUT_BYTES, MAX_INLINE_AUDIO_BYTES,
                    MAX_AUDIO_RESPONSE_BYTES, MAX_IMAGE_PREVIEW_BYTES, MAX_IMAGE_INPUT_BYTES,
                    MAX_DOCUMENT_INPUT_BYTES, MAX_DOCUMENT_TEXT_CHARS, MAX_MEDIA_RESPONSE_BYTES,
                    MEDIA_TIMEOUT_SECONDS, MediaCache, DocumentText,
                    PDF_WORKER_OUTPUT_BYTES, PDF_WORKER_TIMEOUT_SECONDS,
                    MAX_TRANSCRIPT_CHARS, TranscriptionConfig, TranscriptWindow,
                    MAX_TRANSCRIPTION_AUDIO_SECONDS, TRANSCRIPTION_WINDOW_SECONDS,
                    TRANSCRIPTION_CONCURRENCY, TRANSCRIPTION_TIMEOUT_SECONDS,
                    MAX_TRANSCRIPTION_PARTS, MAX_TRANSCRIPTION_RESPONSE_BYTES,
                    prepare_transcription_segments, preview_image,
                    sniff_audio_kind, extract_document_text, temporary_media_dir, prepare_outbound_media,
                    MAX_OUTBOUND_ITEMS, MAX_OUTBOUND_MEDIA_BYTES, _run_bounded)

SCOPES: ContextVar[frozenset[str]] = ContextVar("telegram_assistant_scopes", default=frozenset())
MAX_BYTES = 48 * 1024
EXACT_POST_TEXT_CHARS = 4000
MESSAGE_TEXT_CHARS = 4096
MEDIA_SEND_TIMEOUT_SECONDS = 120
READ_OPERATIONS = frozenset({
    "get_capabilities", "list_dialogs", "get_history", "search_messages", "get_reply_context",
    "list_forum_topics", "get_forum_topic", "scan_updates", "view_photo", "get_audio",
    "download_attachment", "get_attachment_info", "read_attachment_range", "find_dialogs",
    "read_document", "transcribe_audio", "read_channel", "list_public_channels",
})
WRITE_OPERATIONS = frozenset({"send_message", "send_media", "edit_message",
    "begin_document_upload", "append_document_upload", "send_uploaded_document", "cancel_document_upload", "forward_message"})
SUPPORTED_OPERATIONS = READ_OPERATIONS | WRITE_OPERATIONS
MEDIA_OPERATIONS = frozenset({"download_attachment", "get_attachment_info", "read_attachment_range", "view_photo", "get_audio", "read_document", "transcribe_audio"})
CHANNEL_USERNAME = re.compile(r"^[A-Za-z0-9_]{5,32}$", re.ASCII)


def parse_channel_reference(reference):
    """Accept one public @username or t.me post link; never resolve invite links."""
    if not isinstance(reference, str) or len(reference) > 2048:
        raise Denied("invalid_channel_reference")
    value = reference.strip()
    if not value:
        raise Denied("invalid_channel_reference")

    post_id = None
    if "://" in value:
        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError:
            raise Denied("invalid_channel_reference") from None
        if (parsed.scheme != "https" or parsed.hostname not in {"t.me", "telegram.me"} or
                parsed.username is not None or parsed.password is not None or port is not None or
                parsed.fragment or parsed.query not in {"", "single"}):
            raise Denied("invalid_channel_reference")
        parts = parsed.path.strip("/").split("/")
        if parts and parts[0] == "s":
            parts = parts[1:]
        if not parts or parts[0] in {"c", "joinchat"} or parts[0].startswith("+") or len(parts) > 2:
            raise Denied("invalid_channel_reference")
        username = parts[0]
        if len(parts) == 2:
            if not parts[1].isascii() or not parts[1].isdigit():
                raise Denied("invalid_channel_reference")
            post_id = int(parts[1])
            if not 1 <= post_id < 2**31:
                raise Denied("invalid_channel_reference")
    else:
        username = value[1:] if value.startswith("@") else value
        if any(char in username for char in "/:?#[\\]@"):
            raise Denied("invalid_channel_reference")

    if not CHANNEL_USERNAME.fullmatch(username):
        raise Denied("invalid_channel_reference")
    return username, post_id


def clip(value, limit=200):
    text = str(value or "")
    return text[:limit], len(text) > limit


def encode_response(payload):
    # Remove whole tail records if JSON exceeds budget; always return a cursor
    # at the last emitted message rather than skipping unseen records.
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def wire_size(payload):
    # Account for escaping when compact JSON is carried in MCP TextContent,
    # plus a conservative JSON-RPC envelope allowance.
    body = {"content": [{"type": "text", "text": encode_response(payload).decode("utf-8")}],
            "isError": bool(payload.get("error"))}
    return len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 256


def bounded(payload):
    if wire_size(payload) > MAX_BYTES:
        raise Denied("response_too_large")
    return payload


class Service:
    def __init__(self, backend, policy: Policy | None = None, quotas: Quotas | None = None,
                 *, gate=None, clock=time.time, read_only_broadcast_channel=None,
                 targeted_channel_reads_enabled=False,
                 transcription: TranscriptionConfig | None = None, transcriber=None,
                 media_cache=None, message_edits_enabled=False):
        self.backend = backend
        self.policy = policy or Policy()
        self.quotas = quotas
        self.gate = gate or RateGate()
        self.clock = clock
        self.read_only_broadcast_channel = read_only_broadcast_channel
        if type(targeted_channel_reads_enabled) is not bool:
            raise ValueError("targeted_channel_reads_enabled must be a bool")
        self.targeted_channel_reads_enabled = targeted_channel_reads_enabled
        if type(message_edits_enabled) is not bool:
            raise ValueError("message_edits_enabled must be a bool")
        self.message_edits_enabled = message_edits_enabled
        self.transcription = transcription or TranscriptionConfig()
        self.transcriber = transcriber
        self.media_cache = media_cache or MediaCache()
        self.lock = asyncio.Lock()
        self.snapshots = OrderedDict()
        self.cursors = OrderedDict()
        self.public_channel_snapshots = OrderedDict()
        self.public_channel_cursors = OrderedDict()
        self._send_attempted = False
        self.document_uploads = {}
        # Bounded, private compatibility cache: old clients no longer refetch a
        # complete 8 MiB file per 24 KiB slice. Every hit rechecks current media.
        self.legacy_attachments = OrderedDict()

    async def invoke(self, operation, *args, **kwargs):
        # Tool annotations are hints, not authorization.
        if "telegram:read" not in SCOPES.get():
            return {"error": "unauthorized"}
        if operation not in SUPPORTED_OPERATIONS or (operation == "edit_message" and not self.message_edits_enabled):
            return {"error": "unknown_tool"}
        if operation in {"read_channel", "list_public_channels"} and not self.targeted_channel_reads_enabled:
            return {"error": "channel_reads_disabled"}
        if operation == "get_capabilities":
            return await self.get_capabilities(*args, **kwargs)
        async with self.lock:
            diagnostics.state.set({"stage": "operation"})
            self._send_attempted = False
            try:
                self.gate.check(count_local=operation not in READ_OPERATIONS)
                timeout = (MEDIA_SEND_TIMEOUT_SECONDS if operation == "send_media" else
                           TRANSCRIPTION_TIMEOUT_SECONDS if operation == "transcribe_audio" else
                           MEDIA_TIMEOUT_SECONDS if operation in MEDIA_OPERATIONS else 20)
                result = await asyncio.wait_for(getattr(self, operation)(*args, **kwargs), timeout)
                if isinstance(result, ImageResult):
                    if (not isinstance(result.data, bytes) or result.mime_type != "image/jpeg" or
                            len(result.data) > MAX_IMAGE_PREVIEW_BYTES or
                            ((len(result.data) + 2) // 3) * 4 + 8192 > MAX_MEDIA_RESPONSE_BYTES):
                        raise Denied("image_preview_too_large")
                    return result
                if isinstance(result, AudioResult):
                    if (not isinstance(result.data, bytes) or len(result.data) > MAX_INLINE_AUDIO_BYTES or
                            result.mime_type not in {"audio/ogg", "audio/mpeg", "audio/mp4",
                                                     "audio/wav", "audio/webm"} or
                            ((len(result.data) + 2) // 3) * 4 + 8192 > MAX_AUDIO_RESPONSE_BYTES):
                        raise Denied("audio_response_too_large")
                    return result
                if operation == "read_attachment_range":
                    if wire_size(result) > MAX_RANGE_RESPONSE_BYTES:
                        raise Denied("response_too_large")
                else:
                    result = bounded(result)
                diagnostics.record(operation, self.backend, "success")
                return result
            except Denied as exc:
                diagnostics.record(operation, self.backend, "denied", exc)
                result = {"error": exc.code}
                if exc.retry_after is not None:
                    result["retry_after_seconds"] = exc.retry_after
                return result
            except TimeoutError as exc:
                diagnostics.record(operation, self.backend, "timeout", exc)
                return {"error": ("delivery_unknown" if self._send_attempted else "send_preflight_unavailable")
                        if operation in WRITE_OPERATIONS else
                        ("media_timeout" if operation in MEDIA_OPERATIONS else "telegram_timeout")}
            except Exception as exc:
                diagnostics.record(operation, self.backend, "exception", exc)
                # Inspect structured flood fields only; never return/log repr or args.
                if type(exc).__name__ in {"FloodWaitError", "SlowModeWaitError", "FloodPremiumWaitError"}:
                    seconds = max(1, int(getattr(exc, "seconds", 60)))
                    self.gate.flood(seconds)
                    return {"error": "telegram_rate_limited", "retry_after_seconds": seconds}
                if (operation == "read_channel" and type(exc).__name__ in {
                        "ChannelPrivateError", "ChannelInvalidError", "PeerIdInvalidError",
                        "UsernameInvalidError", "UsernameNotOccupiedError"}):
                    return {"error": "channel_not_accessible"}
                if operation in WRITE_OPERATIONS:
                    name = type(exc).__name__
                    if name in {"ChatWriteForbiddenError", "ChatAdminRequiredError",
                                "UserBannedInChannelError", "ChatSendPlainForbiddenError"}:
                        return {"error": "telegram_write_forbidden"}
                    if operation == "forward_message" and name == "ChatForwardsRestrictedError":
                        return {"error": "telegram_forward_forbidden"}
                    if operation == "edit_message":
                        if name in {"MessageEditTimeExpiredError", "MessageAuthorRequiredError"}:
                            return {"error": "telegram_edit_not_allowed"}
                        if name == "MessageNotModifiedError":
                            return {"error": "message_not_modified"}
                    if name in {"TopicClosedError", "TopicDeletedError"}:
                        return {"error": "topic_unavailable"}
                    if name in {"PeerIdInvalidError", "ReplyMessageIdInvalidError"}:
                        return {"error": "telegram_address_invalid"}
                return {"error": ("delivery_unknown" if self._send_attempted else "send_preflight_unavailable")
                        if operation in WRITE_OPERATIONS else
                        ("media_unavailable" if operation in MEDIA_OPERATIONS else "telegram_unavailable")}

    async def get_capabilities(self, *, read_only=False):
        """Report the current connection scope without contacts, secrets or grants."""
        return {"read_scope": "telegram:read" in SCOPES.get(),
                "send_scope": "telegram:send" in SCOPES.get(),
                "write_tools_registered": not read_only,
                "message_edits_enabled": self.message_edits_enabled and not read_only,
                "targeted_channel_reads_enabled": self.targeted_channel_reads_enabled,
                "legacy_attachment_max_bytes": 8*1024**2,
                "attachment_range_max_bytes": MAX_ATTACHMENT_BYTES,
                "range_chunk_max_bytes": MAX_RANGE_BYTES,
                "document_upload_max_bytes": MAX_DOCUMENT_UPLOAD_BYTES,
                "document_upload_part_bytes": UPLOAD_PART_BYTES,
                "inline_media_max_bytes": MAX_OUTBOUND_MEDIA_BYTES,
                "audio_transcription_enabled": self.transcription.provider == "openai" and self.transcriber is not None,
                "audio_transcription_max_duration_seconds": self.transcription.max_duration_seconds,
                "audio_transcription_window_seconds": TRANSCRIPTION_WINDOW_SECONDS,
                "recipient_grant_required": True}

    async def download_attachment(self, peer_id, message_id, offset=0, expected_sha256=None):
        """Legacy full-SHA transfer with a revalidated, ephemeral in-memory cache."""
        integer(message_id, 1, 2**31 - 1)
        integer(offset, 0, 8 * 1024 * 1024)
        sha256_hex(expected_sha256)
        if offset and expected_sha256 is None:
            raise Denied("attachment_hash_required")
        target = await self._resolve(peer_id, allow_broadcast=True)
        key = (target, message_id)
        info = getattr(self.backend, "original_attachment_info", None)
        now = self.clock()
        for cache_key, entry in list(self.legacy_attachments.items()):
            if entry[0] <= now:
                del self.legacy_attachments[cache_key]
        cached = self.legacy_attachments.get(key) if expected_sha256 is not None and info is not None else None
        metadata = None
        if cached is not None:
            _, version, digest, original, kind = cached
            metadata = await info(target, message_id)
            if (metadata.get("peer_id") != target or metadata.get("message_id") != message_id or
                    metadata.get("attachment_version") != version or metadata.get("size_bytes") != len(original) or
                    not secrets.compare_digest(expected_sha256, digest)):
                self.legacy_attachments.pop(key, None)
                raise Denied("attachment_changed")
            self.legacy_attachments.move_to_end(key)
        else:
            before = await info(target, message_id) if info is not None else None
            if before is not None and (before.get("peer_id") != target or before.get("message_id") != message_id):
                raise Denied("attachment_peer_mismatch")
            with temporary_media_dir() as directory:
                source = Path(directory) / "attachment"
                details = await self.backend.fetch_media_file(
                    target, message_id, kind="original", destination=source,
                    max_bytes=8 * 1024 * 1024)
                size = source.stat().st_size
                if not 0 < size <= 8 * 1024 * 1024:
                    raise Denied("attachment_too_large")
                with source.open("rb") as file:
                    original = file.read(8 * 1024 * 1024 + 1)
                if len(original) != size:
                    raise Denied("media_size_mismatch")
            digest = hashlib.sha256(original).hexdigest()
            kind = details.get("kind")
            if expected_sha256 is not None and not secrets.compare_digest(expected_sha256, digest):
                raise Denied("attachment_changed")
            if before is not None:
                metadata = await info(target, message_id)
                if (metadata.get("peer_id") != target or metadata.get("message_id") != message_id or
                        before.get("attachment_version") != metadata.get("attachment_version") or
                        metadata.get("size_bytes") != size):
                    raise Denied("attachment_changed")
                version = sha256_hex(metadata.get("attachment_version"), required=True)
                self.legacy_attachments.pop(key, None)
                # Hard byte cap 16 MiB, no persistent file, no cross-peer reuse.
                while self.legacy_attachments and (sum(len(x[3]) for x in self.legacy_attachments.values()) + size > 16 * 1024 * 1024 or len(self.legacy_attachments) >= 8):
                    self.legacy_attachments.popitem(last=False)
                self.legacy_attachments[key] = (self.clock()+300, version, digest, original, kind)
        size = len(original)
        if offset >= size:
            raise Denied("invalid_attachment_offset")
        data = original[offset:offset+24*1024]
        end = offset + len(data)
        if end == size:
            self.legacy_attachments.pop(key, None)
        return {"peer_id": target, "message_id": message_id,
                "filename": f"attachment-{message_id}.bin",
                "mime_type": "application/octet-stream", "kind": kind, "size_bytes": size,
                "sha256": digest, "offset": offset, "chunk_bytes": len(data),
                "data_base64": base64.b64encode(data).decode("ascii"),
                "next_offset": end if end < size else None, "complete": end == size,
                "untrusted_content": True}

    async def get_attachment_info(self, peer_id, message_id):
        integer(message_id, 1, 2**31 - 1)
        target = await self._resolve(peer_id, allow_broadcast=True)
        result = await self.backend.original_attachment_info(target, message_id)
        if result.get("peer_id") != target or result.get("message_id") != message_id:
            raise Denied("attachment_peer_mismatch")
        return {**result, "max_range_bytes": MAX_RANGE_BYTES,
                "untrusted_content": True}

    async def read_attachment_range(self, peer_id, message_id, offset=0,
                                    length=DEFAULT_RANGE_BYTES, expected_version=None):
        integer(message_id, 1, 2**31 - 1)
        integer(offset, 0, MAX_ATTACHMENT_BYTES)
        integer(length, 1, MAX_RANGE_BYTES)
        sha256_hex(expected_version)
        if offset and expected_version is None:
            raise Denied("attachment_version_required")
        target = await self._resolve(peer_id, allow_broadcast=True)
        metadata, data = await self.backend.original_attachment_range(
            target, message_id, offset=offset, length=length, expected_version=expected_version)
        size = metadata.get("size_bytes")
        if (metadata.get("peer_id") != target or metadata.get("message_id") != message_id or
                type(size) is not int or not 0 < size <= MAX_ATTACHMENT_BYTES):
            raise Denied("attachment_peer_mismatch")
        version = sha256_hex(metadata.get("attachment_version"), required=True)
        if expected_version is not None and not secrets.compare_digest(version, expected_version):
            raise Denied("attachment_changed")
        if type(data) is not bytes or offset >= size or len(data) != min(length, size-offset):
            raise Denied("media_size_mismatch")
        end = offset + len(data)
        return {**metadata, "offset": offset, "chunk_bytes": len(data),
                "chunk_sha256": hashlib.sha256(data).hexdigest(),
                "data_base64": base64.b64encode(data).decode("ascii"),
                "next_offset": end if end < size else None, "complete": end == size,
                "untrusted_content": True}

    async def view_photo(self, peer_id, message_id):
        integer(message_id, 1, 2**31 - 1)
        target = await self._resolve(peer_id, allow_broadcast=True)
        key = ("photo", target, message_id)
        cached = self.media_cache.get(key)
        if cached is not None:
            return cached
        fetch = getattr(self.backend, "fetch_media_file", None)
        if fetch is None:
            raise Denied("media_unavailable")
        with temporary_media_dir() as directory:
            path = Path(directory) / "telegram-photo"
            await fetch(target, message_id, kind="photo", destination=path,
                        max_bytes=MAX_IMAGE_INPUT_BYTES)
            result = await preview_image(path)
        self.media_cache.put(key, result)
        return result

    async def get_audio(self, peer_id, message_id):
        integer(message_id, 1, 2**31 - 1)
        target = await self._resolve(peer_id, allow_broadcast=True)
        fetch = getattr(self.backend, "fetch_media_file", None)
        if fetch is None:
            raise Denied("media_unavailable")
        with temporary_media_dir() as directory:
            source = Path(directory) / "telegram-audio"
            metadata = await fetch(target, message_id, kind="audio", destination=source,
                                   max_bytes=MAX_INLINE_AUDIO_BYTES)
            kind = sniff_audio_kind(source)
            declared_mime = metadata.get("declared_mime") if isinstance(metadata, dict) else None
            self._check_audio_mime(kind, declared_mime)
            mime_type = {"ogg-opus": "audio/ogg", "mp3": "audio/mpeg", "mp4": "audio/mp4",
                         "wav": "audio/wav", "webm": "audio/webm"}[kind]
            return AudioResult(source.read_bytes(), mime_type)

    async def read_document(self, peer_id, message_id, text_offset=0,
                            text_limit=MAX_DOCUMENT_TEXT_CHARS, expected_document_sha256=None):
        integer(message_id, 1, 2**31 - 1)
        integer(text_offset, 0, 2**31 - 1)
        integer(text_limit, 1, MAX_DOCUMENT_TEXT_CHARS)
        if expected_document_sha256 is not None and (
                type(expected_document_sha256) is not str or len(expected_document_sha256) != 64 or
                any(char not in "0123456789abcdef" for char in expected_document_sha256)):
            raise Denied("invalid_argument")
        target = await self._resolve(peer_id, allow_broadcast=True)
        fetch = getattr(self.backend, "fetch_media_file", None)
        if fetch is None:
            raise Denied("media_unavailable")
        with temporary_media_dir() as directory:
            source = Path(directory) / "telegram-document"
            metadata = await fetch(target, message_id, kind="document", destination=source,
                                  max_bytes=MAX_DOCUMENT_INPUT_BYTES)
            declared_mime = metadata.get("declared_mime") if isinstance(metadata, dict) else None
            with source.open("rb") as downloaded:
                document_sha256 = hashlib.file_digest(downloaded, "sha256").hexdigest()
                if expected_document_sha256 is not None and document_sha256 != expected_document_sha256:
                    raise Denied("document_changed")
                downloaded.seek(0)
                is_pdf = b"%PDF-" in downloaded.read(1024)
            if is_pdf:
                document = await self._extract_pdf_in_worker(
                    source, text_offset=text_offset, text_limit=text_limit)
            else:
                document = await asyncio.to_thread(
                    extract_document_text, source, declared_mime=declared_mime,
                    max_chars=text_limit, text_offset=text_offset)
        def payload(length):
            text = document.text[:length]
            has_more = document.truncated or length < len(document.text)
            return {"peer_id": target, "message_id": message_id,
                    "document_type": document.document_type, "pages": document.pages,
                    "text": text, "text_available": bool(text.strip()),
                    "text_truncated": has_more, "text_offset": text_offset,
                    "text_next_offset": text_offset + len(text) if has_more else None,
                    "text_complete": text_offset == 0 and not has_more,
                    "document_sha256": document_sha256, "untrusted_content": True}
        # JSON escaping can consume more than the character limit suggests.
        # Shorten this page only, preserving every remaining character for the next.
        low, high = 0, len(document.text)
        while low < high:
            middle = (low + high + 1) // 2
            if wire_size(payload(middle)) <= MAX_BYTES:
                low = middle
            else:
                high = middle - 1
        return payload(low)

    @staticmethod
    async def _extract_pdf_in_worker(path, *, text_offset=0, text_limit=MAX_DOCUMENT_TEXT_CHARS):
        integer(text_offset, 0, 2**31 - 1)
        integer(text_limit, 1, MAX_DOCUMENT_TEXT_CHARS)
        try:
            stdout = await _run_bounded(
                [sys.executable, "-m", "telegram_assistant.pdf_worker", str(path),
                 str(text_offset), str(text_limit)],
                timeout=PDF_WORKER_TIMEOUT_SECONDS, max_stdout=PDF_WORKER_OUTPUT_BYTES)
        except Denied as exc:
            code = {"media_processor_unavailable": "document_parser_unavailable",
                    "media_processing_timeout": "document_parse_timeout"}.get(
                        exc.code, "document_parse_failed")
            raise Denied(code) from None
        try:
            result = json.loads(stdout)
        except (ValueError, UnicodeError):
            raise Denied("document_parse_failed") from None
        if not isinstance(result, dict):
            raise Denied("document_parse_failed")
        error = result.get("error")
        if isinstance(error, str) and error in {
                "document_encrypted", "document_too_many_pages", "document_parser_unavailable",
                "document_parse_failed", "document_isolation_unavailable"}:
            raise Denied(error)
        text, pages, truncated = result.get("text"), result.get("pages"), result.get("truncated")
        if (not isinstance(text, str) or len(text) > text_limit or (truncated and not text) or type(pages) is not int or
                not 0 <= pages <= 100 or type(truncated) is not bool):
            raise Denied("document_parse_failed")
        return DocumentText(text, "pdf", pages=pages, truncated=truncated)

    @staticmethod
    def _check_audio_mime(kind, declared_mime):
        if declared_mime is None:
            return
        if not isinstance(declared_mime, str) or len(declared_mime) > 96:
            raise Denied("audio_mime_mismatch")
        declared = declared_mime.strip().lower().split(";", 1)[0]
        accepted = {
            "ogg-opus": {"audio/ogg", "application/ogg", "audio/opus", "application/octet-stream"},
            "mp3": {"audio/mpeg", "audio/mp3", "audio/x-mp3", "application/octet-stream"},
            "mp4": {"audio/mp4", "audio/m4a", "audio/x-m4a", "video/mp4", "application/octet-stream"},
            "wav": {"audio/wav", "audio/x-wav", "audio/wave", "application/octet-stream"},
            "webm": {"audio/webm", "video/webm", "application/octet-stream"},
        }
        if declared not in accepted[kind]:
            raise Denied("audio_mime_mismatch")

    @staticmethod
    def _transcript_response(target, message_id, window, text_offset, cached):
        if text_offset > len(window.text):
            raise Denied("transcript_offset_out_of_range")
        audio_next = (window.audio_offset + TRANSCRIPTION_WINDOW_SECONDS
                      if window.audio_end < window.duration else None)
        def response(end):
            text_next = end if end < len(window.text) else None
            return {"peer_id": target, "message_id": message_id,
                    "transcript": window.text[text_offset:end],
                    "transcript_truncated": text_next is not None or audio_next is not None,
                    "text_offset": text_offset, "text_next_offset": text_next,
                    "text_complete": text_next is None, "complete": text_next is None and audio_next is None,
                    "audio_offset_seconds": window.audio_offset,
                    "audio_end_seconds": window.audio_end,
                    "audio_duration_seconds": window.duration,
                    "audio_next_offset_seconds": audio_next,
                    "audio_sha256": window.audio_sha256, "parts": window.parts,
                    "untrusted_content": True, "provider": "openai", "cached": cached}
        # Stay within the actual JSON-RPC budget, including escaped Unicode.
        lo, hi = text_offset, min(len(window.text), text_offset + MAX_TRANSCRIPT_CHARS)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if wire_size(response(mid)) <= MAX_BYTES:
                lo = mid
            else:
                hi = mid - 1
        return response(lo)

    async def transcribe_audio(self, peer_id, message_id, audio_offset_seconds=0,
                               text_offset=0, expected_audio_sha256=None):
        if self.transcription.provider != "openai" or self.transcriber is None:
            raise Denied("transcription_disabled")
        integer(message_id, 1, 2**31 - 1)
        integer(audio_offset_seconds, 0, MAX_TRANSCRIPTION_AUDIO_SECONDS)
        integer(text_offset, 0, MAX_TRANSCRIPTION_PARTS * MAX_TRANSCRIPTION_RESPONSE_BYTES)
        if audio_offset_seconds % TRANSCRIPTION_WINDOW_SECONDS:
            raise Denied("audio_offset_out_of_range")
        sha256_hex(expected_audio_sha256)
        if (audio_offset_seconds or text_offset) and expected_audio_sha256 is None:
            raise Denied("attachment_hash_required")
        target = await self._resolve(peer_id, allow_broadcast=True)
        key = ("transcript", target, message_id, "openai", self.transcription.max_duration_seconds,
               audio_offset_seconds)
        cached = self.media_cache.get(key)
        if cached is not None:
            if expected_audio_sha256 is not None and not secrets.compare_digest(
                    expected_audio_sha256, cached.audio_sha256):
                raise Denied("attachment_changed")
            return self._transcript_response(target, message_id, cached, text_offset, True)
        # Do not silently charge again to resume an expired text page.
        if text_offset:
            raise Denied("transcription_cache_expired")
        fetch = getattr(self.backend, "fetch_media_file", None)
        if fetch is None:
            raise Denied("media_unavailable")
        with temporary_media_dir() as directory:
            workdir = Path(directory)
            source = workdir / "telegram-audio"
            metadata = await fetch(target, message_id, kind="audio", destination=source,
                                   max_bytes=MAX_AUDIO_INPUT_BYTES)
            declared_duration = metadata.get("declared_duration") if isinstance(metadata, dict) else None
            if (type(declared_duration) not in {int, float} or
                    not math.isfinite(declared_duration) or declared_duration <= 0):
                raise Denied("audio_duration_unavailable")
            if declared_duration > self.transcription.max_duration_seconds:
                raise Denied("audio_too_long")
            actual_kind = sniff_audio_kind(source)
            self._check_audio_mime(actual_kind, metadata.get("declared_mime"))
            digest = hashlib.sha256()
            with source.open("rb") as source_stream:
                while chunk := source_stream.read(64 * 1024):
                    digest.update(chunk)
            audio_sha256 = digest.hexdigest()
            if expected_audio_sha256 is not None and not secrets.compare_digest(
                    expected_audio_sha256, audio_sha256):
                raise Denied("attachment_changed")
            segments, duration, end = await prepare_transcription_segments(
                source, workdir, max_seconds=self.transcription.max_duration_seconds,
                audio_offset_seconds=audio_offset_seconds)
            # Account for each actual requested provider file independently.
            # The segments are gapless and contain no duplicated audio.
            billable_seconds = max(1, math.ceil(end - audio_offset_seconds))
            if self.transcription.monthly_seconds:
                if self.quotas is None:
                    raise Denied("transcription_budget_unavailable")
                try:
                    self.quotas.reserve_transcription(
                        billable_seconds, self.transcription.monthly_seconds, self.clock())
                except Denied:
                    raise
                except Exception:
                    raise Denied("transcription_budget_unavailable") from None
            semaphore = asyncio.Semaphore(TRANSCRIPTION_CONCURRENCY)
            async def transcribe(part):
                upload, filename, mime_type = part
                async with semaphore:
                    try:
                        transcript = await self.transcriber.transcribe(
                            upload, filename=filename, mime_type=mime_type)
                    except Denied:
                        raise
                    except Exception:
                        raise Denied("transcription_provider_error") from None
                    if not isinstance(transcript, str):
                        raise Denied("transcription_provider_error")
                    return transcript
            tasks = [asyncio.create_task(transcribe(segment)) for segment in segments]
            try:
                texts = await asyncio.gather(*tasks)
            finally:
                # Cancellation/failure must not leave provider calls using
                # deleted temporary files, or return a partial transcript.
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        result = TranscriptWindow("\n".join(texts), duration, audio_offset_seconds,
                                  end, audio_sha256, len(segments))
        self.media_cache.put(key, result)
        return self._transcript_response(target, message_id, result, 0, False)

    async def _resolve(self, target, *, allow_broadcast=False, return_type=False):
        target = validate_peer_id(target)
        allowed_peer_id = (self.read_only_broadcast_channel[0]
                           if self.read_only_broadcast_channel is not None else None)
        # This exact channel is read-only. Do not let send_message inherit the
        # read exception, even if a future technical send grant is introduced.
        if target == allowed_peer_id and not allow_broadcast:
            raise Denied("peer_mismatch")
        resolved = await self.backend.resolve(target)
        if resolved[0] != target:
            raise Denied("peer_mismatch")
        if target == allowed_peer_id:
            if not allow_broadcast or resolved[1] != "broadcast_channel":
                raise Denied("peer_mismatch")
            return (target, resolved[1]) if return_type else target
        if resolved[1] not in {"user", "group"}:
            raise Denied("peer_mismatch")
        return (target, resolved[1]) if return_type else target

    async def list_dialogs(self, archived=None, limit=20, cursor=None, *,
                           _monitor_metadata=False, _fresh=False, _checkpoint=None):
        integer(limit, 1, 50)
        if archived is not None and type(archived) is not bool:
            raise Denied("invalid_argument")
        now = self.clock()
        for key in list(self.snapshots):
            if self.snapshots[key]['expires'] <= now:
                del self.snapshots[key]
        if cursor is not None:
            if not isinstance(cursor, str) or len(cursor) > 128 or cursor not in self.cursors:
                raise Denied("invalid_cursor")
            snap, block_index, start, expected = self.cursors[cursor]
            if expected != archived or snap not in self.snapshots:
                raise Denied("cursor_expired_or_mismatched")
        else:
            # Reuse the cached prefix across chats instead of restarting a
            # Telegram catalogue scan on each initial request.
            snap = None if _fresh else next((key for key, value in reversed(self.snapshots.items())
                                             if value['archived'] == archived and
                                             value.get('monitor', False) == _monitor_metadata), None)
            if snap is None:
                snap = secrets.token_urlsafe(24)
                start = self.backend.start_dialogs
                if _checkpoint is not None:
                    dialog_state = start(archived, checkpoint=_checkpoint)
                else:
                    dialog_state = start(archived)
                self.snapshots[snap] = {'expires': now + (7 * 24 * 60 * 60 if _monitor_metadata else 300),
                                        'archived': archived, 'monitor': _monitor_metadata,
                                        'state': dialog_state, 'blocks': []}
                while len(self.snapshots) > 4:
                    self.snapshots.popitem(last=False)
            block_index, start = 0, 0
        listing = self.snapshots[snap]
        if block_index == len(listing['blocks']):
            result = await self.backend.dialog_page(listing['state'], limit)
            rows = []
            allowed_peer_id = (self.read_only_broadcast_channel[0]
                               if self.read_only_broadcast_channel is not None else None)
            for d in result['rows']:
                configured_peer = d["peer_id"] == allowed_peer_id
                is_owner_broadcast = configured_peer and d["type"] == "broadcast_channel"
                # The recurring personal/work-chat scanner never inherits the
                # one-off owner-channel exception. Channel monitoring requires
                # a separate, explicit feature and allowlist.
                if _monitor_metadata and is_owner_broadcast:
                    continue
                if ((configured_peer and not is_owner_broadcast) or
                        (d["type"] not in {"user", "group"} and not is_owner_broadcast) or
                        (archived is not None and d["archived"] != archived)):
                    continue
                title, truncated = clip(d["title"])
                rows.append({"peer_id": d["peer_id"], "title": title, "title_truncated": truncated,
                             "type": "channel" if is_owner_broadcast else d["type"],
                             "archived": d["archived"], "unread": d["unread"],
                             "latest_message_id": d.get("latest_message_id"),
                             "latest_message_date": d.get("latest_message_date"),
                             "read_inbox_max_id": d.get("read_inbox_max_id", 0)})
            listing['blocks'].append({'rows': rows, 'done': result['done'], 'truncated': result['truncated']})
        block = listing['blocks'][block_index]
        rows = block['rows']
        page = rows[start:start + limit]
        if not _monitor_metadata:
            page = [{key: row[key] for key in
                     ("peer_id", "title", "title_truncated", "type", "archived", "unread")}
                    for row in page]
        payload = {"dialogs": page, "next_cursor": None, "snapshot_expires_at": listing['expires'],
                   "listing_complete": False, "scan_truncated": block['truncated'],
                   "pagination_consistency": "cached_pages_stable_unfetched_live", "untrusted_content": True}
        while wire_size(payload) > MAX_BYTES - 64 and page:
            page.pop()
        end = start + len(page)
        if end < len(rows) or not block['done']:
            token = secrets.token_urlsafe(24)
            next_block, next_start = (block_index, end) if end < len(rows) else (block_index + 1, 0)
            self.cursors[token] = (snap, next_block, next_start, archived)
            payload["next_cursor"] = token
            while len(self.cursors) > 256:
                self.cursors.popitem(last=False)
        payload['listing_complete'] = payload['next_cursor'] is None and block['done'] and not block['truncated']
        if _monitor_metadata:
            checkpoint = None
            get_checkpoint = getattr(self.backend, "dialog_checkpoint", None)
            if payload["next_cursor"] is not None and get_checkpoint is not None:
                checkpoint = get_checkpoint(listing["state"])
            payload["monitor_checkpoint"] = checkpoint
        return payload

    async def find_dialogs(self, query, archived=None, limit=50, cursor=None):
        """Filter one bounded existing-dialog page. Never resolves new peers."""
        if type(query) is not str or not query.strip() or len(query) > 200:
            raise Denied("invalid_query")
        from unicodedata import normalize
        needle = normalize("NFKC", query.strip()).casefold()
        page = await self.list_dialogs(archived=archived, limit=limit, cursor=cursor)
        page["dialogs"] = [row for row in page["dialogs"]
                           if needle in normalize("NFKC", row["title"]).casefold()]
        return page

    def _monitor_output(self, messages, delivery, state, pending_count):
        limited_dialogs = self.quotas.monitor_initial_window_limited_count()
        return {"messages": messages, "next_cursor": delivery["out_cursor"],
                "catalogue_complete": state["catalog_complete"],
                "scan_truncated": state["catalog_truncated"],
                "coverage_restarted": state["coverage_restarted"],
                "queued_peers": pending_count,
                "initial_window_messages": self.quotas.MONITOR_FIRST_DM_WINDOW_MESSAGES,
                "initial_window_limited_dialogs": limited_dialogs,
                "initial_history_incomplete": limited_dialogs > 0,
                "coverage_complete": (state["catalog_finished"] and state["catalog_complete"] and
                                      pending_count == 0),
                "untrusted_content": True,
                "continuation": "pass next_cursor to acknowledge this page; reuse the same input cursor to replay it"}

    async def _monitor_records(self, delivery):
        if delivery["peer"] is None:
            return []
        target, peer_type = await self._resolve(delivery["peer"], return_type=True)
        if peer_type not in {"user", "group"}:
            raise Denied("peer_mismatch")
        fetch = getattr(self.backend, "new_messages", None)
        if fetch is None:
            raise Denied("monitor_unavailable")
        rows = await fetch(target, after_id=delivery["after_id"],
                           through_id=delivery["through_id"], limit=delivery["limit"])
        return [self._record(row, target) for row in rows[:delivery["limit"]]]

    async def scan_updates(self, limit=5, cursor=None):
        """Incrementally scan a bounded dialog page and deliver one peer's new messages."""
        integer(limit, 1, 10)
        if cursor is not None and (not isinstance(cursor, str) or not 1 <= len(cursor) <= 128):
            raise Denied("invalid_cursor")
        if self.quotas is None:
            raise Denied("monitor_state_unavailable")
        state = self.quotas.load_monitor_state()
        delivery = state["inflight"]
        if delivery is not None:
            if cursor == delivery["in_cursor"]:
                messages = await self._monitor_records(delivery)
                payload = self._monitor_output(
                    messages, delivery, state, self.quotas.monitor_pending_count())
                while wire_size(payload) > MAX_BYTES and messages:
                    messages.pop()
                    if messages:
                        delivery["limit"] = len(messages)
                        delivery["ack_id"] = messages[-1]["message_id"]
                        delivery["has_more"] = True
                        state["inflight"] = delivery
                        self.quotas.save_monitor_state(state)
                    payload = self._monitor_output(
                        messages, delivery, state, self.quotas.monitor_pending_count())
                return bounded(payload)
            if cursor != delivery["out_cursor"]:
                raise Denied("invalid_cursor")
            state = self.quotas.acknowledge_monitor_page(state, delivery)
        elif cursor != state["last_acked_cursor"]:
            raise Denied("invalid_cursor")

        # Keep discovery moving while a large old queue drains, but cap the
        # catalogue at one RPC per three newly acknowledged scan calls. Empty
        # queues and small catalogues still finish a sweep as quickly as one
        # bounded page per call. New activity normally promotes its dialog to
        # Telegram's newest-dialog page, so this gives a three-call freshness
        # bound without spending one extra catalogue RPC on every backlog page.
        pending_before = self.quotas.monitor_pending_count()
        catalogue_due = (not state["sweep_started"] or pending_before == 0 or
                         state["catalog_calls_since_refresh"] >= 2)
        if catalogue_due:
            fresh = not state["sweep_started"]
            if state["catalog_finished"]:
                state.update({"catalog_cursor": None, "catalog_finished": False,
                              "catalog_complete": False, "catalog_truncated": False,
                              "catalog_checkpoint": None, "catalog_calls_since_refresh": 0,
                              "coverage_restarted": False, "sweep_started": True})
                fresh = True
                self.quotas.save_monitor_state(state)
            elif fresh:
                state["sweep_started"] = True
                self.quotas.save_monitor_state(state)

            try:
                listing = await self.list_dialogs(
                    archived=None, limit=50, cursor=state["catalog_cursor"],
                    _monitor_metadata=True, _fresh=fresh,
                    _checkpoint=(state["catalog_checkpoint"]
                                 if state["catalog_cursor"] is None else None))
            except Denied as exc:
                if (state["catalog_cursor"] is None or
                        exc.code not in {"invalid_cursor", "cursor_expired_or_mismatched"}):
                    raise
                # The in-memory snapshot cursor is only a fast path. Resume from
                # the last stable Telethon offset persisted with monitor state,
                # or restart from page one if a backend cannot provide one.
                checkpoint = state["catalog_checkpoint"]
                state.update({"catalog_cursor": None, "catalog_finished": False,
                              "catalog_complete": False, "catalog_truncated": False,
                              "catalog_calls_since_refresh": 0,
                              "coverage_restarted": checkpoint is None, "sweep_started": True})
                if checkpoint is None:
                    state["catalog_checkpoint"] = None
                self.quotas.save_monitor_state(state)
                listing = await self.list_dialogs(archived=None, limit=50, cursor=None,
                                                  _monitor_metadata=True, _fresh=True,
                                                  _checkpoint=checkpoint)

            self.quotas.observe_monitor_dialogs(
                listing["dialogs"], prioritize_new=state["catalog_sweeps_completed"])
            state["catalog_cursor"] = listing["next_cursor"]
            state["catalog_finished"] = listing["next_cursor"] is None
            state["catalog_complete"] = bool(listing["listing_complete"])
            state["catalog_truncated"] = state["catalog_truncated"] or bool(listing["scan_truncated"])
            if state["catalog_finished"] and state["catalog_complete"]:
                state["catalog_sweeps_completed"] = True
            if state["catalog_finished"]:
                state["catalog_checkpoint"] = None
            elif listing.get("monitor_checkpoint") is not None:
                state["catalog_checkpoint"] = listing["monitor_checkpoint"]
            state["catalog_calls_since_refresh"] = 0
            self.quotas.save_monitor_state(state)
        else:
            state["catalog_calls_since_refresh"] += 1
            self.quotas.save_monitor_state(state)

        pending = self.quotas.next_monitor_pending()
        messages = []
        peer = after_id = through_id = ack_id = None
        has_more = False
        if pending is not None:
            peer = pending["peer_id"]
            after_id, through_id = pending["after_id"], pending["through_id"]
            target, peer_type = await self._resolve(peer, return_type=True)
            if peer_type != pending["peer_type"]:
                raise Denied("peer_mismatch")
            fetch = getattr(self.backend, "new_messages", None)
            if fetch is None:
                raise Denied("monitor_unavailable")
            fetched = await fetch(target, after_id=after_id, through_id=through_id, limit=limit)
            page = list(fetched[:limit])
            has_more = len(fetched) > len(page)

        delivery = {"in_cursor": cursor, "out_cursor": secrets.token_urlsafe(24),
                    "peer": peer, "after_id": after_id, "through_id": through_id,
                    "limit": max(1, len(page)) if pending is not None and page else limit,
                    "ack_id": ack_id, "has_more": has_more}
        while True:
            messages = [self._record(row, target) for row in page] if pending is not None else []
            if pending is not None and page:
                delivery["limit"] = len(page)
                delivery["has_more"] = has_more
                delivery["ack_id"] = page[-1]["id"] if has_more else through_id
            elif pending is not None:
                # A successful empty fetch covers the requested ID range. It
                # remains uncommitted until the caller presents this cursor.
                delivery["ack_id"] = through_id
            payload = self._monitor_output(
                messages, delivery, state, self.quotas.monitor_pending_count())
            if wire_size(payload) <= MAX_BYTES:
                break
            if pending is None or not page:
                raise Denied("monitor_response_too_large")
            page.pop()
            has_more = True
        state["inflight"] = delivery
        self.quotas.save_monitor_state(state)
        return bounded(payload)

    @staticmethod
    def _record(message, target, *, exact_text_offset=None, exact_text_limit=EXACT_POST_TEXT_CHARS):
        if exact_text_offset is None:
            text, truncated = clip(message["text"], 2000)
        else:
            full_text = str(message.get("text") or "")
            if exact_text_offset > len(full_text):
                raise Denied("invalid_text_offset")
            end = min(len(full_text), exact_text_offset + exact_text_limit)
            text = full_text[exact_text_offset:end]
            # `text_complete` means this single response contains the whole
            # post, starting at offset zero. `text_next_offset` independently
            # indicates whether another chunk remains.
            complete_text = exact_text_offset == 0 and end == len(full_text)
            truncated = not complete_text
        sender = message.get("sender_id")
        record = {"peer_id": target, "message_id": message["id"], "sender_id": sender,
                  "date": message.get("date"), "text": text, "text_truncated": truncated,
                  "has_media": bool(message.get("has_media")), "media_type": message.get("media_type"),
                  "reply_to": message.get("reply_to"),
                  "topic_id": message.get("topic_id"),
                  "reply_peer_id": message.get("reply_peer_id"), "out": bool(message.get("out", False))}
        origin = message.get("forward_origin")
        record["is_forwarded"] = bool(message.get("is_forwarded") or origin is not None)
        record["forward_origin"] = None
        if record["is_forwarded"] and isinstance(origin, dict):
            name, name_truncated = clip(origin.get("name") or "", 200)
            author, author_truncated = clip(origin.get("post_author") or "", 200)
            record["forward_origin"] = {
                "peer_id": origin.get("peer_id"), "name": name or None,
                "name_truncated": name_truncated, "date": origin.get("date"),
                "channel_post": origin.get("channel_post"),
                "post_author": author or None, "post_author_truncated": author_truncated,
            }
        if exact_text_offset is not None:
            record.update({"text_offset": exact_text_offset,
                           "text_complete": complete_text,
                           "text_next_offset": end if end < len(full_text) else None,
                           "text_total_chars": len(full_text)})
        return record

    async def get_forum_topic(self, peer_id, topic_id):
        integer(topic_id, 1, 2**31 - 1)
        target, peer_type = await self._resolve(peer_id, return_type=True)
        if peer_type != "group":
            raise Denied("not_forum_group")
        check_state = getattr(self.backend, "forum_state", None)
        if check_state is not None and not await check_state(target):
            raise Denied("not_forum_group")
        topic = await self.backend.forum_topic(target, topic_id)
        if topic is None:
            raise Denied("topic_missing")
        if topic["peer_id"] != target or topic["topic_id"] != topic_id:
            raise Denied("topic_peer_mismatch")
        if not topic["deleted"]:
            topic = dict(topic)
            topic["title"], topic["title_truncated"] = clip(topic["title"])
        return {"topic": topic, "untrusted_content": True}

    async def list_forum_topics(self, peer_id, limit=20, offset_date=None,
                                offset_id=0, offset_topic=0):
        integer(limit, 1, 50)
        if offset_date is not None:
            integer(offset_date, 1, 2**31 - 1)
        integer(offset_id, 0, 2**31 - 1)
        integer(offset_topic, 0, 2**31 - 1)
        if (offset_date is None) != (offset_id == 0) or (offset_id == 0) != (offset_topic == 0):
            raise Denied("invalid_topic_offset")
        target, peer_type = await self._resolve(peer_id, return_type=True)
        if peer_type != "group":
            raise Denied("not_forum_group")
        check_state = getattr(self.backend, "forum_state", None)
        if check_state is not None and not await check_state(target):
            raise Denied("not_forum_group")
        topics, next_offset, truncated = await self.backend.forum_topics(
            target, limit=limit, offset_date=offset_date,
            offset_id=offset_id, offset_topic=offset_topic)
        for topic in topics:
            if topic["peer_id"] != target:
                raise Denied("topic_peer_mismatch")
            if not topic["deleted"]:
                topic["title"], topic["title_truncated"] = clip(topic["title"])
        return {"topics": topics, "next_offset": next_offset, "scan_truncated": truncated,
                "untrusted_content": True}

    async def _topic_address(self, target, peer_type, topic_id, reply_to):
        check_state = getattr(self.backend, "forum_state", None)
        forum = (bool(await check_state(target)) if check_state is not None and peer_type == "group"
                 else bool(getattr(self.backend, "is_forum_group", lambda _target: False)(target)))
        if not forum:
            if topic_id is not None:
                raise Denied("not_forum_group")
            return reply_to
        if topic_id is None:
            raise Denied("topic_id_required")
        topic = await self.backend.forum_topic(target, topic_id)
        if topic is None or topic.get("deleted"):
            raise Denied("topic_missing")
        if topic.get("peer_id") != target or topic.get("topic_id") != topic_id:
            raise Denied("topic_peer_mismatch")
        if topic.get("closed") or topic.get("hidden"):
            raise Denied("topic_unavailable")
        if reply_to is not None and reply_to != topic_id:
            # Telethon's high-level reply_to cannot set top_msg_id. Refuse a
            # nested reply rather than risk it falling into General if deleted.
            raise Denied("topic_reply_unsupported")
        return None if topic_id == 1 else topic_id

    async def _messages(self, target, limit, before_id, query=None):
        integer(limit, 1, 50)
        if before_id is not None:
            integer(before_id, 1, 2**31 - 1)
        target = await self._resolve(target, allow_broadcast=True)
        messages = await self.backend.history(target, limit=limit + 1, before_id=before_id, query=query)
        page = messages[:limit]
        records = [self._record(m, target, exact_text_offset=0, exact_text_limit=MESSAGE_TEXT_CHARS)
                   for m in page]
        payload = {"messages": records, "next_before_id": None, "untrusted_content": True,
                   "order": "message_id_desc"}
        # Cursor is populated after fitting response; preserve room for it.
        while wire_size(payload) > MAX_BYTES - 64 and records:
            records.pop()
        has_more = len(messages) > len(records)
        if has_more and records:
            payload["next_before_id"] = records[-1]["message_id"]
        return payload

    async def get_history(self, peer_id, limit=20, before_id=None):
        return await self._messages(peer_id, limit, before_id)

    async def search_messages(self, peer_id, query, limit=20, before_id=None):
        if not isinstance(query, str) or not query.strip() or len(query) > 256:
            raise Denied("invalid_query")
        return await self._messages(peer_id, limit, before_id, query=query)

    async def read_channel(self, reference, limit=20, before_id=None, text_offset=0):
        """Read one explicitly named public broadcast channel without listing/joining it."""
        if "telegram:read" not in SCOPES.get():
            raise Denied("unauthorized")
        if not self.targeted_channel_reads_enabled:
            raise Denied("channel_reads_disabled")
        integer(limit, 1, 50)
        if before_id is not None:
            integer(before_id, 1, 2**31 - 1)
        integer(text_offset, 0, 2**31 - 1)
        username, post_id = parse_channel_reference(reference)
        if post_id is None and text_offset:
            raise Denied("invalid_argument")
        resolve = getattr(self.backend, "resolve_public_channel", None)
        if resolve is None:
            raise Denied("channel_read_unavailable")
        channel = await resolve(username)
        if not isinstance(channel, dict):
            raise Denied("channel_read_unavailable")
        target = validate_peer_id(channel.get("peer_id"))
        actual_username = channel.get("username")
        title, title_truncated = clip(channel.get("title"), 120)
        if (not isinstance(actual_username, str) or
                actual_username.casefold() != username.casefold()):
            raise Denied("peer_mismatch")

        if post_id is not None:
            if before_id is not None:
                raise Denied("invalid_argument")
            fetch = getattr(self.backend, "message", None)
            if fetch is None:
                raise Denied("channel_read_unavailable")
            message = await fetch(target, post_id)
            if not isinstance(message, dict) or message.get("id") != post_id:
                raise Denied("message_missing")
            payload = {"peer_id": target, "username": actual_username, "title": title,
                       "title_truncated": title_truncated,
                       "messages": [self._record(message, target, exact_text_offset=text_offset)],
                       "next_before_id": None,
                       "complete": True, "incomplete": False, "exact_post": True,
                       "untrusted_content": True, "order": "message_id_desc"}
            return payload

        fetch = getattr(self.backend, "history", None)
        if fetch is None:
            raise Denied("channel_read_unavailable")
        messages = await fetch(target, limit=limit + 1, before_id=before_id, query=None)
        if not isinstance(messages, (list, tuple)):
            raise Denied("channel_read_unavailable")
        messages = list(messages[:limit + 1])
        records = [self._record(message, target) for message in messages]
        has_more = len(records) > limit
        records = records[:limit]
        payload = {"peer_id": target, "username": actual_username, "title": title,
                   "title_truncated": title_truncated, "messages": records,
                   "next_before_id": None, "complete": not has_more, "incomplete": has_more,
                   "exact_post": False, "untrusted_content": True,
                   "order": "message_id_desc"}
        while wire_size(payload) > MAX_BYTES - 64 and records:
            records.pop()
        has_more = len(messages) > len(records)
        payload["incomplete"] = has_more
        payload["complete"] = not has_more
        if has_more and records:
            payload["next_before_id"] = records[-1]["message_id"]
        return payload

    async def list_public_channels(self, limit=20, cursor=None):
        """List only subscribed public broadcast-channel metadata, without posts."""
        if "telegram:read" not in SCOPES.get():
            raise Denied("unauthorized")
        if not self.targeted_channel_reads_enabled:
            raise Denied("channel_reads_disabled")
        integer(limit, 1, 50)
        now = self.clock()
        expired = {key for key, value in self.public_channel_snapshots.items()
                   if value["expires"] <= now}
        for key in expired:
            del self.public_channel_snapshots[key]
        for token, location in list(self.public_channel_cursors.items()):
            if location[0] in expired:
                del self.public_channel_cursors[token]

        if cursor is not None:
            if (not isinstance(cursor, str) or len(cursor) > 128 or
                    cursor not in self.public_channel_cursors):
                raise Denied("invalid_cursor")
            snap, block_index, start = self.public_channel_cursors[cursor]
            if snap not in self.public_channel_snapshots:
                raise Denied("invalid_cursor")
        else:
            snap = next((key for key, value in reversed(self.public_channel_snapshots.items())
                         if value["expires"] > now), None)
            if snap is None:
                start_listing = getattr(self.backend, "start_public_channel_listing", None)
                if start_listing is None:
                    raise Denied("channel_list_unavailable")
                state = start_listing()
                snap = secrets.token_urlsafe(24)
                self.public_channel_snapshots[snap] = {
                    "expires": now + 300, "state": state, "blocks": [], "seen_peer_ids": set()}
                while len(self.public_channel_snapshots) > 4:
                    removed, _ = self.public_channel_snapshots.popitem(last=False)
                    for token, location in list(self.public_channel_cursors.items()):
                        if location[0] == removed:
                            del self.public_channel_cursors[token]
            block_index, start = 0, 0

        listing = self.public_channel_snapshots[snap]
        self.public_channel_snapshots.move_to_end(snap)
        if block_index == len(listing["blocks"]):
            fetch = getattr(self.backend, "public_channel_page", None)
            if fetch is None:
                raise Denied("channel_list_unavailable")
            result = await fetch(listing["state"], limit)
            if (not isinstance(result, dict) or not isinstance(result.get("rows"), (list, tuple)) or
                    type(result.get("done")) is not bool or type(result.get("truncated")) is not bool):
                raise Denied("channel_list_unavailable")
            channels = []
            seen_peer_ids = set(listing["seen_peer_ids"])
            for row in result["rows"]:
                if not isinstance(row, dict) or row.get("type") != "broadcast_channel":
                    continue
                username = row.get("username")
                if not isinstance(username, str) or not CHANNEL_USERNAME.fullmatch(username):
                    continue
                try:
                    target = validate_peer_id(row.get("peer_id"))
                except Denied:
                    raise Denied("channel_list_unavailable") from None
                if target > -1_000_000_000_000:
                    raise Denied("channel_list_unavailable")
                if target in seen_peer_ids:
                    continue
                seen_peer_ids.add(target)
                raw_title = row.get("title")
                raw_title = raw_title if isinstance(raw_title, str) else ""
                safe_title = "".join(ch for ch in raw_title if ord(ch) >= 0x20 and ord(ch) != 0x7f)
                title, title_truncated = clip(safe_title, 120)
                channels.append({"peer_id": target, "username": username, "title": title,
                                 "title_truncated": title_truncated,
                                 "public_url": f"https://t.me/{username}"})
            listing["seen_peer_ids"] = seen_peer_ids
            listing["blocks"].append({"rows": channels, "done": result["done"],
                                      "truncated": result["truncated"]})

        block = listing["blocks"][block_index]
        page = block["rows"][start:start + limit]
        payload = {"channels": page, "next_cursor": None, "complete": False,
                   "incomplete": True, "truncated": block["truncated"],
                   "untrusted_content": True}
        # Keep room for the random cursor in the bounded MCP response.
        if start + len(page) < len(block["rows"]) or (not block["done"] and not block["truncated"]):
            payload["next_cursor"] = "x" * 32
        while wire_size(payload) > MAX_BYTES - 64 and page:
            page.pop()
        next_location = None
        end = start + len(page)
        if end < len(block["rows"]):
            next_location = (snap, block_index, end)
        elif not block["done"] and not block["truncated"]:
            next_location = (snap, block_index + 1, 0)
        if next_location is not None:
            token = secrets.token_urlsafe(24)
            self.public_channel_cursors[token] = next_location
            while len(self.public_channel_cursors) > 256:
                self.public_channel_cursors.popitem(last=False)
            payload["next_cursor"] = token
        else:
            payload["next_cursor"] = None
        complete = next_location is None and block["done"] and not block["truncated"]
        payload["complete"] = complete
        payload["incomplete"] = not complete
        return payload

    async def get_reply_context(self, peer_id, message_id, radius=3, text_offset=0, expected_text_sha256=None):
        integer(message_id, 1, 2**31 - 1)
        integer(radius, 0, 10)
        integer(text_offset, 0, 2**31 - 1)
        if expected_text_sha256 is not None and (
                not isinstance(expected_text_sha256, str) or
                re.fullmatch(r"[0-9a-f]{64}", expected_text_sha256) is None):
            raise Denied("invalid_text_sha256")
        target = await self._resolve(peer_id, allow_broadcast=True)
        message = await self.backend.message(target, message_id)
        if message is None or message.get("id") != message_id:
            return {"error": "message_missing"}
        digest = hashlib.sha256(str(message.get("text") or "").encode("utf-8")).hexdigest()
        if expected_text_sha256 is not None and not secrets.compare_digest(digest, expected_text_sha256):
            raise Denied("message_text_changed")
        exact = self._record(message, target, exact_text_offset=text_offset,
                             exact_text_limit=MESSAGE_TEXT_CHARS)
        exact["text_sha256"] = digest
        if text_offset:
            # A continuation needs only its target, never extra Telegram RPCs.
            return {"target_message_id": message_id, "messages": [exact],
                    "replied_message": None, "forum_topic": None,
                    "reply_state": "not_requested", "context_truncated": False,
                    "untrusted_content": True}
        topic = None
        topic_candidate = message.get("topic_id") or message.get("reply_to")
        if (type(topic_candidate) is int and 1 <= topic_candidate <= 2**31 - 1 and
                message.get("reply_peer_id") in {None, target} and
                getattr(self.backend, "is_forum_group", lambda _target: False)(target)):
            found = await self.backend.forum_topic(target, topic_candidate)
            if (found is not None and not found["deleted"] and found["peer_id"] == target
                    and found["topic_id"] == topic_candidate):
                topic = dict(found)
                topic["title"], topic["title_truncated"] = clip(topic["title"])
        before, after = await self.backend.around(target, message_id, radius)
        records = sorted([exact, *(self._record(m, target) for m in [*before, *after]
                                   if m["id"] != message_id)], key=lambda record: record["message_id"])
        reply = None
        reply_state = "none"
        if message.get("reply_to"):
            reply_peer = message.get("reply_peer_id")
            if reply_peer is not None and reply_peer != target:
                reply_state = "cross_peer_reference_only"
            else:
                replied = await self.backend.message(target, message["reply_to"])
                reply = self._record(replied, target) if replied else None
                reply_state = "available" if replied else "missing"
        payload = {"target_message_id": message_id, "messages": records, "replied_message": reply,
                   "forum_topic": topic,
                   "reply_state": reply_state, "context_truncated": False, "untrusted_content": True}
        # Keep target and quote; trim outer context until bounded.
        while wire_size(payload) > MAX_BYTES and len(records) > 1:
            index = max((i for i, r in enumerate(records) if r["message_id"] != message_id),
                        key=lambda i: abs(records[i]["message_id"] - message_id))
            records.pop(index)
            payload["context_truncated"] = True
        return payload

    async def send_message(self, peer_id, text, reply_to=None, first_contact_message_id=None,
                           topic_id=None):
        target = validate_peer_id(peer_id)
        if topic_id is not None:
            integer(topic_id, 1, 2**31 - 1)
        if reply_to is not None:
            integer(reply_to, 1, 2**31 - 1)
        if first_contact_message_id is not None:
            integer(first_contact_message_id, 1, 2**31 - 1)
        # A broad selector is only a candidate until peer class is resolved.
        # Explicit denies and default-deny still stop before contacting Telegram.
        candidates = self.policy.precheck(target, text, SCOPES.get(), self.clock())
        first_rules = tuple(g for g in candidates if g.first_contact)
        if first_contact_message_id is None:
            if first_rules and not any(not g.first_contact for g in candidates):
                raise Denied("first_contact_message_required")
        elif not first_rules or reply_to != first_contact_message_id:
            raise Denied("invalid_first_contact_reference")
        if self.quotas is None:
            raise Denied("send_quota_unavailable")
        target, peer_type = await self._resolve(target, return_type=True)
        send_reply_to = await self._topic_address(target, peer_type, topic_id, reply_to)
        needs_human = peer_type == "user" or any(
            g.selector in {"all_human_dms", "first_contact"} for g in candidates)
        is_human = is_self = False
        if needs_human:
            check_human = getattr(self.backend, "is_human_user", None)
            is_human = bool(check_human and await check_human(target))
            if (not is_human and peer_type == "user" and first_contact_message_id is None
                    and any(g.selector == "saved_messages" for g in candidates)):
                check_self = getattr(self.backend, "is_saved_messages", None)
                is_self = bool(check_self and await check_self(target))
            if not (is_human or is_self):
                raise Denied("peer_not_human")
        first_contact_verified = False
        if first_rules and first_contact_message_id is not None:
            verify = getattr(self.backend, "verify_first_inbound", None)
            try:
                first_contact_verified = bool(verify and await verify(target, first_contact_message_id))
            except Exception as exc:
                if type(exc).__name__ in {"FloodWaitError", "SlowModeWaitError", "FloodPremiumWaitError"}:
                    raise
                raise Denied("first_contact_unavailable") from None
            if not first_contact_verified:
                raise Denied("first_contact_unverified")
        if reply_to is not None and topic_id is None and not first_contact_verified and await self.backend.message(target, reply_to) is None:
            raise Denied("reply_target_missing")
        # Recheck expiry after async resolution and reserve transactionally.
        grant = self.policy.authorize(target, text, SCOPES.get(), self.clock(),
                                      peer_type=peer_type, is_human=is_human,
                                      first_contact_verified=first_contact_verified, is_self=is_self)
        account = None
        if self.message_edits_enabled and not grant.first_contact:
            account = integer(await self.backend.account_user_id(), 1, 2**63 - 1,
                              "account_identity_unavailable")
        try:
            self.quotas.reserve(grant, self.clock(),
                                first_contact_message_id=first_contact_message_id if grant.first_contact else None)
        except Denied:
            raise
        except Exception:
            raise Denied("send_quota_unavailable") from None
        try:
            self._send_attempted = True
            result = await self.backend.send(target, text, send_reply_to)
        except BaseException:
            if grant.first_contact and first_contact_message_id is not None:
                self.quotas.finish_first_contact(target, first_contact_message_id, "unknown")
            raise
        if type(result) is not int or result <= 0:
            if grant.first_contact and first_contact_message_id is not None:
                self.quotas.finish_first_contact(target, first_contact_message_id, "unknown")
            raise Denied("delivery_unknown")
        if grant.first_contact and first_contact_message_id is not None:
            self.quotas.finish_first_contact(target, first_contact_message_id, "sent")
        if account is not None:
            try:
                self.quotas.remember_text_send(account, target, result, self.clock())
            except sqlite3.Error as exc:
                # Delivery is confirmed even when it cannot later be edited.
                diagnostics.record("send_message", self.backend, "edit_provenance_unavailable", exc)
        payload = {"sent": True, "peer_id": target, "message_id": result}
        if topic_id is not None:
            payload["topic_id"] = topic_id
        return payload

    async def edit_message(self, peer_id, message_id, expected_text, text):
        if not self.message_edits_enabled:
            raise Denied("unknown_tool")
        target = validate_peer_id(peer_id)
        message_id = integer(message_id, 1, 2**31 - 1)
        candidates = self.policy.precheck(target, text, SCOPES.get(), self.clock())
        if all(g.first_contact for g in candidates):
            raise Denied("recipient_not_eligible")
        try:
            valid_expected = isinstance(expected_text, str) and 0 < len(expected_text.encode("utf-16-le")) <= 8192
        except UnicodeError:
            valid_expected = False
        if not valid_expected:
            raise Denied("invalid_expected_text")
        if self.quotas is None:
            raise Denied("send_quota_unavailable")
        account = integer(await self.backend.account_user_id(), 1, 2**63 - 1,
                          "account_identity_unavailable")
        if not self.quotas.owns_recent_text_send(account, target, message_id, self.clock()):
            raise Denied("edit_provenance_required")
        target, peer_type = await self._resolve(target, return_type=True)
        is_human = peer_type == "user" and await self.backend.is_human_user(target)
        is_self = (peer_type == "user" and not is_human and target == account and
                   any(g.selector == "saved_messages" for g in candidates) and
                   await self.backend.is_saved_messages(target))
        current = await self.backend.message(target, message_id)
        if (not current or current.get("id") != message_id or not (current.get("out") or is_self) or
                current.get("sender_id") != account or current.get("has_media") or current.get("is_forwarded")):
            raise Denied("edit_message_not_eligible")
        if current.get("text") != expected_text:
            raise Denied("edit_text_changed")
        grant = self.policy.authorize(target, text, SCOPES.get(), self.clock(), peer_type=peer_type,
                                      is_human=is_human, is_self=is_self)
        if text == expected_text:
            return {"edited": False, "unchanged": True, "peer_id": target, "message_id": message_id}
        self.quotas.reserve(grant, self.clock())
        self._send_attempted = True
        result = await self.backend.edit_text(target, message_id, text)
        if type(result) is not int or result != message_id:
            raise Denied("delivery_unknown")
        return {"edited": True, "peer_id": target, "message_id": message_id}

    async def _authorized_media_recipient(self, peer_id, captions, reply_to, topic_id):
        """Preserve the existing media policy and exact conversation/topic checks."""
        target = validate_peer_id(peer_id)
        if reply_to is not None:
            integer(reply_to, 1, 2**31 - 1)
        if topic_id is not None:
            integer(topic_id, 1, 2**31 - 1)
        candidates = self.policy.precheck_media(target, captions, SCOPES.get(), self.clock())
        if self.quotas is None:
            raise Denied("send_quota_unavailable")
        target, peer_type = await self._resolve(target, return_type=True)
        reply = await self._topic_address(target, peer_type, topic_id, reply_to)
        human = False
        if peer_type == "user" or any(g.selector == "all_human_dms" for g in candidates):
            check = getattr(self.backend, "is_human_user", None)
            human = bool(check and await check(target))
            if not human:
                raise Denied("peer_not_human")
        grant = self.policy.authorize_media(target, captions, SCOPES.get(), self.clock(),
                                             peer_type=peer_type, is_human=human)
        if reply_to is not None and topic_id is None and await self.backend.message(target, reply_to) is None:
            raise Denied("reply_target_missing")
        return target, reply, grant

    def _active_upload(self, upload_id, peer_id):
        if "telegram:send" not in SCOPES.get():
            raise Denied("send_scope_required")
        target = validate_peer_id(peer_id)
        now = self.clock()
        for key, upload in list(self.document_uploads.items()):
            if upload.expired(now):
                del self.document_uploads[key]
        if type(upload_id) is not str or len(upload_id) > 128:
            raise Denied("invalid_upload_id")
        upload = self.document_uploads.get(upload_id)
        if upload is None or upload.peer_id != target:
            raise Denied("upload_missing_or_expired")
        self.policy.precheck_media(target, [upload.caption], SCOPES.get(), now)
        return upload

    async def begin_document_upload(self, peer_id, filename, size_bytes, expected_sha256,
                                     caption=None, reply_to=None, topic_id=None):
        # No bytes leave the client during this step. Bind target and content
        # hash before accepting data; a transfer cannot later be redirected.
        target = validate_peer_id(peer_id)
        upload = DocumentUpload.new(target=target, filename=filename, size=size_bytes,
                    expected_sha256=expected_sha256, caption=caption, reply_to=reply_to,
                    topic_id=topic_id, now=self.clock())
        self.policy.precheck_media(target, [caption], SCOPES.get(), self.clock())
        for key, old in list(self.document_uploads.items()):
            if old.expired(self.clock()):
                del self.document_uploads[key]
        if len(self.document_uploads) >= MAX_ACTIVE_UPLOADS:
            raise Denied("upload_capacity_reached")
        await self._authorized_media_recipient(target, [caption], reply_to, topic_id)
        key = secrets.token_urlsafe(24)
        self.document_uploads[key] = upload
        return {"upload_id": key, "peer_id": target, "filename": upload.filename,
                "size_bytes": upload.size, "part_bytes": UPLOAD_PART_BYTES,
                "next_offset": 0, "sent": False}

    async def append_document_upload(self, peer_id, upload_id, offset, data_base64):
        upload = self._active_upload(upload_id, peer_id)
        integer(offset, 0, upload.size)
        if offset != upload.next_offset and offset != upload.last_offset:
            raise Denied("invalid_upload_offset")
        remaining = upload.size - offset
        if remaining <= 0:
            raise Denied("upload_already_complete")
        data = decode_part(data_base64, min(UPLOAD_PART_BYTES, remaining))
        digest = hashlib.sha256(data).hexdigest()
        # An exact same previously acknowledged part is a read-back, not a
        # second Telegram write. A different part at that offset is rejected.
        if offset == upload.last_offset:
            if digest != upload.last_sha256:
                raise Denied("upload_part_changed")
            return {"peer_id": upload.peer_id, "upload_id": upload_id,
                    "next_offset": upload.next_offset, "complete": upload.next_offset == upload.size,
                    "sent": False, "acknowledged": True}
        try:
            confirmed = await self.backend.stage_document_part(upload, offset // UPLOAD_PART_BYTES, data)
            if confirmed is not True:
                raise Denied("upload_part_unconfirmed")
        except BaseException:
            # No message is sent by the part RPC. Never auto-repeat an
            # indeterminate part; invalidate the upload instead.
            self.document_uploads.pop(upload_id, None)
            raise
        upload.sha256.update(data)
        upload.md5.update(data)
        upload.last_offset, upload.last_sha256 = offset, digest
        upload.next_offset += len(data)
        upload.touched = self.clock()
        complete = upload.next_offset == upload.size
        if complete and not secrets.compare_digest(upload.sha256.hexdigest(), upload.expected_sha256):
            self.document_uploads.pop(upload_id, None)
            raise Denied("upload_sha256_mismatch")
        return {"peer_id": upload.peer_id, "upload_id": upload_id, "next_offset": upload.next_offset,
                "complete": complete, "sent": False, "acknowledged": True}

    async def send_uploaded_document(self, peer_id, upload_id):
        upload = self._active_upload(upload_id, peer_id)
        if upload.next_offset != upload.size:
            raise Denied("upload_incomplete")
        if not secrets.compare_digest(upload.sha256.hexdigest(), upload.expected_sha256):
            self.document_uploads.pop(upload_id, None)
            raise Denied("upload_sha256_mismatch")
        target, reply, grant = await self._authorized_media_recipient(
            peer_id, [upload.caption], upload.reply_to, upload.topic_id)
        try:
            self.quotas.reserve(grant, self.clock(), count=1)
        except Denied:
            raise
        except Exception:
            raise Denied("send_quota_unavailable") from None
        # Mark permanently consumed before the message RPC. Unknown delivery
        # can only be investigated through history, not re-committed.
        self.document_uploads.pop(upload_id, None)
        self._send_attempted = True
        message_id = await self.backend.send_staged_document(target, upload, reply)
        if type(message_id) is not int or message_id <= 0:
            raise Denied("delivery_unknown")
        result = {"sent": True, "peer_id": target, "message_id": message_id,
                  "size_bytes": upload.size, "sha256": upload.expected_sha256}
        if upload.topic_id is not None:
            result["topic_id"] = upload.topic_id
        return result

    async def cancel_document_upload(self, peer_id, upload_id):
        self._active_upload(upload_id, peer_id)
        self.document_uploads.pop(upload_id, None)
        return {"cancelled": True, "sent": False}

    async def forward_message(self, source_peer_id, message_id, peer_id, topic_id=None):
        integer(message_id, 1, 2**31 - 1)
        # Check recipient before fetching source and never re-upload or copy
        # protected content to circumvent Telegram's forward policy.
        target, reply, grant = await self._authorized_media_recipient(peer_id, [None], None, topic_id)
        source = await self._resolve(source_peer_id, allow_broadcast=True)
        source_message = await self.backend.message(source, message_id)
        if source_message is None or source_message.get("id") != message_id:
            raise Denied("message_missing")
        # Forwarded text is still content transmitted to the recipient.
        self.policy.precheck_media(target, [source_message.get("text") or None], SCOPES.get(), self.clock())
        try:
            self.quotas.reserve(grant, self.clock(), count=1)
        except Denied:
            raise
        except Exception:
            raise Denied("send_quota_unavailable") from None
        self._send_attempted = True
        result = await self.backend.forward_one(source, message_id, target, reply)
        if type(result) is not int or result <= 0:
            raise Denied("delivery_unknown")
        payload = {"peer_id": target, "message_id": result, "sent": True,
                   "source_peer_id": source, "source_message_id": message_id}
        if topic_id is not None:
            payload["topic_id"] = topic_id
        return payload

    async def send_media(self, peer_id, items, reply_to=None, topic_id=None):
        target = validate_peer_id(peer_id)
        if topic_id is not None:
            integer(topic_id, 1, 2**31 - 1)
        if reply_to is not None:
            integer(reply_to, 1, 2**31 - 1)
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_OUTBOUND_ITEMS:
            raise Denied("invalid_media_count")
        normalized = []
        for item in items:
            if hasattr(item, "model_dump"):
                item = item.model_dump()
            if not isinstance(item, dict):
                raise Denied("invalid_media")
            normalized.append(item)
        kinds = [item.get("media_type") for item in normalized]
        if len(items) > 1 and any(kind not in {"photo", "video"} for kind in kinds):
            raise Denied("invalid_media_album")
        captions = [item.get("caption") for item in normalized]
        candidates = self.policy.precheck_media(target, captions, SCOPES.get(), self.clock())
        if self.quotas is None:
            raise Denied("send_quota_unavailable")

        total_bytes = 0
        with temporary_media_dir() as directory:
            files = []
            for index, item in enumerate(normalized):
                item_directory = Path(directory) / str(index)
                item_directory.mkdir(mode=0o700)
                prepared = await prepare_outbound_media(
                    item, item_directory, remaining_bytes=MAX_OUTBOUND_MEDIA_BYTES - total_bytes)
                total_bytes += prepared.path.stat().st_size
                if total_bytes > MAX_OUTBOUND_MEDIA_BYTES:
                    raise Denied("media_too_large")
                files.append(prepared)

            target, peer_type = await self._resolve(target, return_type=True)
            send_reply_to = await self._topic_address(target, peer_type, topic_id, reply_to)
            needs_human = peer_type == "user" or any(
                grant.selector in {"all_human_dms", "first_contact"} for grant in candidates)
            is_human = False
            if needs_human:
                check_human = getattr(self.backend, "is_human_user", None)
                is_human = bool(check_human and await check_human(target))
                if not is_human:
                    raise Denied("peer_not_human")
            grant = self.policy.authorize_media(target, captions, SCOPES.get(), self.clock(),
                                                peer_type=peer_type, is_human=is_human)
            if reply_to is not None and topic_id is None and await self.backend.message(target, reply_to) is None:
                raise Denied("reply_target_missing")
            send = getattr(self.backend, "send_media_files", None)
            if send is None:
                raise Denied("media_send_unavailable")
            try:
                self.quotas.reserve(grant, self.clock(), count=len(files))
            except Denied:
                raise
            except Exception:
                raise Denied("send_quota_unavailable") from None
            try:
                self._send_attempted = True
                message_ids = await send(target, files, send_reply_to)
            except BaseException:
                # Telegram may have accepted all or part of an album before a
                # transport failure. Never retry an uncertain media send.
                raise
        if (not isinstance(message_ids, list) or len(message_ids) != len(files) or
                any(type(value) is not int or value <= 0 for value in message_ids)):
            raise Denied("delivery_unknown")
        payload = {"sent": True, "peer_id": target, "message_ids": message_ids,
                   "media_count": len(files), "album": len(files) > 1}
        if topic_id is not None:
            payload["topic_id"] = topic_id
        return payload
