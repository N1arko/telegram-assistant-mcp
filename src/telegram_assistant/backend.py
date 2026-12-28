"""Telethon adapter: explicit reads and policy-guarded text/media sends."""
from __future__ import annotations

import time
import os
from collections import OrderedDict
from dataclasses import dataclass, field
from . import diagnostics
from .security import Denied


class _PageBoundary(Exception):
    pass


class _DialogBudget:
    """Per-listing proxy: at most one bounded catalogue RPC per tool call."""
    def __init__(self, backend):
        self.backend = backend
        self.remaining = 0
        self.limit = 1
        self.scanned = 0
        self.terminal = False
        self.truncated = False
    def __getattr__(self, name):
        return getattr(self.backend.client, name)
    async def __call__(self, request):
        from telethon import functions, types
        if not isinstance(request, functions.messages.GetDialogsRequest):
            raise Denied('unexpected_dialog_rpc')
        if self.remaining <= 0:
            raise _PageBoundary
        self.remaining -= 1
        request.limit = self.limit
        await self.backend.activate()
        result = await self.backend.client(request)
        if not isinstance(result, (types.messages.Dialogs, types.messages.DialogsSlice)):
            raise Denied('invalid_dialog_response')
        # Some API pages may also contain pinned entries. Hard-cap processing
        # rather than accepting an unexpectedly huge response vector.
        if any(len(getattr(result, name)) > 200 for name in ('dialogs','messages','users','chats')):
            raise Denied('dialog_batch_overflow')
        if len(result.dialogs) > 5000 - self.scanned:
            result.dialogs = result.dialogs[:5000 - self.scanned]
            self.truncated = True
        self.scanned += len(result.dialogs)
        self.terminal = not self.truncated and (not isinstance(result, types.messages.DialogsSlice) or len(result.dialogs) < request.limit)
        return result


@dataclass
class DialogListing:
    iterator: object
    budget: _DialogBudget
    archived: bool | None
    exhausted: bool = False
    truncated: bool = False
    # If a FloodWait lands after some raw dialog rows were consumed, preserve
    # only public channel identity metadata so a retry doesn't skip them.
    pending_public_rows: list = field(default_factory=list)


class TelethonBackend:
    def __init__(self, client, *, activate=None, read_only_broadcast_channel=None):
        self.client = client
        self.peers = OrderedDict()
        self.peer_seen = {}
        self._activate = activate
        # One immutable (marked_peer_id, exact_username) exception to the
        # personal/group-only surface. Production wires exactly one owner-
        # verified channel here; a missing value keeps the old behavior.
        self.read_only_broadcast_channel = read_only_broadcast_channel

    async def activate(self):
        if self._activate is not None:
            await self._activate()

    @staticmethod
    def kind(entity):
        from telethon.tl.types import User, Chat, Channel
        if isinstance(entity, User):
            return "user"
        if isinstance(entity, Chat) or (isinstance(entity, Channel) and (entity.megagroup or entity.gigagroup)):
            return "group"
        if isinstance(entity, Channel) and entity.broadcast:
            return "broadcast_channel"
        return "channel"

    def _is_allowed_broadcast(self, target, entity):
        if entity is None or self.read_only_broadcast_channel is None:
            return False
        allowed_peer_id, allowed_username = self.read_only_broadcast_channel
        username = getattr(entity, "username", None)
        return (target == allowed_peer_id and self.kind(entity) == "broadcast_channel" and
                isinstance(username, str) and username.casefold() == allowed_username.casefold() and
                getattr(entity, "creator", False) is True)

    def start_dialogs(self, archived, checkpoint=None):
        # Retain the pinned SDK iterator's offsets/seen set, but constrain each
        # catalogue fetch through a per-listing proxy. Never collect all dialogs.
        budget = _DialogBudget(self)
        options = {}
        if checkpoint is not None:
            from datetime import datetime, timezone
            from telethon import types
            peer_kind = checkpoint.get("peer_kind")
            peer_id = checkpoint.get("peer_id")
            access_hash = checkpoint.get("access_hash")
            if peer_kind == "user":
                offset_peer = types.InputPeerUser(peer_id, access_hash)
            elif peer_kind == "channel":
                offset_peer = types.InputPeerChannel(peer_id, access_hash)
            elif peer_kind == "chat":
                offset_peer = types.InputPeerChat(peer_id)
            elif peer_kind == "self":
                offset_peer = types.InputPeerSelf()
            else:
                raise Denied("monitor_state_unavailable")
            offset_date = (datetime.fromtimestamp(checkpoint["offset_date"], timezone.utc)
                           if checkpoint["offset_date"] else None)
            options = {"offset_date": offset_date, "offset_id": checkpoint["offset_id"],
                       "offset_peer": offset_peer, "ignore_pinned": True}
        iterator = self.client.iter_dialogs(limit=None, archived=archived, **options).__aiter__()
        iterator.client = budget
        return DialogListing(iterator, budget, archived)

    def start_public_channel_listing(self):
        """Start a separate, bounded view of subscribed public broadcasts."""
        return self.start_dialogs(archived=None)

    @staticmethod
    def dialog_checkpoint(state):
        """Return a small durable SDK offset, never a message body or entity cache."""
        from telethon import types
        # Pinned responses can exceed request.limit. The iterator may still have
        # buffered dialogs beyond the page returned to the caller; its request
        # then points past those unseen rows, so only persist at a clean seam.
        if state.iterator.buffer is None or state.iterator.index < len(state.iterator.buffer):
            return None
        request = getattr(state.iterator, "request", None)
        if request is None or not request.offset_id or request.offset_peer is None:
            return None
        peer = request.offset_peer
        if isinstance(peer, types.InputPeerUser):
            peer_kind, peer_id, access_hash = "user", peer.user_id, peer.access_hash
        elif isinstance(peer, types.InputPeerChannel):
            peer_kind, peer_id, access_hash = "channel", peer.channel_id, peer.access_hash
        elif isinstance(peer, types.InputPeerChat):
            peer_kind, peer_id, access_hash = "chat", peer.chat_id, None
        elif isinstance(peer, types.InputPeerSelf):
            peer_kind, peer_id, access_hash = "self", None, None
        else:
            return None
        offset_date = request.offset_date
        return {"offset_id": int(request.offset_id),
                "offset_date": int(offset_date.timestamp()) if offset_date else 0,
                "peer_kind": peer_kind, "peer_id": peer_id, "access_hash": access_hash}

    def _remember(self, entity):
        from telethon.utils import get_peer_id
        target = get_peer_id(entity)
        self.peers[target] = entity
        self.peers.move_to_end(target)
        self.peer_seen[target] = time.monotonic()
        while len(self.peers) > 5000:
            old, _ = self.peers.popitem(last=False)
            self.peer_seen.pop(old, None)
        return target

    @staticmethod
    def _scrub_dialog(item):
        if item is None:
            return
        item.message = None
        item.draft = None
        if hasattr(item.dialog, 'draft'):
            item.dialog.draft = None

    @classmethod
    def _scrub(cls, iterator, current=None):
        # SDK Dialog objects contain last-message/draft text. Offsets have
        # already been calculated; retain metadata/entities, never these texts.
        cls._scrub_dialog(current)
        for item in iterator.buffer or ():
            cls._scrub_dialog(item)

    async def dialog_page(self, state, limit):
        from telethon.utils import get_peer_id
        rows = []
        state.budget.remaining = 1
        state.budget.limit = min(limit, 5000 - state.budget.scanned)
        if state.exhausted or state.budget.limit <= 0:
            state.truncated |= not state.exhausted
            return {'rows': [], 'done': True, 'truncated': state.truncated}
        # Limit consumed raw entries too. Excluded broadcast/unknown records
        # cannot trigger an unbounded fill-the-page loop.
        for _ in range(limit):
            dialog = None
            try:
                dialog = await state.iterator.__anext__()
            except _PageBoundary:
                break
            except StopAsyncIteration:
                state.exhausted = True
                state.truncated |= not state.budget.terminal
                break
            finally:
                self._scrub(state.iterator)
            try:
                entity = dialog.entity
                kind = self.kind(entity)
                target = get_peer_id(entity)
                if ((kind not in {'user','group'} and not self._is_allowed_broadcast(target, entity)) or
                        (state.archived is not None and bool(dialog.archived) != state.archived)):
                    continue
                target = self._remember(entity)
                title = getattr(entity, "title", None) or " ".join(
                    x for x in (getattr(entity, "first_name", None), getattr(entity, "last_name", None)) if x)
                message = getattr(dialog, "message", None)
                message_id = getattr(message, "id", None)
                if type(message_id) is not int:
                    message_id = getattr(dialog.dialog, "top_message", None)
                if type(message_id) is not int or not 0 <= message_id < 2**31:
                    message_id = None
                read_inbox_max_id = getattr(dialog.dialog, "read_inbox_max_id", None)
                if type(read_inbox_max_id) is not int or not 0 <= read_inbox_max_id < 2**31:
                    read_inbox_max_id = 0
                latest_date = getattr(dialog, "date", None)
                latest_date = latest_date.isoformat() if callable(getattr(latest_date, "isoformat", None)) else None
                rows.append({"peer_id": target, "type": kind, "title": title,
                             "archived": bool(dialog.archived), "unread": dialog.unread_count or 0,
                             "latest_message_id": message_id,
                             "latest_message_date": latest_date,
                             "read_inbox_max_id": read_inbox_max_id})
            finally:
                self._scrub_dialog(dialog)
        if state.iterator.left <= 0:
            state.exhausted = True
        state.truncated |= state.budget.truncated
        if state.budget.scanned >= 5000 and not state.exhausted:
            state.truncated = True
        return {'rows': rows, 'done': state.exhausted or state.truncated, 'truncated': state.truncated}

    async def public_channel_page(self, state, limit):
        """Return only public broadcast identity metadata from one dialog RPC page.

        Telethon's GetDialogs response also carries top-message fields. Scrub
        message bodies immediately and never inspect or return unread counters,
        last-message IDs/dates, or draft contents here.
        """
        from telethon.utils import get_peer_id

        rows = []
        pending = state.pending_public_rows
        if pending:
            rows = pending[:limit]
            state.pending_public_rows = pending[limit:]
            return {'rows': rows, 'done': state.exhausted and not state.pending_public_rows,
                    'truncated': state.truncated}
        state.budget.remaining = 1
        state.budget.limit = min(limit, 5000 - state.budget.scanned)
        if state.exhausted or state.budget.limit <= 0:
            state.truncated |= not state.exhausted
            return {'rows': rows, 'done': True, 'truncated': state.truncated}
        try:
            for _ in range(limit):
                dialog = None
                try:
                    dialog = await state.iterator.__anext__()
                except _PageBoundary:
                    break
                except StopAsyncIteration:
                    state.exhausted = True
                    state.truncated |= not state.budget.terminal
                    break
                finally:
                    self._scrub(state.iterator)
                try:
                    entity = dialog.entity
                    if (self.kind(entity) != 'broadcast_channel' or
                            getattr(entity, 'left', False) is True):
                        continue
                    username = getattr(entity, 'username', None)
                    if not isinstance(username, str) or not username:
                        continue
                    rows.append({'peer_id': get_peer_id(entity), 'type': 'broadcast_channel',
                                 'username': username, 'title': getattr(entity, 'title', None) or ''})
                finally:
                    self._scrub_dialog(dialog)
        except BaseException:
            # The SDK iterator has advanced past rows already yielded. Keep
            # those names in the in-memory listing state before propagating a
            # FloodWait or cancellation; a retry drains them before another RPC.
            state.pending_public_rows = rows
            raise
        if state.iterator.left <= 0:
            state.exhausted = True
        state.truncated |= state.budget.truncated
        if state.budget.scanned >= 5000 and not state.exhausted:
            state.truncated = True
        return {'rows': rows, 'done': state.exhausted or state.truncated,
                'truncated': state.truncated}

    async def resolve(self, target):
        from telethon import functions, types
        from telethon.utils import get_peer_id
        # A marked Channel ID can identify a supergroup as well as a broadcast.
        # Cached broadcasts can be rejected before activation; unknown IDs use
        # the existing bounded membership lookup before their type is trusted.
        entity = self.peers.get(target)
        fresh = entity is not None and time.monotonic() - self.peer_seen.get(target, 0) <= 300
        if entity is not None and self.kind(entity) not in {'user','group'} and not self._is_allowed_broadcast(target, entity):
            raise Denied('peer_not_in_dialogs')
        await self.activate()
        diagnostics.stage("resolve_peer")
        if not fresh:
            # Targeted membership check. History/search never cause a hidden
            # complete catalogue scan, including for a peer from an older page.
            try:
                resolved = await self.client.get_input_entity(target)
            except (ValueError, TypeError):
                raise Denied('peer_not_in_dialogs') from None
            result = await self.client(functions.messages.GetPeerDialogsRequest([types.InputDialogPeer(resolved)]))
            entities = {get_peer_id(e): e for e in [*result.users, *result.chats]}
            matching = [d for d in result.dialogs if get_peer_id(d.peer) == target and getattr(d,'top_message',0) > 0]
            entity = entities.get(target)
            kind = self.kind(entity) if entity is not None else None
            if (not matching or entity is None or
                    (kind not in {'user','group'} and not self._is_allowed_broadcast(target, entity))):
                raise Denied('peer_not_in_dialogs')
            self._remember(entity)
        else:
            resolved = await self.client.get_input_entity(entity)
        if ((isinstance(resolved, types.InputPeerSelf) and not getattr(entity, 'is_self', False)) or
                (not isinstance(resolved, types.InputPeerSelf) and get_peer_id(resolved) != target)):
            raise Denied("peer_mismatch")
        # Resolve entity by stable ID; never username/phone/fuzzy matching.
        kind = self.kind(entity)
        if kind not in {'user','group'} and not self._is_allowed_broadcast(target, entity):
            raise Denied('peer_not_in_dialogs')
        return target, kind

    async def is_human_user(self, target):
        """Return true only for a resolved, non-bot, non-self Telegram user."""
        entity = self.peers.get(target)
        return (entity is not None and self.kind(entity) == "user" and
                not getattr(entity, "bot", False) and not getattr(entity, "is_self", False) and
                not getattr(entity, "min", False) and
                not getattr(entity, "deleted", False))

    async def is_saved_messages(self, target):
        """Trust Telegram's resolved self flag, never the chat title or caller."""
        from telethon import types
        entity = self.peers.get(target)
        if (not isinstance(entity, types.User) or entity.id != target or
                not entity.is_self or entity.bot or entity.min or entity.deleted):
            return False
        return isinstance(await self.client.get_input_entity(entity), types.InputPeerSelf)

    async def verify_first_inbound(self, target, message_id):
        """Bind first-contact eligibility to a real inbound message and current oldest history.

        Telegram cannot reveal messages that were deleted remotely. This checks
        only currently available history and fails closed if either lookup is
        absent or malformed.
        """
        from telethon.utils import get_peer_id
        entity = self.peers.get(target)
        if (entity is None or self.kind(entity) != "user" or
                getattr(entity, "bot", False) or getattr(entity, "is_self", False) or
                getattr(entity, "min", False) or get_peer_id(entity) != target or
                getattr(entity, "deleted", False)):
            return False
        message = await self.client.get_messages(entity, ids=message_id)
        if (message is None or message.id != message_id or getattr(message, "out", True) or
                getattr(message, "sender_id", None) != entity.id):
            return False
        earliest = await self.client.get_messages(entity, limit=1, reverse=True)
        if not isinstance(earliest, (list, tuple)) or len(earliest) != 1:
            return False
        first = earliest[0]
        return (first is not None and first.id == message_id and
                not getattr(first, "out", True) and getattr(first, "sender_id", None) == entity.id)

    @staticmethod
    def media_type(message):
        """Return a small, non-content media category for message discovery."""
        if getattr(message, "photo", None) is not None:
            return "photo"
        document = getattr(message, "document", None)
        if document is not None:
            attributes = list(getattr(document, "attributes", ()) or ())
            names = {type(attribute).__name__ for attribute in attributes}
            if "DocumentAttributeSticker" in names:
                return "sticker"
            if "DocumentAttributeAnimated" in names:
                return "animation"
            if "DocumentAttributeVideo" in names:
                return "video"
            audio = next((attribute for attribute in attributes
                          if type(attribute).__name__ == "DocumentAttributeAudio"), None)
            if audio is not None:
                return "voice" if bool(getattr(audio, "voice", False)) else "audio"
            return "document"
        return "other" if getattr(message, "media", None) is not None else None

    @staticmethod
    def forward_origin(message):
        """Only metadata already supplied by Telegram; never resolve the origin."""
        from telethon.utils import get_peer_id
        header = getattr(message, "fwd_from", None)
        if header is None:
            return None
        source = getattr(header, "from_id", None)
        date = getattr(header, "date", None)
        return {"peer_id": get_peer_id(source) if source is not None else None,
                "name": getattr(header, "from_name", None),
                "date": date.isoformat() if date else None,
                "channel_post": getattr(header, "channel_post", None),
                "post_author": getattr(header, "post_author", None)}

    @staticmethod
    def record(message):
        from telethon.utils import get_peer_id
        reply = getattr(message, "reply_to", None)
        reply_peer = getattr(reply, "reply_to_peer_id", None)
        return {"id": message.id, "text": getattr(message, "message", "") or "",
                "date": message.date.isoformat() if message.date else None,
                "sender_id": message.sender_id, "has_media": message.media is not None,
                "media_type": TelethonBackend.media_type(message),
                "out": bool(getattr(message, "out", False)),
                "is_forwarded": getattr(message, "fwd_from", None) is not None,
                "forward_origin": TelethonBackend.forward_origin(message),
                "reply_to": getattr(reply, "reply_to_msg_id", None),
                "topic_id": getattr(reply, "reply_to_top_id", None),
                "reply_peer_id": get_peer_id(reply_peer) if reply_peer else None}

    def _forum_entity(self, target):
        from telethon import types
        entity = self.peers.get(target)
        if (not isinstance(entity, types.Channel) or not entity.megagroup or
                not getattr(entity, "forum", False)):
            raise Denied("not_forum_group")
        return entity

    def is_forum_group(self, target):
        try:
            self._forum_entity(target)
            return True
        except Denied:
            return False

    async def forum_state(self, target):
        """Refresh a supergroup's forum flag before choosing a send address."""
        from telethon import functions, types
        from telethon.utils import get_peer_id
        entity = self.peers.get(target)
        if isinstance(entity, types.Chat):
            return False
        if (not isinstance(entity, types.Channel) or
                not (entity.megagroup or entity.gigagroup)):
            raise Denied("forum_state_unavailable")
        await self.activate()
        result = await self.client(functions.channels.GetFullChannelRequest(channel=entity))
        matching = [item for item in result.chats if get_peer_id(item) == target]
        if not matching or any(
                not isinstance(item, types.Channel) or
                not (item.megagroup or item.gigagroup) for item in matching):
            raise Denied("forum_state_unavailable")
        # Telegram carries the `forum` flag on Channel(min) entities too. The
        # matching full-channel response is fresh; reject identity/type gaps,
        # but do not treat a min entity's known forum flag as unknown.
        # A migrated group can occur more than once in the same response.
        # Every matching entity must carry the same known forum state.
        states = [getattr(item, "forum", None) for item in matching]
        if any(type(state) is not bool for state in states) or len(set(states)) != 1:
            raise Denied("forum_state_unavailable")
        fresh = next((item for item in matching if not item.min), matching[0])
        self._remember(fresh)
        return states[0]

    @staticmethod
    def _topic(target, item):
        from telethon import types
        from telethon.utils import get_peer_id
        if isinstance(item, types.ForumTopicDeleted):
            return {"peer_id": target, "topic_id": item.id, "deleted": True}
        if not isinstance(item, types.ForumTopic) or get_peer_id(item.peer) != target:
            raise Denied("topic_peer_mismatch")
        return {"peer_id": target, "topic_id": item.id, "title": item.title,
                "title_missing": bool(item.title_missing),
                "closed": bool(item.closed), "hidden": bool(item.hidden), "deleted": False,
                "top_message_id": item.top_message,
                "date": item.date.isoformat() if item.date else None}

    async def forum_topic(self, target, topic_id):
        from telethon import functions
        entity = self._forum_entity(target)
        await self.activate()
        result = await self.client(functions.messages.GetForumTopicsByIDRequest(
            peer=entity, topics=[topic_id]))
        rows = [self._topic(target, item) for item in result.topics[:1]]
        return next((row for row in rows if row["topic_id"] == topic_id), None)

    async def forum_topics(self, target, *, limit, offset_date=None, offset_id=0, offset_topic=0):
        from datetime import datetime, timezone
        from telethon import functions
        entity = self._forum_entity(target)
        await self.activate()
        date = datetime.fromtimestamp(offset_date, timezone.utc) if offset_date else None
        result = await self.client(functions.messages.GetForumTopicsRequest(
            peer=entity, q=None, offset_date=date, offset_id=offset_id,
            offset_topic=offset_topic, limit=limit))
        rows = [self._topic(target, item) for item in result.topics[:limit]]
        next_offset = None
        # Telegram may return fewer rows than requested even when more exist.
        # Continue until an empty page rather than inferring completion from count.
        has_more = bool(rows)
        if has_more and not rows[-1]["deleted"]:
            last = rows[-1]
            latest = next((m for m in result.messages[:200] if m is not None and
                           m.id == last["top_message_id"]), None)
            last_date = getattr(latest, "date", None)
            if last_date is not None:
                candidate = {"offset_date": int(last_date.timestamp()),
                             "offset_id": last["top_message_id"],
                             "offset_topic": last["topic_id"]}
                if (candidate["offset_date"], candidate["offset_id"], candidate["offset_topic"]) != (
                        offset_date or 0, offset_id, offset_topic):
                    next_offset = candidate
        return rows, next_offset, has_more and next_offset is None

    async def history(self, target, *, limit, before_id=None, query=None):
        await self.activate()
        diagnostics.stage("history")
        kwargs = {"limit": limit, "offset_id": before_id or 0}
        if query is not None:
            kwargs["search"] = query
        result = await self.client.get_messages(self.peers[target], **kwargs)
        return [self.record(m) for m in result if m is not None]

    async def resolve_public_channel(self, username):
        """Resolve one exact public username; never joins or lists dialogs."""
        from telethon import types
        from telethon.utils import get_peer_id

        await self.activate()
        try:
            entity = await self.client.get_entity(f"@{username}")
        except ValueError:
            raise Denied("channel_not_found") from None
        except Exception as exc:
            name = type(exc).__name__
            if name in {"UsernameInvalidError", "UsernameNotOccupiedError", "ChannelInvalidError"}:
                raise Denied("channel_not_found") from None
            if name in {"ChannelPrivateError", "ChannelPublicGroupNaError"}:
                raise Denied("channel_not_accessible") from None
            raise

        if not isinstance(entity, types.Channel) or self.kind(entity) != "broadcast_channel":
            raise Denied("target_not_broadcast_channel")
        actual_username = getattr(entity, "username", None)
        if not isinstance(actual_username, str) or actual_username.casefold() != username.casefold():
            raise Denied("peer_mismatch")
        target = get_peer_id(entity)
        if self._remember(entity) != target:
            raise Denied("peer_mismatch")
        return {"peer_id": target, "username": actual_username,
                "title": getattr(entity, "title", "") or ""}

    async def new_messages(self, target, *, after_id, through_id, limit):
        """Fetch a bounded oldest-first page inside a fixed message-ID range."""
        await self.activate()
        result = await self.client.get_messages(
            self.peers[target], limit=limit + 1, min_id=after_id,
            max_id=through_id + 1, reverse=True)
        messages = [self.record(m) for m in result if m is not None]
        messages = [m for m in messages if after_id < m["id"] <= through_id]
        return sorted(messages, key=lambda message: message["id"])

    async def message(self, target, message_id):
        await self.activate()
        message = await self.client.get_messages(self.peers[target], ids=message_id)
        return self.record(message) if message else None

    async def fetch_media_file(self, target, message_id, *, kind, destination, max_bytes):
        """Fetch one explicitly requested photo/audio/document attachment to a bounded file."""
        from math import ceil
        from telethon import types
        from .media import MAX_IMAGE_PIXELS

        await self.activate()
        message = await self.client.get_messages(self.peers[target], ids=message_id)
        if message is None or getattr(message, "id", None) != message_id:
            raise Denied("message_missing")

        declared_mime = None
        declared_duration = None
        if kind in {"photo", "original"} and self.media_type(message) == "photo":
            photo = message.photo
            candidates = []
            for size in getattr(photo, "sizes", ()) or ():
                width, height = getattr(size, "w", None), getattr(size, "h", None)
                progressive = getattr(size, "sizes", None)
                file_size = (progressive[-1] if isinstance(progressive, (list, tuple)) and progressive
                             else getattr(size, "size", None))
                if (type(width) is int and type(height) is int and width > 0 and height > 0 and
                        type(file_size) is int and file_size > 0):
                    candidates.append((width * height, size, file_size))
            if not candidates:
                raise Denied("unsupported_image_format")
            if kind == "original":
                # Never silently substitute a smaller preview for an original request.
                candidates = [max(candidates, key=lambda row: row[0])]
            eligible = [row for row in candidates
                        if row[0] <= MAX_IMAGE_PIXELS and row[2] <= max_bytes]
            if not eligible:
                if any(row[0] > MAX_IMAGE_PIXELS for row in candidates):
                    raise Denied("image_too_many_pixels")
                raise Denied("image_too_large")
            _, chosen, declared_size = max(eligible, key=lambda row: row[0])
            location = types.InputPhotoFileLocation(
                id=photo.id, access_hash=photo.access_hash,
                file_reference=photo.file_reference, thumb_size=chosen.type)
            metadata = {"kind": "photo", "size": declared_size,
                        "declared_mime": None, "declared_duration": None}
        elif kind == "audio" and getattr(message, "document", None) is not None:
            document = message.document
            audio_attribute = next((attribute for attribute in getattr(document, "attributes", ())
                                    if isinstance(attribute, types.DocumentAttributeAudio)), None)
            if audio_attribute is None:
                raise Denied("unsupported_audio_format")
            declared_size = getattr(document, "size", None)
            if type(declared_size) is not int or declared_size <= 0:
                raise Denied("audio_too_large")
            if declared_size > max_bytes:
                raise Denied("audio_too_large")
            declared_mime = getattr(document, "mime_type", None)
            declared_duration = getattr(audio_attribute, "duration", None)
            location = document
            metadata = {"kind": "audio", "size": declared_size,
                        "declared_mime": declared_mime, "declared_duration": declared_duration,
                        "voice": bool(getattr(audio_attribute, "voice", False))}
        elif ((kind == "document" and self.media_type(message) == "document") or
              (kind == "original" and getattr(message, "document", None) is not None)):
            document = message.document
            declared_size = getattr(document, "size", None)
            if type(declared_size) is not int or declared_size <= 0:
                raise Denied("document_too_large")
            if declared_size > max_bytes:
                raise Denied("document_too_large")
            location = document
            metadata = {"kind": "document", "size": declared_size,
                        "declared_mime": getattr(document, "mime_type", None)}
        else:
            raise Denied("media_type_unsupported")

        declared_size = metadata["size"]
        total = 0
        try:
            with open(destination, "xb") as output:
                os.fchmod(output.fileno(), 0o600)
                iterator = self.client.iter_download(
                    location, request_size=64 * 1024, chunk_size=64 * 1024,
                    limit=ceil(declared_size / (64 * 1024)), file_size=declared_size)
                async for chunk in iterator:
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        raise Denied("media_download_failed")
                    total += len(chunk)
                    if total > max_bytes or total > declared_size:
                        raise Denied("media_size_mismatch")
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        except Denied:
            raise
        except Exception:
            raise Denied("media_download_failed") from None
        if total != declared_size:
            raise Denied("media_size_mismatch")
        return metadata

    async def original_attachment_reference(self, target, message_id):
        """Resolve the exact current media, without downloading it or exposing access_hash."""
        import hashlib
        import json
        from telethon import types
        from .transfers import MAX_ATTACHMENT_BYTES, safe_download_name
        await self.activate()
        message = await self.client.get_messages(self.peers[target], ids=message_id)
        if message is None or getattr(message, "id", None) != message_id:
            raise Denied("message_missing")
        document = getattr(message, "document", None)
        photo = getattr(message, "photo", None)
        if document is not None:
            media_id = getattr(document, "id", None)
            size = getattr(document, "size", None)
            attribute = next((a for a in getattr(document, "attributes", ())
                              if isinstance(a, types.DocumentAttributeFilename)), None)
            filename = safe_download_name(getattr(attribute, "file_name", None), f"attachment-{message_id}.bin")
            declared = getattr(document, "mime_type", None)
            kind, variant, location = "document", "", document
        elif photo is not None and self.media_type(message) == "photo":
            candidates = []
            for item in getattr(photo, "sizes", ()) or ():
                w, h = getattr(item, "w", None), getattr(item, "h", None)
                progressive = getattr(item, "sizes", None)
                length = progressive[-1] if isinstance(progressive, (list, tuple)) and progressive else getattr(item, "size", None)
                variant = getattr(item, "type", None)
                if (type(w) is int and type(h) is int and w > 0 and h > 0 and
                        type(length) is int and length > 0 and type(variant) is str and variant):
                    candidates.append((w*h, length, variant))
            if not candidates:
                raise Denied("unsupported_image_format")
            _, size, variant = max(candidates)
            media_id = getattr(photo, "id", None)
            location = types.InputPhotoFileLocation(id=photo.id, access_hash=photo.access_hash,
                        file_reference=photo.file_reference, thumb_size=variant)
            filename, declared, kind = f"photo-{message_id}.jpg", "image/jpeg", "photo"
        else:
            raise Denied("media_type_unsupported")
        if type(media_id) is not int or type(size) is not int or not 0 < size <= MAX_ATTACHMENT_BYTES:
            raise Denied("attachment_too_large_or_unavailable")
        # Document/photo IDs plus chosen size/variant identify immutable Telegram media;
        # the digest is a version fingerprint, not a claimed digest of file contents.
        version = hashlib.sha256(json.dumps([target, message_id, kind, media_id, size, variant],
                                            separators=(",", ":")).encode()).hexdigest()
        mime = declared if (isinstance(declared, str) and len(declared) <= 120 and
                            all(32 <= ord(c) < 127 for c in declared)) else "application/octet-stream"
        return {"peer_id": target, "message_id": message_id, "kind": kind,
                "filename": filename, "declared_mime_type": mime, "size_bytes": size,
                "attachment_version": version}, location

    async def original_attachment_info(self, target, message_id):
        metadata, _ = await self.original_attachment_reference(target, message_id)
        return metadata

    async def original_attachment_range(self, target, message_id, *, offset, length, expected_version):
        from hmac import compare_digest
        metadata, location = await self.original_attachment_reference(target, message_id)
        if expected_version is not None and not compare_digest(expected_version, metadata["attachment_version"]):
            raise Denied("attachment_changed")
        size = metadata["size_bytes"]
        if offset >= size:
            raise Denied("invalid_attachment_offset")
        wanted = min(length, size - offset)
        # Telegram supports up to 512 KiB per request. The iterator fetches
        # only this range, not the complete attachment, even for huge documents.
        from math import ceil
        chunk_size = min(512 * 1024, wanted)
        request_size = 512 * 1024
        data = bytearray()
        stream = self.client.iter_download(location, offset=offset,
                    request_size=request_size, chunk_size=chunk_size,
                    limit=ceil(wanted / chunk_size), file_size=size)
        try:
            async for chunk in stream:
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise Denied("media_download_failed")
                remaining = wanted - len(data)
                if remaining <= 0:
                    break
                data.extend(chunk[:remaining])
        finally:
            close = getattr(stream, "close", None) or getattr(stream, "aclose", None)
            if close is not None:
                await close()
        if len(data) != wanted:
            raise Denied("media_size_mismatch")
        return metadata, bytes(data)

    async def stage_document_part(self, upload, part_index, data):
        from telethon.tl.functions.upload import SaveBigFilePartRequest, SaveFilePartRequest
        await self.activate()
        if upload.big:
            request = SaveBigFilePartRequest(upload.telegram_file_id, part_index, upload.parts, data)
        else:
            request = SaveFilePartRequest(upload.telegram_file_id, part_index, data)
        return await self.client(request)

    async def send_staged_document(self, target, upload, reply_to):
        from telethon import types
        await self.activate()
        file = (types.InputFileBig(upload.telegram_file_id, upload.parts, upload.filename)
                if upload.big else types.InputFile(upload.telegram_file_id, upload.parts,
                                                   upload.filename, upload.md5.hexdigest()))
        result = await self.client.send_file(self.peers[target], file, caption=upload.caption or "",
                    reply_to=reply_to, parse_mode=None, force_document=True,
                    mime_type="application/octet-stream",
                    attributes=[types.DocumentAttributeFilename(upload.filename)])
        return getattr(result, "id", None)

    async def forward_one(self, source, message_id, target, topic_root):
        from telethon import functions
        from telethon.helpers import generate_random_long
        await self.activate()
        request = functions.messages.ForwardMessagesRequest(
            from_peer=self.peers[source], id=[message_id], random_id=[generate_random_long()],
            to_peer=self.peers[target], top_msg_id=topic_root)
        result = await self.client(request)
        # Use the pinned client response mapping; do not guess from unrelated updates.
        message = self.client._get_response_message(request, result, self.peers[target])
        if isinstance(message, list) and len(message) == 1:
            message = message[0]
        return getattr(message, "id", None)

    async def around(self, target, message_id, radius):
        await self.activate()
        if radius == 0:
            return [], []
        before = await self.client.get_messages(self.peers[target], limit=radius, max_id=message_id)
        after = await self.client.get_messages(self.peers[target], limit=radius, min_id=message_id, reverse=True)
        return [self.record(m) for m in before], [self.record(m) for m in after]

    async def send(self, target, text, reply_to):
        await self.activate()
        result = await self.client.send_message(self.peers[target], text, parse_mode=None,
                                                link_preview=False, reply_to=reply_to)
        return result.id

    async def account_user_id(self):
        from telethon import types
        await self.activate()
        own = await self.client.get_me(input_peer=True)
        if not isinstance(own, types.InputPeerUser) or own.user_id <= 0:
            raise Denied("account_identity_unavailable")
        return own.user_id

    async def edit_text(self, target, message_id, text):
        await self.activate()
        result = await self.client.edit_message(
            self.peers[target], message_id, text, parse_mode=None, link_preview=False)
        return result.id

    async def send_media_files(self, target, files, reply_to):
        """Send prepared local files; the service owns and removes their temp directory."""
        from telethon import types

        await self.activate()
        entity = self.peers[target]
        captions = [item.caption or "" for item in files]
        if len(files) > 1:
            # Telethon's album path supports photos and videos and applies one
            # caption per item. Documents/stickers are deliberately excluded by
            # Service.send_media because Telethon emits them outside albums.
            result = await self.client.send_file(
                entity, [item.path for item in files], caption=captions,
                reply_to=reply_to, parse_mode=None,
                supports_streaming=any(item.media_type == "video" for item in files))
        else:
            item = files[0]
            attributes = [types.DocumentAttributeFilename(item.filename)]
            kwargs = {
                "caption": captions[0], "reply_to": reply_to, "parse_mode": None,
                "force_document": item.media_type in {"document", "animation", "sticker"},
                "mime_type": item.mime_type, "attributes": attributes,
                "supports_streaming": item.media_type == "video",
                "nosound_video": item.media_type == "animation",
            }
            if item.media_type == "video":
                attributes.append(types.DocumentAttributeVideo(
                    duration=max(1, int(item.duration or 1)), w=item.width, h=item.height,
                    supports_streaming=True,
                    nosound=not item.has_audio))
            elif item.media_type in {"audio", "voice"}:
                attributes.append(types.DocumentAttributeAudio(
                    duration=max(1, int(item.duration or 1)), voice=item.voice))
                kwargs["voice_note"] = item.voice
            elif item.media_type == "animation":
                attributes.append(types.DocumentAttributeAnimated())
            elif item.media_type == "sticker":
                attributes.append(types.DocumentAttributeSticker(
                    alt=item.sticker_emoji, stickerset=types.InputStickerSetEmpty()))
            result = await self.client.send_file(entity, item.path, **kwargs)

        messages = result if isinstance(result, (list, tuple)) else [result]
        ids = []
        for message in messages:
            message_id = getattr(message, "id", None)
            if type(message_id) is not int:
                # The RPC may have succeeded while its result was malformed.
                raise RuntimeError("media_delivery_unknown")
            ids.append(message_id)
        return ids
