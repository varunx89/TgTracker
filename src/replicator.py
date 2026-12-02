"""
Zero-Disk Message Replicator for TgTracker.

Replicates messages from the tracked source group to the destination group via the bot client:
- High-fidelity visual formatting (bold, italic, code, quotes, spoilers, links).
- RAM-only media transmission (BytesIO). Never touches disk or temporary files.
- Strict zero-storage policy: messages, texts, and media are never persisted.
- Preserves reply threading using in-memory integer-only ID mapping.
- Fault-tolerant retries with FloodWait handling, exponential backoff, and graceful fallbacks.
- Album (grouped_id) replication and rate-limit pacing.
- Memory scrubbing after each transmission.
"""

import asyncio
import io
import logging
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, List, Optional, TypeVar
from telethon import TelegramClient
from telethon.errors import (
    BadRequestError,
    FloodWaitError,
    MediaCaptionTooLongError,
    MessageIdInvalidError,
    MessageTooLongError,
    RpcCallFailError,
    RpcMcgetFailError,
    ServerError,
    SlowModeWaitError,
    TimedOutError,
)
from telethon.tl.types import (
    MessageMediaContact,
    MessageMediaDice,
    MessageMediaEmpty,
    MessageMediaGeo,
    MessageMediaGeoLive,
    MessageMediaPoll,
    MessageMediaVenue,
    MessageMediaWebPage,
)

logger = logging.getLogger("TgTracker.Replicator")

MAX_REPLY_CACHE_SIZE = 10000
TELEGRAM_MAX_MESSAGE_LENGTH = 4096
TELEGRAM_MAX_CAPTION_LENGTH = 1024

T = TypeVar("T")

_TRANSIENT_ERRORS = (
    TimeoutError,
    asyncio.TimeoutError,
    ConnectionError,
    OSError,
    ServerError,
    TimedOutError,
    RpcCallFailError,
    RpcMcgetFailError,
)


def _extract_plain_text(value: Any, default: str = "") -> str:
    """Extracts plain string from either a str or Telethon TextWithEntities object."""
    if value is None:
        return default
    if isinstance(value, str):
        return value
    text_attr = getattr(value, "text", None)
    if isinstance(text_attr, str):
        return text_attr
    return str(value)


def _split_text_chunks(text: str, max_len: int = TELEGRAM_MAX_MESSAGE_LENGTH) -> List[str]:
    """Splits long text into chunks of at most max_len characters, preferring newline boundaries."""
    if len(text) <= max_len:
        return [text]
    chunks: List[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= max_len:
            chunks.append(remaining)
            break
        split_at = remaining.rfind("\n", 0, max_len)
        if split_at <= 0:
            split_at = max_len
        chunks.append(remaining[:split_at])
        remaining = remaining[split_at:].lstrip("\n")
    return chunks


class MessageReplicator:
    """
    Handles zero-disk replication of Telegram messages between user client and bot client.
    """

    def __init__(
        self,
        bot_client: TelegramClient,
        destination_chat_id: int,
        replicate_media: bool = True,
        max_media_size_mb: int = 50,
        preserve_replies: bool = True,
        replicate_service_messages: bool = False,
        min_send_interval: float = 0.0,
        max_retries: int = 5,
        max_flood_retries: int = 6,
    ):
        self.bot_client = bot_client
        self.destination_chat_id = destination_chat_id
        self.replicate_media = replicate_media
        self.max_media_size_bytes = max_media_size_mb * 1024 * 1024
        self.preserve_replies = preserve_replies
        self.replicate_service_messages = replicate_service_messages
        self.min_send_interval = max(0.0, float(min_send_interval))
        self.max_retries = max(1, int(max_retries))
        self.max_flood_retries = max(1, int(max_flood_retries))
        self._last_send_monotonic: float = 0.0
        # LRU cache mapping source_message_id -> destination_message_id (integers only)
        self._reply_map: OrderedDict[int, int] = OrderedDict()

    def _record_reply_mapping(self, source_id: int, dest_id: int) -> None:
        """Records source -> destination message ID mapping with strict LRU eviction."""
        if not self.preserve_replies:
            return
        self._reply_map[source_id] = dest_id
        self._reply_map.move_to_end(source_id)
        if len(self._reply_map) > MAX_REPLY_CACHE_SIZE:
            self._reply_map.popitem(last=False)

    def _get_destination_reply_id(self, source_reply_id: Optional[int]) -> Optional[int]:
        """Resolves source reply ID to corresponding destination message ID."""
        if not self.preserve_replies or source_reply_id is None:
            return None
        return self._reply_map.get(source_reply_id)

    async def _pace_send(self) -> None:
        """Enforces minimum interval between consecutive bot sends to prevent FloodWait bursts."""
        if self.min_send_interval <= 0:
            return
        now = time.monotonic()
        elapsed = now - self._last_send_monotonic
        if self._last_send_monotonic > 0 and elapsed < self.min_send_interval:
            await asyncio.sleep(self.min_send_interval - elapsed)

    def _mark_sent(self) -> None:
        self._last_send_monotonic = time.monotonic()

    async def _execute_with_retry(
        self,
        op_name: str,
        msg_id: Optional[int],
        coro_factory: Callable[[], Awaitable[T]],
    ) -> T:
        """
        Executes an async Telegram operation with FloodWait sleep and exponential backoff
        for transient network/server failures.
        """
        transient_attempt = 0
        flood_attempt = 0

        while True:
            await self._pace_send()
            try:
                result = await coro_factory()
                self._mark_sent()
                return result
            except (FloodWaitError, SlowModeWaitError) as e:
                flood_attempt += 1
                wait_seconds = min(int(getattr(e, "seconds", 5)) + 1, 600)
                if flood_attempt > self.max_flood_retries:
                    logger.error(
                        "Exhausted FloodWait retries (%d) during %s for message ID %s",
                        self.max_flood_retries, op_name, msg_id,
                    )
                    raise
                logger.warning(
                    "Telegram rate limit (%s) during %s for message ID %s. Sleeping %ds (attempt %d/%d).",
                    type(e).__name__, op_name, msg_id, wait_seconds, flood_attempt, self.max_flood_retries,
                )
                await asyncio.sleep(wait_seconds)
            except _TRANSIENT_ERRORS as e:
                transient_attempt += 1
                if transient_attempt > self.max_retries:
                    logger.error(
                        "Exhausted transient retries (%d) during %s for message ID %s: %s",
                        self.max_retries, op_name, msg_id, type(e).__name__,
                    )
                    raise
                backoff = min(2 ** (transient_attempt - 1), 30)
                logger.warning(
                    "Transient error (%s) during %s for message ID %s. Retrying in %ds (attempt %d/%d).",
                    type(e).__name__, op_name, msg_id, backoff, transient_attempt, self.max_retries,
                )
                await asyncio.sleep(backoff)

    async def _send_message_safe(
        self,
        msg_id: Optional[int],
        text: str,
        entities: Any = None,
        link_preview: bool = False,
        reply_to: Optional[int] = None,
    ) -> Any:
        """Sends a text message with retry, long-text splitting, entity fallback, and reply fallback."""
        chunks = _split_text_chunks(text, TELEGRAM_MAX_MESSAGE_LENGTH)
        first_sent = None

        for idx, chunk in enumerate(chunks):
            chunk_entities = entities if len(chunks) == 1 else None
            chunk_reply = reply_to if idx == 0 else None

            async def _do_send(c=chunk, ent=chunk_entities, r_to=chunk_reply):
                return await self.bot_client.send_message(
                    entity=self.destination_chat_id,
                    message=c,
                    formatting_entities=ent,
                    link_preview=link_preview if idx == 0 else False,
                    reply_to=r_to,
                )

            try:
                sent = await self._execute_with_retry("send_message", msg_id, _do_send)
            except (MessageIdInvalidError, BadRequestError) as e:
                err_name = type(e).__name__
                # Fallback 1: Drop invalid reply_to or malformed entities
                if chunk_reply is not None and ("REPLY" in str(e).upper() or isinstance(e, MessageIdInvalidError)):
                    logger.warning("Reply target invalid for message ID %s (%s); sending without reply_to.", msg_id, err_name)
                    sent = await self._execute_with_retry(
                        "send_message_no_reply",
                        msg_id,
                        lambda c=chunk, ent=chunk_entities: self.bot_client.send_message(
                            entity=self.destination_chat_id,
                            message=c,
                            formatting_entities=ent,
                            link_preview=link_preview if idx == 0 else False,
                            reply_to=None,
                        ),
                    )
                elif chunk_entities is not None:
                    logger.warning("Entity error for message ID %s (%s); retrying as plain text.", msg_id, err_name)
                    sent = await self._execute_with_retry(
                        "send_message_plain",
                        msg_id,
                        lambda c=chunk, r_to=chunk_reply: self.bot_client.send_message(
                            entity=self.destination_chat_id,
                            message=c,
                            formatting_entities=None,
                            link_preview=link_preview if idx == 0 else False,
                            reply_to=r_to,
                        ),
                    )
                else:
                    raise
            except MessageTooLongError:
                # Shouldn't happen after _split_text_chunks, but handle defensively
                half = len(chunk) // 2
                sent = await self._send_message_safe(msg_id, chunk[:half], None, False, chunk_reply)
                await self._send_message_safe(msg_id, chunk[half:], None, False, None)

            if idx == 0:
                first_sent = sent

        return first_sent

    async def replicate(self, message: Any, user_client: TelegramClient) -> bool:
        """
        Replicates a single message from the source group to the destination group.
        Returns True if replication succeeded (or was intentionally skipped), False on failure.
        Guarantees zero persistent storage and immediate memory cleanup.
        """
        if message is None:
            return True

        source_msg_id = getattr(message, "id", None)
        source_reply_to_id = getattr(message, "reply_to_msg_id", None)
        dest_reply_id = self._get_destination_reply_id(source_reply_to_id)

        try:
            # 0. Service message handling (pin, join, title change, etc.)
            action = getattr(message, "action", None)
            if action is not None and type(action).__name__.startswith("MessageAction"):
                if self.replicate_service_messages:
                    action_name = type(action).__name__.replace("MessageAction", "")
                    sent = await self._send_message_safe(
                        source_msg_id,
                        f"ℹ️ [Service]: {action_name}",
                        reply_to=dest_reply_id,
                    )
                    if sent and hasattr(sent, "id") and source_msg_id is not None:
                        self._record_reply_mapping(source_msg_id, sent.id)
                else:
                    logger.debug("Skipped service message ID %s (%s)", source_msg_id, type(action).__name__)
                return True

            media = getattr(message, "media", None)

            # 1. Link preview / empty media should be replicated as text, NOT downloaded as binary
            if isinstance(media, (MessageMediaWebPage, MessageMediaEmpty)):
                if getattr(message, "text", None) or getattr(message, "message", None):
                    await self._replicate_text_message(
                        message,
                        dest_reply_id,
                        force_link_preview=isinstance(media, MessageMediaWebPage),
                    )
                else:
                    logger.debug("Skipped empty webpage/empty media message ID: %s", source_msg_id)
                return True

            # 2. Media handling
            if media and self.replicate_media:
                await self._replicate_media_message(message, user_client, dest_reply_id)
                return True

            # 3. Text-only message (or media when replicate_media=False and text exists)
            if getattr(message, "text", None) or getattr(message, "message", None):
                await self._replicate_text_message(message, dest_reply_id)
                return True

            # 4. Media-only message when replicate_media=False
            if media and not self.replicate_media:
                sent = await self._send_message_safe(
                    source_msg_id,
                    "📎 [Media skipped by configuration]",
                    reply_to=dest_reply_id,
                )
                if sent and hasattr(sent, "id") and source_msg_id is not None:
                    self._record_reply_mapping(source_msg_id, sent.id)
                return True

            logger.debug("Skipped empty message type for ID: %s", source_msg_id)
            return True

        except Exception as e:
            logger.error("Error replicating message ID %s: %s", source_msg_id, type(e).__name__)
            return False
        finally:
            # Explicit memory hygiene
            del message

    async def replicate_album(self, messages: List[Any], user_client: TelegramClient) -> bool:
        """
        Replicates a media album (messages sharing a grouped_id) in a single batched send_file call.
        Falls back to individual replication if batched album sending fails.
        """
        if not messages:
            return True
        if len(messages) == 1:
            return await self.replicate(messages[0], user_client)

        messages = sorted(messages, key=lambda m: getattr(m, "id", 0))
        first_msg = messages[0]
        dest_reply_id = self._get_destination_reply_id(getattr(first_msg, "reply_to_msg_id", None))

        buffers: List[io.BytesIO] = []
        captions: List[str] = []
        included_msgs: List[Any] = []
        oversized_msgs: List[Any] = []

        try:
            for msg in messages:
                file_obj = getattr(msg, "file", None)
                file_size = getattr(file_obj, "size", 0) if file_obj else 0
                if file_size > self.max_media_size_bytes or not self.replicate_media:
                    oversized_msgs.append(msg)
                    continue

                buf = io.BytesIO()
                try:
                    await self._execute_with_retry(
                        "download_album_media",
                        getattr(msg, "id", None),
                        lambda m=msg, b=buf: user_client.download_media(m, file=b),
                    )
                    if buf.tell() == 0:
                        buf.close()
                        oversized_msgs.append(msg)
                        continue
                    buf.seek(0)
                    buf.name = getattr(file_obj, "name", None) or f"file_{getattr(msg, 'id', 'item')}"
                    buffers.append(buf)
                    captions.append(getattr(msg, "message", None) or getattr(msg, "text", None) or "")
                    included_msgs.append(msg)
                except Exception:
                    buf.close()
                    raise

            if buffers:
                sent_list = await self._execute_with_retry(
                    "send_album",
                    getattr(first_msg, "id", None),
                    lambda: self.bot_client.send_file(
                        entity=self.destination_chat_id,
                        file=list(buffers),
                        caption=list(captions) if any(captions) else None,
                        reply_to=dest_reply_id,
                    ),
                )
                if isinstance(sent_list, list):
                    for src_m, dst_m in zip(included_msgs, sent_list):
                        if hasattr(dst_m, "id") and hasattr(src_m, "id"):
                            self._record_reply_mapping(src_m.id, dst_m.id)
                elif sent_list and hasattr(sent_list, "id") and hasattr(first_msg, "id"):
                    self._record_reply_mapping(first_msg.id, sent_list.id)
                logger.info(
                    "Successfully replicated album (%d items) starting at Source ID: %s",
                    len(included_msgs), getattr(first_msg, "id", None),
                )

            for extra_msg in oversized_msgs:
                await self.replicate(extra_msg, user_client)

            return True

        except Exception as e:
            logger.warning(
                "Album send failed (%s) at Source ID %s; falling back to individual replication.",
                type(e).__name__, getattr(first_msg, "id", None),
            )
            all_ok = True
            for msg in messages:
                ok = await self.replicate(msg, user_client)
                if not ok:
                    all_ok = False
            return all_ok
        finally:
            for buf in buffers:
                try:
                    buf.seek(0)
                    buf.truncate(0)
                    buf.close()
                except Exception:
                    pass
            buffers.clear()

    async def _replicate_text_message(
        self,
        message: Any,
        reply_to_id: Optional[int],
        force_link_preview: bool = False,
    ) -> None:
        """Replicates text message preserving entities and reply threading."""
        text_body = getattr(message, "message", None) or getattr(message, "text", None) or ""
        link_preview = force_link_preview or bool(getattr(message, "web_preview", False))

        sent = await self._send_message_safe(
            msg_id=getattr(message, "id", None),
            text=text_body,
            entities=getattr(message, "entities", None),
            link_preview=link_preview,
            reply_to=reply_to_id,
        )
        if sent and hasattr(sent, "id") and hasattr(message, "id"):
            self._record_reply_mapping(message.id, sent.id)
            logger.info("Successfully replicated text message [Source ID: %s -> Dest ID: %s]", message.id, sent.id)

    async def _replicate_media_message(
        self,
        message: Any,
        user_client: TelegramClient,
        reply_to_id: Optional[int],
    ) -> None:
        """Streams media directly through in-memory BytesIO buffer without touching disk."""
        media = message.media

        # Handle Telegram Polls
        if isinstance(media, MessageMediaPoll):
            await self._replicate_poll(message, reply_to_id)
            return

        # Handle Location / Geo
        if isinstance(media, (MessageMediaGeo, MessageMediaVenue, MessageMediaGeoLive)):
            await self._replicate_geo(message, reply_to_id)
            return

        # Handle Contact
        if isinstance(media, MessageMediaContact):
            await self._replicate_contact(message, reply_to_id)
            return

        # Handle Dice / Darts / Bowling / Slot Machine
        if isinstance(media, MessageMediaDice):
            await self._replicate_dice(message, reply_to_id)
            return

        file_obj = getattr(message, "file", None)

        # Unsupported non-downloadable media (e.g., Game, Invoice, Story, Giveaway)
        if file_obj is None:
            text_fallback = getattr(message, "message", None) or getattr(message, "text", None)
            if text_fallback:
                await self._replicate_text_message(message, reply_to_id)
            else:
                media_name = type(media).__name__.replace("MessageMedia", "")
                sent = await self._send_message_safe(
                    getattr(message, "id", None),
                    f"📎 [Unsupported media: {media_name}]",
                    reply_to=reply_to_id,
                )
                if sent and hasattr(sent, "id") and hasattr(message, "id"):
                    self._record_reply_mapping(message.id, sent.id)
            return

        file_size = getattr(file_obj, "size", 0) or 0

        # Memory overload protection check
        if file_size > self.max_media_size_bytes:
            logger.warning(
                "Media size %s bytes exceeds RAM safety limit %s bytes for message ID %s. "
                "Sending placeholder to protect server memory.",
                file_size, self.max_media_size_bytes, message.id,
            )
            notice = (
                f"⚠️ [TgTracker Notice]: An attachment exceeded the in-memory size threshold "
                f"({self.max_media_size_bytes // (1024*1024)} MB) and was skipped to protect system RAM."
            )
            if getattr(message, "text", None):
                notice = f"{message.text}\n\n{notice}"
            sent = await self._send_message_safe(
                getattr(message, "id", None),
                notice,
                reply_to=reply_to_id,
            )
            if sent and hasattr(sent, "id") and hasattr(message, "id"):
                self._record_reply_mapping(message.id, sent.id)
            return

        # In-memory stream buffer
        buffer = io.BytesIO()
        try:
            # Download directly into RAM with retry
            await self._execute_with_retry(
                "download_media",
                getattr(message, "id", None),
                lambda: user_client.download_media(message, file=buffer),
            )
            if buffer.tell() == 0:
                # Fallback if download produced 0 bytes
                text_fallback = getattr(message, "message", None) or getattr(message, "text", None)
                if text_fallback:
                    await self._replicate_text_message(message, reply_to_id)
                else:
                    sent = await self._send_message_safe(
                        getattr(message, "id", None),
                        f"📎 [Empty or restricted media: {type(media).__name__}]",
                        reply_to=reply_to_id,
                    )
                    if sent and hasattr(sent, "id") and hasattr(message, "id"):
                        self._record_reply_mapping(message.id, sent.id)
                return

            buffer.seek(0)
            file_name = getattr(file_obj, "name", None) or "file"
            buffer.name = file_name

            is_voice = bool(getattr(message, "voice", False))
            is_video_note = bool(getattr(message, "video_note", False))

            caption_text = getattr(message, "message", None) or getattr(message, "text", None) or None
            caption_entities = getattr(message, "entities", None) if caption_text else None
            doc_attrs = (
                getattr(message.document, "attributes", None)
                if hasattr(message, "document") and message.document
                else None
            )

            # Handle oversized caption (> 1024 chars) by sending media first, then text
            extra_caption: Optional[str] = None
            send_caption = caption_text
            send_entities = caption_entities
            if caption_text and len(caption_text) > TELEGRAM_MAX_CAPTION_LENGTH:
                extra_caption = caption_text
                send_caption = None
                send_entities = None

            async def _do_send_file(cap=send_caption, ent=send_entities, r_to=reply_to_id):
                buffer.seek(0)
                return await self.bot_client.send_file(
                    entity=self.destination_chat_id,
                    file=buffer,
                    caption=cap,
                    formatting_entities=ent,
                    voice_note=is_voice,
                    video_note=is_video_note,
                    reply_to=r_to,
                    attributes=doc_attrs,
                )

            try:
                sent = await self._execute_with_retry("send_file", getattr(message, "id", None), _do_send_file)
            except MediaCaptionTooLongError:
                extra_caption = caption_text
                sent = await self._execute_with_retry(
                    "send_file_no_caption",
                    getattr(message, "id", None),
                    lambda: _do_send_file(cap=None, ent=None, r_to=reply_to_id),
                )
            except (MessageIdInvalidError, BadRequestError) as e:
                if reply_to_id is not None and ("REPLY" in str(e).upper() or isinstance(e, MessageIdInvalidError)):
                    sent = await self._execute_with_retry(
                        "send_file_no_reply",
                        getattr(message, "id", None),
                        lambda: _do_send_file(cap=send_caption, ent=send_entities, r_to=None),
                    )
                elif send_entities is not None:
                    sent = await self._execute_with_retry(
                        "send_file_plain_caption",
                        getattr(message, "id", None),
                        lambda: _do_send_file(cap=send_caption, ent=None, r_to=reply_to_id),
                    )
                else:
                    raise

            if sent and hasattr(sent, "id") and hasattr(message, "id"):
                self._record_reply_mapping(message.id, sent.id)
                logger.info("Successfully replicated media message [Source ID: %s -> Dest ID: %s]", message.id, sent.id)

            if extra_caption:
                follow_reply = sent.id if sent and hasattr(sent, "id") else reply_to_id
                await self._send_message_safe(
                    getattr(message, "id", None),
                    extra_caption,
                    entities=caption_entities,
                    reply_to=follow_reply,
                )

        finally:
            # Zero and wipe the in-memory buffer immediately
            buffer.seek(0)
            buffer.truncate(0)
            buffer.close()
            del buffer

    async def _replicate_poll(self, message: Any, reply_to_id: Optional[int]) -> None:
        """Replicates poll structure."""
        poll_media = message.media.poll
        question = _extract_plain_text(getattr(poll_media, "question", "Poll"), "Poll")
        answers = [_extract_plain_text(getattr(ans, "text", ans)) for ans in getattr(poll_media, "answers", [])]

        lines = [f"📊 **Poll: {question}**\n"]
        for i, ans in enumerate(answers, 1):
            lines.append(f"{i}. {ans}")
        poll_text = "\n".join(lines)

        sent = await self._send_message_safe(
            getattr(message, "id", None),
            poll_text,
            reply_to=reply_to_id,
        )
        if sent and hasattr(sent, "id") and hasattr(message, "id"):
            self._record_reply_mapping(message.id, sent.id)

    async def _replicate_geo(self, message: Any, reply_to_id: Optional[int]) -> None:
        """Replicates geo location message."""
        geo = getattr(message.media, "geo", None)
        if geo:
            lat = getattr(geo, "lat", 0.0)
            long = getattr(geo, "long", 0.0)
            location_text = f"📍 Location: https://maps.google.com/?q={lat},{long}"
            sent = await self._send_message_safe(
                getattr(message, "id", None),
                location_text,
                reply_to=reply_to_id,
            )
            if sent and hasattr(sent, "id") and hasattr(message, "id"):
                self._record_reply_mapping(message.id, sent.id)

    async def _replicate_contact(self, message: Any, reply_to_id: Optional[int]) -> None:
        """Replicates contact card message."""
        contact = message.media
        first_name = getattr(contact, "first_name", "")
        last_name = getattr(contact, "last_name", "") or ""
        phone = getattr(contact, "phone_number", "")
        contact_text = f"👤 Contact: {first_name} {last_name} ({phone})".strip()

        sent = await self._send_message_safe(
            getattr(message, "id", None),
            contact_text,
            reply_to=reply_to_id,
        )
        if sent and hasattr(sent, "id") and hasattr(message, "id"):
            self._record_reply_mapping(message.id, sent.id)

    async def _replicate_dice(self, message: Any, reply_to_id: Optional[int]) -> None:
        """Replicates Telegram dice/animated emoji result."""
        dice = message.media
        emoticon = getattr(dice, "emoticon", "🎲")
        value = getattr(dice, "value", "")
        dice_text = f"{emoticon} {value}".strip()

        sent = await self._send_message_safe(
            getattr(message, "id", None),
            dice_text,
            reply_to=reply_to_id,
        )
        if sent and hasattr(sent, "id") and hasattr(message, "id"):
            self._record_reply_mapping(message.id, sent.id)
