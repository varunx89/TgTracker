"""
Main Tracker Service orchestrator for TgTracker.

Initializes encrypted session decryption, memory-only Telethon clients,
active sandboxing, strict source-chat event listeners, ordered FIFO replication
queue with deduplication, album batching, MTProto gap recovery, and graceful shutdown.
"""

import asyncio
import logging
import signal
from collections import OrderedDict
from contextlib import suppress
from typing import Any, Dict, List, Optional, Tuple
from telethon import TelegramClient, events, functions, utils
from telethon.sessions import MemorySession, StringSession

from src.config import TrackerConfig
from src.crypto import (
    decode_envelope_b64,
    decrypt_session_string,
    read_secure_file,
)
from src.replicator import MessageReplicator
from src.security_guard import (
    apply_bot_client_sandbox,
    apply_user_client_sandbox,
    canonicalize_chat_identifiers,
    is_event_strictly_authorized,
)

logger = logging.getLogger("TgTracker.Service")

MAX_SEEN_MESSAGE_IDS = 10000
ALBUM_DEBOUNCE_SECONDS = 0.8


class TrackerService:
    """
    High-security Telegram message tracking service with ordered, fault-tolerant delivery.
    """

    def __init__(self, config: TrackerConfig):
        self.config = config
        self.user_client: Optional[TelegramClient] = None
        self.bot_client: Optional[TelegramClient] = None
        self.replicator: Optional[MessageReplicator] = None
        self._running = False
        self._shutdown_event = asyncio.Event()

        # Ordered replication pipeline & deduplication
        self._msg_queue: asyncio.Queue[Optional[Tuple[str, Any]]] = asyncio.Queue()
        self._seen_msg_ids: OrderedDict[int, None] = OrderedDict()
        self._last_seen_msg_id: Optional[int] = None
        self._source_input_peer: Any = None

        # Album (grouped_id) debouncing
        self._album_buffers: Dict[int, List[Any]] = {}
        self._album_tasks: Dict[int, asyncio.Task[None]] = {}

        # Background tasks
        self._worker_task: Optional[asyncio.Task[None]] = None
        self._gap_task: Optional[asyncio.Task[None]] = None
        self._gap_trigger_event = asyncio.Event()

    def _decrypt_session(self) -> str:
        """
        Loads and decrypts the Telethon StringSession using AES-256-GCM.
        Returns the decrypted plaintext session string in memory.
        """
        logger.info("Decrypting user session from %s storage...", self.config.session_storage_mode)
        if self.config.session_storage_mode == "file":
            envelope_bytes = read_secure_file(self.config.encrypted_session_file)
        else:
            if not self.config.encrypted_session_string:
                raise ValueError("Missing ENCRYPTED_SESSION_STRING")
            envelope_bytes = decode_envelope_b64(self.config.encrypted_session_string)

        session_string = decrypt_session_string(envelope_bytes, self.config.session_encryption_key)
        del envelope_bytes
        return session_string

    def _mark_seen(self, msg_id: int) -> bool:
        """
        Records msg_id in bounded LRU set. Returns True if newly seen, False if duplicate.
        """
        if msg_id in self._seen_msg_ids:
            return False
        self._seen_msg_ids[msg_id] = None
        if len(self._seen_msg_ids) > MAX_SEEN_MESSAGE_IDS:
            self._seen_msg_ids.popitem(last=False)
        if self._last_seen_msg_id is None or msg_id > self._last_seen_msg_id:
            self._last_seen_msg_id = msg_id
        return True

    async def _enqueue_message(self, message: Any) -> None:
        """
        Deduplicates and enqueues an incoming message, batching grouped album items.
        """
        if message is None:
            return
        msg_id = getattr(message, "id", None)
        if isinstance(msg_id, int):
            if not self._mark_seen(msg_id):
                logger.debug("Ignoring duplicate message ID %s", msg_id)
                return

        grouped_id = getattr(message, "grouped_id", None)
        if isinstance(grouped_id, int):
            buf = self._album_buffers.setdefault(grouped_id, [])
            buf.append(message)
            existing_task = self._album_tasks.get(grouped_id)
            if existing_task and not existing_task.done():
                existing_task.cancel()
            self._album_tasks[grouped_id] = asyncio.create_task(self._flush_album_after_delay(grouped_id))
            return

        await self._msg_queue.put(("single", message))

    async def _flush_album_after_delay(self, grouped_id: int) -> None:
        """Waits briefly for remaining album items, then enqueues the album as a single batch."""
        try:
            await asyncio.sleep(ALBUM_DEBOUNCE_SECONDS)
            items = self._album_buffers.pop(grouped_id, [])
            self._album_tasks.pop(grouped_id, None)
            if items:
                await self._msg_queue.put(("album", items))
        except asyncio.CancelledError:
            pass

    async def _replication_worker(self) -> None:
        """
        Sequential worker draining _msg_queue in strict FIFO order.
        Guarantees message ordering, reply-map consistency, and rate-limited delivery.
        """
        while True:
            item = await self._msg_queue.get()
            try:
                if item is None:
                    break
                kind, payload = item
                if self.replicator is None or self.user_client is None:
                    continue
                if kind == "album":
                    await self.replicator.replicate_album(payload, self.user_client)
                else:
                    await self.replicator.replicate(payload, self.user_client)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.error("Unexpected error in replication worker: %s", type(e).__name__)
            finally:
                self._msg_queue.task_done()

    async def _recover_missed_messages(self) -> None:
        """
        Queries recent source chat history since _last_seen_msg_id to recover any
        messages dropped by MTProto gaps or temporary disconnects.
        """
        if (
            not self._running
            or self.user_client is None
            or self._source_input_peer is None
            or self._last_seen_msg_id is None
        ):
            return

        try:
            history = await self.user_client(
                functions.messages.GetHistoryRequest(
                    peer=self._source_input_peer,
                    offset_id=0,
                    offset_date=None,
                    add_offset=0,
                    limit=100,
                    max_id=0,
                    min_id=self._last_seen_msg_id,
                    hash=0,
                )
            )
            messages = getattr(history, "messages", None)
            if not isinstance(messages, list) or not messages:
                return

            # Enqueue oldest-first so ordering and replies are preserved
            new_msgs = [
                m for m in messages
                if isinstance(getattr(m, "id", None), int)
                and m.id > self._last_seen_msg_id
                and m.id not in self._seen_msg_ids
            ]
            new_msgs.sort(key=lambda m: m.id)

            if new_msgs:
                logger.info(
                    "Gap recovery found %d missed message(s) (IDs %s..%s). Enqueuing...",
                    len(new_msgs), new_msgs[0].id, new_msgs[-1].id,
                )
                for m in new_msgs:
                    await self._enqueue_message(m)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug("Gap recovery check skipped (%s)", type(e).__name__)

    async def _gap_recovery_loop(self) -> None:
        """Periodically checks for missed messages or wakes immediately on UpdateChannelTooLong."""
        interval = self.config.gap_check_interval_sec
        if interval <= 0:
            return

        while self._running:
            try:
                try:
                    await asyncio.wait_for(self._gap_trigger_event.wait(), timeout=interval)
                    self._gap_trigger_event.clear()
                    # Brief pause to let Telethon's own catch_up settle first
                    await asyncio.sleep(1.0)
                except asyncio.TimeoutError:
                    pass

                if not self._running:
                    break
                await self._recover_missed_messages()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug("Gap recovery loop error: %s", type(e).__name__)

    async def start(self) -> None:
        """
        Initializes, sandboxes, and boots the user tracking and bot replication clients.
        """
        logger.info("Starting TgTracker Security Service...")
        allowed_source_ids = canonicalize_chat_identifiers(self.config.source_track_chat_id)
        logger.info("Strict Whitelist Canonical Source IDs: %s", allowed_source_ids)

        # 1. Decrypt user session in-memory
        raw_session_str = self._decrypt_session()

        try:
            # 2. Instantiate User Client with StringSession (zero SQLite files on disk)
            self.user_client = TelegramClient(
                StringSession(raw_session_str),
                self.config.telegram_api_id,
                self.config.telegram_api_hash,
                device_model=self.config.device_model,
                system_version=self.config.system_version,
                app_version=self.config.app_version,
                flood_sleep_threshold=self.config.flood_sleep_threshold,
                auto_reconnect=True,
                connection_retries=10,
                retry_delay=5,
            )
        finally:
            raw_session_str = "0" * len(raw_session_str)
            del raw_session_str

        # 3. Apply active sandbox on User Client (Strict Read-Only, No Dialogs, Source Only)
        apply_user_client_sandbox(self.user_client, self.config.source_track_chat_id)

        # 4. Instantiate Bot Client with MemorySession (100% RAM resident)
        self.bot_client = TelegramClient(
            MemorySession(),
            self.config.telegram_api_id,
            self.config.telegram_api_hash,
            device_model=f"{self.config.device_model}-Bot",
            system_version=self.config.system_version,
            app_version=self.config.app_version,
            flood_sleep_threshold=self.config.flood_sleep_threshold,
            auto_reconnect=True,
            connection_retries=10,
            retry_delay=5,
        )

        # 5. Apply active sandbox on Bot Client (Destination Chat Only)
        apply_bot_client_sandbox(self.bot_client, self.config.destination_receive_chat_id)

        # 6. Connect User Client
        await self.user_client.connect()
        if not await self.user_client.is_user_authorized():
            raise PermissionError("User session authentication failed. Run login.py to authenticate.")

        me = await self.user_client.get_me()
        user_display = getattr(me, "first_name", "User")
        logger.info("User client connected successfully as: %s (ID: %s)", user_display, me.id)

        # Verify access to the tracked source chat
        source_entity = await self.user_client.get_entity(self.config.source_track_chat_id)
        logger.info("Verified access to source chat: %s", getattr(source_entity, "title", str(self.config.source_track_chat_id)))

        # 7. Start Bot Client
        await self.bot_client.start(bot_token=self.config.telegram_bot_token)
        bot_me = await self.bot_client.get_me()
        logger.info("Bot client connected successfully as: @%s (ID: %s)", bot_me.username, bot_me.id)

        # Verify bot access to destination chat
        dest_entity = await self.bot_client.get_entity(self.config.destination_receive_chat_id)
        logger.info("Verified bot access to destination chat: %s", getattr(dest_entity, "title", str(self.config.destination_receive_chat_id)))

        # 8. Initialize Replicator Engine
        self.replicator = MessageReplicator(
            bot_client=self.bot_client,
            destination_chat_id=self.config.destination_receive_chat_id,
            replicate_media=self.config.replicate_media,
            max_media_size_mb=self.config.max_media_size_mb,
            preserve_replies=self.config.preserve_replies,
            replicate_service_messages=self.config.replicate_service_messages,
            min_send_interval=self.config.replicate_rate_limit_delay,
        )

        # 9. Synchronize channel state & entity cache for MTProto channel updates
        try:
            try:
                bare_channel_id = utils.get_peer_id(source_entity, add_mark=False)
            except Exception:
                raw_id = getattr(source_entity, "id", None) or getattr(source_entity, "channel_id", None)
                bare_channel_id = int(raw_id) if raw_id is not None else abs(int(str(self.config.source_track_chat_id).replace("-100", "")))

            if hasattr(self.user_client, "_mb_entity_cache"):
                self.user_client._mb_entity_cache.extend([], [source_entity])

            input_peer = await self.user_client.get_input_entity(source_entity)
            self._source_input_peer = input_peer

            history = await self.user_client(functions.messages.GetHistoryRequest(
                peer=input_peer,
                offset_id=0,
                offset_date=None,
                add_offset=0,
                limit=1,
                max_id=0,
                min_id=0,
                hash=0,
            ))

            hist_msgs = getattr(history, "messages", None)
            if isinstance(hist_msgs, list) and hist_msgs:
                latest_id = getattr(hist_msgs[0], "id", None)
                if isinstance(latest_id, int):
                    self._last_seen_msg_id = latest_id

            channel_pts = getattr(history, "pts", None)
            if hasattr(self.user_client, "_message_box"):
                if channel_pts:
                    self.user_client._message_box.try_set_channel_state(bare_channel_id, channel_pts)
                    logger.info("Synchronized channel MTProto state (pts: %s) for source chat.", channel_pts)
                else:
                    self.user_client._message_box.try_set_channel_state(bare_channel_id, 1)

            if hasattr(history, "chats") and hasattr(self.user_client, "_mb_entity_cache"):
                self.user_client._mb_entity_cache.extend(getattr(history, "users", []), history.chats)

        except Exception as e:
            logger.warning("Could not synchronize channel MTProto state: %s. Using default baseline.", type(e).__name__)
            try:
                bare_channel_id = utils.get_peer_id(source_entity, add_mark=False)
                if hasattr(self.user_client, "_message_box"):
                    self.user_client._message_box.try_set_channel_state(bare_channel_id, 1)
            except Exception:
                pass

        # Subscribe to MTProto account update stream
        try:
            await self.user_client(functions.updates.GetStateRequest())
            logger.info("Subscribed to Telegram MTProto real-time update stream.")
        except Exception as e:
            logger.warning("Could not send GetStateRequest: %s", type(e).__name__)

        # Catch up any pending channel updates
        try:
            if hasattr(self.user_client, "catch_up"):
                await self.user_client.catch_up()
                logger.info("Triggered MTProto catch_up() for pending updates.")
        except Exception as e:
            logger.warning("Could not complete catch_up: %s", type(e).__name__)

        # 10. Start sequential replication worker & gap recovery loop
        self._running = True
        self._worker_task = asyncio.create_task(self._replication_worker())
        if self.config.gap_check_interval_sec > 0:
            self._gap_task = asyncio.create_task(self._gap_recovery_loop())

        # 11. Register strictly guarded message listener
        @self.user_client.on(events.NewMessage(chats=source_entity))
        async def on_new_message(event):
            if not is_event_strictly_authorized(event, allowed_source_ids):
                del event
                return

            logger.info("New message received [ID: %s] -> Queuing for replication...", event.message.id)
            try:
                await self._enqueue_message(event.message)
            except Exception as e:
                logger.error("Error queuing message: %s", type(e).__name__)
            finally:
                del event

        @self.user_client.on(events.Raw())
        async def on_raw_update(event):
            event_name = type(event).__name__
            logger.debug("Raw MTProto event received: %s", event_name)
            if event_name == "UpdateChannelTooLong":
                self._gap_trigger_event.set()

        logger.info("TgTracker is ACTIVE. Listening strictly on group: %s", self.config.source_track_chat_id)

    async def run_until_disconnected(self) -> None:
        """Runs the service until interrupted or stopped."""
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.stop)
            except (NotImplementedError, RuntimeError):
                pass

        shutdown_waiter = asyncio.create_task(self._shutdown_event.wait())
        client_waiter = asyncio.create_task(self.user_client.run_until_disconnected())

        done, pending = await asyncio.wait(
            [shutdown_waiter, client_waiter],
            return_when=asyncio.FIRST_COMPLETED,
        )

        for task in pending:
            task.cancel()

        await self.cleanup()

    def stop(self) -> None:
        """Signals graceful shutdown."""
        logger.info("Stopping TgTracker Service...")
        self._running = False
        self._shutdown_event.set()
        self._gap_trigger_event.set()

    async def cleanup(self) -> None:
        """Drains/cancels background tasks, disconnects clients, and securely wipes memory."""
        logger.info("Cleaning up connections and memory...")
        self._running = False

        # Cancel pending album debounce timers
        for task in list(self._album_tasks.values()):
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        self._album_tasks.clear()
        self._album_buffers.clear()

        # Stop gap recovery task
        if self._gap_task and not self._gap_task.done():
            self._gap_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._gap_task
        self._gap_task = None

        # Stop sequential replication worker cleanly
        if self._worker_task and not self._worker_task.done():
            self._worker_task.cancel()
            with suppress(asyncio.CancelledError):
                await self._worker_task
        self._worker_task = None

        if self.user_client and self.user_client.is_connected():
            await self.user_client.disconnect()
        if self.bot_client and self.bot_client.is_connected():
            await self.bot_client.disconnect()
        logger.info("TgTracker terminated securely.")
