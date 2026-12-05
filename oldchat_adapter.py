"""AstrBot platform adapter for OldChat (ocnext).

Hardened against message loops / flood / injection:

* Self-sent messages are always dropped, even when the login result did not
  contain a usable user id (falls back to nickname + outbound fingerprint).
* ``pts`` is persisted so reconnects resume the stream instead of replaying
  old messages (a common cause of repeated "Switched to new conversation").
* Outbound text fingerprints are remembered for a short window so an echo of
  our own reply can never be fed back into the LLM.
* Per-conversation and per-sender rate limits cap flood/spam storms.
* Optional allow/deny lists restrict who can trigger the bot at all.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import time
from collections import OrderedDict
from pathlib import Path

from astrbot.api import logger
from astrbot.api.event import MessageChain
from astrbot.api.message_components import At, AtAll, File, Image, Plain, Record, Reply
from astrbot.api.platform import (
    AstrBotMessage,
    Group,
    MessageMember,
    MessageType,
    Platform,
    PlatformMetadata,
    register_platform_adapter,
)

from .oldchat_client import (
    CLIENTS,
    OldChatAuthError,
    OldChatClient,
    OldChatError,
    OldChatFloodError,
    extract_file_name,
    extract_text,
    sanitize_text,
)
from .oldchat_event import OldChatEvent, send_chain

TYPE_MAP = {
    1: "text",
    2: "image",
    3: "voice",
    4: "resource",
    5: "red_packet",
    6: "system",
    7: "card",
    8: "miniapp",
    9: "video",
}

DEDUPE_MAX = 2000
DEDUPE_TTL = 900.0


def _plugin_state_path(username: str) -> Path:
    try:
        from astrbot.core.utils.astrbot_path import get_astrbot_plugin_data_path

        root = Path(get_astrbot_plugin_data_path())
    except Exception:
        root = Path("data") / "plugin_data"
    name = username or "default"
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)
    filename = f"{safe}.json"
    new_path = root / "oldchatnext_astrbot" / filename
    # Backward compatibility: the plugin used to be named
    # "oldchat_astrbot_rainyday". If the new location has no state yet but the
    # legacy one does, keep using it so renaming does not force a re-login.
    legacy = root / "oldchat_astrbot_rainyday" / filename
    if not new_path.exists() and legacy.exists():
        return legacy
    return new_path


def _parse_id_list(raw: object) -> set[str]:
    """Parse a comma/space separated list of user ids into a normalized set."""
    if not raw:
        return set()
    if isinstance(raw, (list, tuple, set)):
        parts = [str(x) for x in raw]
    else:
        parts = str(raw).replace(",", " ").replace(";", " ").split()
    return {p.strip() for p in parts if p.strip()}


@register_platform_adapter(
    "oldchat",
    "旧聊 Next (ocnext) 平台适配器，支持群聊/私聊、@、引用与唤醒词。",
    default_config_tmpl={
        "base_url": "http://39.106.204.155",
        "username": "",
        "password": "",
        "token": "",
        "pinned_pubkey": "",
        "pinned_key_id": 0,
        "allow_bootstrap": True,
        "allowed_users": "",
        "blocked_users": "",
        "max_text_len": 2000,
        "rate_limit": 8,
        "allow_private_media": False,
        "allow_local_files": True,
        "max_download_mb": 64,
        "resolve_quote_media": True,
        "enable_presence": True,
    },
    adapter_display_name="旧聊 Next",
    support_streaming_message=False,
)
class OldChatAdapter(Platform):
    def __init__(self, platform_config: dict, platform_settings: dict, event_queue: asyncio.Queue) -> None:
        super().__init__(platform_config, event_queue)
        self.settings = platform_settings
        self._stop = asyncio.Event()
        self._client: OldChatClient | None = None
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._backoff = 1.0
        self._adapter_id = str(self.config.get("id") or "oldchat")

        cfg = self.config
        self._allowed_users = _parse_id_list(cfg.get("allowed_users"))
        self._blocked_users = _parse_id_list(cfg.get("blocked_users"))
        try:
            self._max_text_len = max(1, min(20000, int(cfg.get("max_text_len") or 2000)))
        except (TypeError, ValueError):
            self._max_text_len = 2000
        try:
            self._rate_limit = max(0, min(60, int(cfg.get("rate_limit") or 8)))
        except (TypeError, ValueError):
            self._rate_limit = 8

        self._outbound: OrderedDict[str, float] = OrderedDict()
        self._sender_hits: dict[str, list[float]] = {}

        # Recent media refs. When a user quotes an earlier picture and says
        # "识别这张图", the quoted message often only carries an id (and a
        # "[图片]" text placeholder) without the media id itself. Keeping a
        # short-lived ref cache lets us resolve that image into a real Image
        # component instead of dropping it.
        self._media_cache: OrderedDict[str, tuple[float, int, str, str]] = (
            OrderedDict()
        )
        self._resolve_quote_media = (
            self.config.get("resolve_quote_media", True) is not False
        )
        self._presence_enabled = self.config.get("enable_presence", True) is not False
        # Chats whose online count is being refreshed in the background. Keeps
        # the informational lookup off the message-handling path and prevents
        # one task per message while the server is slow.
        self._online_refresh: set[str] = set()

    def meta(self) -> PlatformMetadata:
        return PlatformMetadata(
            name="oldchat",
            description="旧聊 Next (ocnext) 平台适配器",
            id=self._adapter_id,
            support_streaming_message=False,
        )

    # -- lifecycle ---------------------------------------------------------- #

    async def run(self) -> None:
        username = str(self.config.get("username") or "")
        password = str(self.config.get("password") or "")
        token = str(self.config.get("token") or "")
        base_url = str(self.config.get("base_url") or "http://39.106.204.155")
        state_path = _plugin_state_path(username)

        try:
            pinned_id = int(self.config.get("pinned_key_id") or 0) or None
        except (TypeError, ValueError):
            pinned_id = None
        try:
            max_mb = max(1, min(512, int(self.config.get("max_download_mb") or 64)))
        except (TypeError, ValueError):
            max_mb = 64

        client = OldChatClient(
            base_url,
            token=token,
            username=username,
            password=password,
            state_path=state_path,
            pinned_pubkey=str(self.config.get("pinned_pubkey") or ""),
            pinned_key_id=pinned_id,
            allow_bootstrap=self.config.get("allow_bootstrap"),
            block_private_media=not bool(self.config.get("allow_private_media", False)),
            allow_local_files=bool(self.config.get("allow_local_files", True)),
            max_download_bytes=max_mb * 1024 * 1024,
        )
        if not token:
            client.load_state()
        self._client = client
        CLIENTS[self._adapter_id] = client
        self._stop.clear()

        logger.info("[oldchat] 适配器启动，服务器: %s", client.base_url)
        if self._allowed_users:
            logger.info(
                "[oldchat] 已启用用户白名单，仅允许 %d 个账号触发机器人",
                len(self._allowed_users),
            )
        logged_in = False
        hello_failures = 0
        unexpected = 0
        while not self._stop.is_set():
            try:
                if not logged_in:
                    await client.login()
                    logged_in = True
                    if client.uid:
                        self.client_self_id = client.uid
                    else:
                        logger.warning(
                            "[oldchat] 登录结果未返回 uid，已启用昵称+回纹兜底过滤防回环"
                        )
                    if client.pts <= 0:
                        try:
                            await client.get_state()
                        except Exception:
                            pass
                    # Cache friend online states once after login (doc:
                    # friends.list is rate-limited; reuse aggressively).
                    if self._presence_enabled:
                        asyncio.create_task(client.refresh_presence())
                    self._backoff = 1.0
                    logger.info(
                        "[oldchat] 已登录 %s (uid=%s)，开始接收消息",
                        client.name or username,
                        client.uid or "未知",
                    )
                await client.run_ws(self._handle_event)
                if client.ws_ever_ok:
                    client.ws_ever_ok = False
                    self._backoff = 1.0
                    hello_failures = 0
                logger.warning("[oldchat] WebSocket 已关闭，准备重连")
            except asyncio.CancelledError:
                break
            except OldChatFloodError as exc:
                logged_in = False
                logger.warning("[oldchat] 触发频率限制，%s 秒后重试", exc.seconds)
                await self._sleep(exc.seconds)
                continue
            except OldChatAuthError as exc:
                logged_in = False
                logger.error("[oldchat] 登录失效: %s", exc)
                await self._sleep(2 if (username and password) else 10)
                continue
            except OldChatError as exc:
                # ``ws_ever_ok`` was set during *this* run: credentials and the
                # crypto session are fine, only the link dropped. Reset the
                # backoff so a single blip reconnects quickly.
                linked = client.ws_ever_ok
                client.ws_ever_ok = False
                if linked:
                    self._backoff = 1.0
                    hello_failures = 0

                if exc.code in ("WS_UNREACHABLE", "WS_CLOSED"):
                    # Routine on flaky mobile links (code 1006). One line, no
                    # traceback - logging the full stack per drop just buried
                    # everything else in the log.
                    logger.warning("[oldchat] 连接断开，准备重连: %s", exc)
                elif exc.code == "WS_HANDSHAKE_FAILED":
                    hello_failures += 1
                    logger.warning(
                        "[oldchat] WS 握手未完成(连续 %s 次): %s",
                        hello_failures,
                        exc,
                    )
                    if hello_failures >= 3:
                        logger.warning(
                            "[oldchat] 连续 %s 次握手失败，重建加密会话并重新登录",
                            hello_failures,
                        )
                        try:
                            await client.ensure_session(force=True)
                        except Exception as sess_exc:  # noqa: BLE001
                            logger.warning(
                                "[oldchat] 重建加密会话失败: %s", sess_exc
                            )
                        logged_in = False
                        hello_failures = 0
                elif exc.code == "KEY_PIN_MISMATCH":
                    logger.error(
                        "[oldchat] 安全中止：服务器公钥不匹配，请核对 pinned_pubkey 配置"
                    )
                    break
                else:
                    logger.warning("[oldchat] 客户端错误: %s", exc)
            except Exception as exc:  # noqa: BLE001
                # Keep the first few stack traces (they are the useful ones),
                # then degrade to a single line so a persistent fault cannot
                # flood the log every few seconds.
                unexpected += 1
                if unexpected <= 3:
                    logger.exception("[oldchat] 运行异常: %s", exc)
                else:
                    logger.warning(
                        "[oldchat] 运行异常(堆栈已省略): %s: %s",
                        type(exc).__name__,
                        exc,
                    )

            delay = min(self._backoff, 60.0) * random.uniform(0.8, 1.2)
            await self._sleep(delay)
            self._backoff = min(self._backoff * 2, 60.0)

    async def _sleep(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    async def terminate(self) -> None:
        self._stop.set()
        if self._client is not None:
            await self._client.close()
        CLIENTS.pop(self._adapter_id, None)
        logger.info("[oldchat] 适配器已停止")

    async def send_by_session(self, session, message_chain: MessageChain) -> None:
        client = self._client or CLIENTS.get(self._adapter_id)
        if client is None or not client.token:
            raise RuntimeError("旧聊适配器尚未登录")
        is_group = session.message_type == MessageType.GROUP_MESSAGE
        try:
            chat_id = str(session.session_id)
            int(chat_id)
        except (TypeError, ValueError):
            raise RuntimeError("会话 ID 非法，已拒绝发送") from None

        # Remember outbound text so a bounced/echoed copy is ignored.
        outbound_text = "".join(
            seg.text for seg in message_chain.chain if isinstance(seg, Plain)
        )
        self._remember_outbound(outbound_text)

        await send_chain(client, chat_id, is_group, message_chain.chain)
        await super().send_by_session(session, message_chain)

    # -- incoming events ---------------------------------------------------- #

    async def _handle_event(self, event: dict) -> None:
        if not isinstance(event, dict):
            return
        etype = event.get("type", "")
        if etype == "msg":
            # Do not block the websocket receive loop on RPC/media lookups.
            self._spawn(self._on_group_message(event))
        elif etype == "upd":
            for item in event.get("events") or []:
                if not isinstance(item, dict):
                    continue
                try:
                    kind = int(item.get("kind") or 0)
                except (TypeError, ValueError):
                    continue
                if kind == 1:
                    self._spawn(self._on_direct_update(item))
                else:
                    self._maybe_note_typing(item)
        elif etype == "msg_pin":
            return
        else:
            # Presence/typing events are not standardised across server
            # versions. Feed anything that looks like one into a tolerant
            # parser so "对方正在输入" works wherever the server emits it.
            self._maybe_note_typing(event)

    def _maybe_note_typing(self, event: dict) -> None:
        """Best-effort extraction of typing/presence from a WS event/payload.

        Accepts a range of shapes seen across ocnext versions, e.g.::

            {"type": "typing", "chat_id": 1, "user_id": 1002, "typing": true}
            {"event": "typing_start", "chat_id": 1, "sender_id": 1002}
            {"kind": 9, "payload": {"typing": true, "user_id": ...}}
            {"type": "presence", "user_id": 1002, "is_online": true, ...}

        Unknown events are silently ignored, so this is safe to call on any
        frame. State is kept on the client and surfaced via event.raw_message.
        """
        client = self._client
        if client is None or not isinstance(event, dict):
            return

        payload = event.get("payload") if isinstance(event.get("payload"), dict) else event
        label = " ".join(
            str(event.get(k) or "") for k in ("type", "event", "action", "event_type")
        ).lower()
        payload_label = " ".join(
            str(payload.get(k) or "") for k in ("type", "event", "action", "state", "status")
        ).lower()
        blob = label + " " + payload_label

        # Resolve ids from the event or its payload.
        def _pick(*keys):
            for source in (payload, event):
                for key in keys:
                    if key in source and source[key] not in (None, ""):
                        return source[key]
            return None

        chat_id = _pick("chat_id", "cid", "conversation_id", "to_chat_id")
        user_id = _pick("user_id", "sender_id", "from_uid", "peer_user_id", "uid")

        typing_keys = ("typing", "is_typing", "inputting", "typing_status", "input_status")
        typing_value = None
        for key in typing_keys:
            if key in payload:
                typing_value = payload[key]
                break
        # Some servers send a bare active flag under a different name.
        if typing_value is None:
            for key in ("active", "value", "on"):
                if key in payload and "typ" in blob:
                    typing_value = payload[key]
                    break

        is_typing_event = (
            "typ" in blob or "input" in blob or typing_value is not None
        )
        if is_typing_event and chat_id is not None and user_id is not None:
            active = True
            if isinstance(typing_value, bool):
                active = typing_value
            elif isinstance(typing_value, str):
                active = typing_value.lower() not in ("false", "0", "stop", "none", "off")
            elif typing_value is not None:
                active = bool(typing_value)
            # "typing_stop"/"stop_typing"/"cancel" always means inactive.
            if any(tok in blob for tok in ("stop", "end", "cancel", "false")):
                active = False
            client.note_typing(chat_id, user_id, active)
            return

        # Presence updates: mark friend online/offline in the cache.
        presence_value = None
        for key in ("is_online", "online", "presence_status", "presence"):
            if key in payload:
                presence_value = payload[key]
                break
        if presence_value is not None and user_id is not None:
            friend = dict(payload.get("user") or {})
            if not friend.get("user_id") and not friend.get("id"):
                friend["user_id"] = user_id
            online = bool(presence_value)
            if isinstance(presence_value, str):
                online = presence_value.lower() == "online"
            client._apply_presence(
                [{"user": friend, "is_online": online, "presence_status": presence_value}]
            )

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        task.add_done_callback(self._on_task_done)

    @staticmethod
    def _on_task_done(task: asyncio.Task) -> None:
        try:
            exc = task.exception()
        except asyncio.CancelledError:
            return
        if exc is not None:
            logger.error("[oldchat] 处理消息失败: %s", exc, exc_info=exc)

    def _refresh_online_count(self, chat_id: str) -> None:
        """Refresh a group's online count in the background (best effort).

        Presence data must never gate message delivery: the caller already used
        the cached value, and any failure here stays inside the task.
        """
        client = self._client
        if client is None or chat_id in self._online_refresh:
            return
        if client.online_count_fresh(chat_id):
            return
        self._online_refresh.add(chat_id)

        async def _job() -> None:
            try:
                await client.chat_online_count(chat_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug("[oldchat] 后台刷新在线人数失败: %s", exc)
            finally:
                self._online_refresh.discard(chat_id)

        self._spawn(_job())

    async def _on_group_message(self, event: dict) -> None:
        chat_id = str(event.get("chat_id") or "")
        message = event.get("message") or {}
        sender = event.get("sender") or {}
        if not chat_id or not isinstance(message, dict) or not isinstance(sender, dict):
            return
        try:
            abm = await self._build_message(
                chat_id=chat_id,
                message=message,
                sender=sender,
                is_group=True,
            )
        except Exception as exc:  # noqa: BLE001
            # One malformed message must not surface as an ERROR traceback nor
            # break the websocket dispatch loop.
            logger.warning(
                "[oldchat] 构建群消息失败(已跳过 seq=%s chat=%s): %s",
                message.get("seq"),
                chat_id,
                exc,
            )
            return
        if abm:
            self.commit_event(
                OldChatEvent(
                    message_str=abm.message_str,
                    message_obj=abm,
                    platform_meta=self.meta(),
                    session_id=abm.session_id,
                    client=self._client,
                    is_group=True,
                )
            )

    async def _on_direct_update(self, item: dict) -> None:
        payload = item.get("payload") or {}
        if not isinstance(payload, dict):
            return
        message = payload.get("message") or {}
        if not isinstance(message, dict) or not message:
            return
        chat_id = str(
            item.get("chat_id")
            or payload.get("chat_id")
            or message.get("chat_id")
            or ""
        )
        if not chat_id:
            return
        try:
            abm = await self._build_message(
                chat_id=chat_id,
                message=message,
                sender=None,
                is_group=False,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "[oldchat] 构建私聊消息失败(已跳过 seq=%s chat=%s): %s",
                message.get("seq"),
                chat_id,
                exc,
            )
            return
        if abm:
            self.commit_event(
                OldChatEvent(
                    message_str=abm.message_str,
                    message_obj=abm,
                    platform_meta=self.meta(),
                    session_id=abm.session_id,
                    client=self._client,
                    is_group=False,
                )
            )

    async def _build_message(
        self,
        *,
        chat_id: str,
        message: dict,
        sender: dict | None,
        is_group: bool,
    ) -> AstrBotMessage | None:
        client = self._client
        if client is None:
            return None

        seq = int(message.get("seq") or 0)
        sender_id = str(
            message.get("sender_id") or (sender or {}).get("user_id") or ""
        )
        if not sender_id or not sender_id.isdigit():
            return None

        # --- self-message filtering (hard requirement against echo loops) ---
        if client.uid and sender_id == client.uid:
            return None

        sender_name = sanitize_text(
            str((sender or {}).get("nickname") or (sender or {}).get("username") or ""),
            128,
        )
        if (
            not client.uid
            and client.name
            and sender_name
            and sender_name == client.name
        ):
            return None

        # --- access control -------------------------------------------------
        if sender_id in self._blocked_users:
            return None
        if self._allowed_users and sender_id not in self._allowed_users:
            return None

        msg_id = f"{chat_id}:{seq}"
        if self._is_duplicate(msg_id):
            return None

        # --- flood / loop protection ---------------------------------------
        body = message.get("body") or ""
        ext = message.get("ext") or {}
        if not isinstance(ext, dict):
            ext = {}
        msg_type = TYPE_MAP.get(int(message.get("type") or 1), "text")
        raw_text = extract_text(msg_type, str(body))

        parsed_body = None
        raw_quote = None
        if body:
            try:
                parsed_body = json.loads(body)
            except Exception:
                parsed_body = None
            if isinstance(parsed_body, dict) and isinstance(
                parsed_body.get("quote"), dict
            ):
                raw_quote = parsed_body["quote"]

        main_text = raw_text
        if raw_quote and isinstance(parsed_body, dict):
            value = parsed_body.get("text")
            if value is None:
                value = parsed_body.get("body")
            if value is None:
                value = parsed_body.get("voice_text")
            main_text = sanitize_text(str(value or ""), self._max_text_len)

        # Drop echoes of our own replies (this is the classic cause of
        # "Switched to new conversation" spam when the platform bounces msgs).
        if self._is_echo(main_text, sender_id, sender_name):
            return None
        if not self._allow_message(chat_id, sender_id):
            logger.debug("[oldchat] 丢弃来自 %s 的限流消息", sender_id)
            return None

        components: list = []
        if raw_quote:
            components.append(
                Reply(
                    id=str(raw_quote.get("id") or "")[:128],
                    sender_id=str(raw_quote.get("from_uid") or "")[:64],
                    sender_nickname=sanitize_text(
                        str(raw_quote.get("from_name") or ""), 64
                    ),
                    message_str=sanitize_text(
                        str(raw_quote.get("text") or ""), 500
                    ),
                )
            )
            # The quoted message may itself be a picture. Resolve it into a
            # real Image component so "识别这张图" actually reaches the LLM
            # (otherwise only the "[图片]" text placeholder is seen).
            quoted_img = await self._resolve_quote_image(raw_quote, chat_id)
            if quoted_img is not None:
                components.append(quoted_img)

        components.append(Plain(text=main_text))

        mention_ids = ext.get("mentions") or []
        if not isinstance(mention_ids, (list, tuple)):
            mention_ids = []
        mention_ids = [str(x) for x in mention_ids if str(x).isdigit()][:50]
        names: dict[str, str] = {}
        if mention_ids:
            names = await self._mention_names(chat_id, mention_ids, is_group)
            for uid in mention_ids:
                try:
                    uid_int = int(uid)
                except (TypeError, ValueError):
                    continue
                if 0 < uid_int < (1 << 63):
                    components.append(
                        At(qq=uid_int, name=names.get(str(uid_int), ""))
                    )
        if ext.get("mention_all"):
            components.append(AtAll())

        # AstrBot commands/wake words match against message_str; remove the
        # bot's own @mention text so "@机器人 抽老婆" also matches "抽老婆".
        display_text = main_text
        self_id = str(client.uid)
        if mention_ids and any(str(item) == self_id for item in mention_ids):
            removed = False
            bot_name = names.get(self_id) or client.name or ""
            if bot_name:
                token = "@" + bot_name
                if token in display_text:
                    display_text = display_text.replace(token, "", 1).lstrip()
                    removed = True
            if not removed and display_text.startswith("@"):
                parts = display_text.split(maxsplit=1)
                display_text = parts[1].lstrip() if len(parts) > 1 else ""

        media_id = int(message.get("media_id") or 0)
        if media_id <= 0 and isinstance(parsed_body, dict):
            # Some servers nest the media id inside the JSON body.
            for mk_ in ("media_id", "image_id", "file_id", "mediaId"):
                try:
                    media_id = int(parsed_body.get(mk_) or 0)
                except (TypeError, ValueError):
                    media_id = 0
                if media_id > 0:
                    break
        if media_id > 0 and msg_type in ("image", "voice", "resource", "file"):
            ref = f"ocmedia://{chat_id}/{media_id}/orig"
            try:
                url = await asyncio.wait_for(
                    client.resolve_media_url(ref, chat_id, "orig"), timeout=6
                )
            except Exception:
                url = ""
            # Cache the ref even when resolution failed (may be transient), so
            # a later quote of this message can retry resolving the image.
            self._remember_media(msg_id, seq, ref, msg_type)
            if msg_type == "image":
                components.append(Image(file=url) if url else Plain(text="[图片]"))
            elif msg_type == "voice":
                components.append(Record(file=url) if url else Plain(text="[语音]"))
            else:
                file_name = extract_file_name(str(body))
                components.append(
                    File(name=file_name, url=url)
                    if url
                    else Plain(text=f"[文件] {file_name}")
                )

        sender_avatar = ""
        sender_ncuid = ""
        if sender:
            if not sender_name:
                sender_name = sender_id
            sender_avatar = str(sender.get("avatar_url") or "")
            sender_ncuid = str(sender.get("uid_code") or "")
        elif not is_group:
            try:
                profile = await asyncio.wait_for(
                    client.get_user_profile_cached(sender_id), timeout=4
                )
                sender_name = profile.get("nickname") or profile.get("username") or sender_id
                sender_avatar = profile.get("avatar_url") or ""
                sender_ncuid = profile.get("uid_code") or ""
            except Exception:
                sender_name = sender_id

        abm = AstrBotMessage()
        abm.type = (
            MessageType.GROUP_MESSAGE if is_group else MessageType.FRIEND_MESSAGE
        )
        abm.self_id = client.uid
        abm.session_id = chat_id
        abm.message_id = msg_id
        abm.sender = MessageMember(user_id=sender_id, nickname=sender_name)
        abm.message = components
        abm.message_str = display_text
        abm.timestamp = int(message.get("created_at") or time.time())
        abm.raw_message = {
            "chat_id": chat_id,
            "id": msg_id,
            "seq": seq,
            "sender_id": sender_id,
            "sender_name": sender_name,
            "sender_ncuid": sender_ncuid,
            "sender_avatar": sender_avatar,
            "type_name": msg_type,
            "text": display_text,
            "body": str(body),
            "is_group": is_group,
        }
        # Expose presence/typing to other plugins (e.g. astr_people_bot's
        # typing-delay) via raw_message using generic, platform-neutral keys.
        typing = client.is_typing(chat_id, sender_id)
        presence = client.friend_presence(sender_id)
        abm.raw_message["peer_typing"] = typing
        abm.raw_message["peer_online"] = bool(presence.get("is_online"))
        abm.raw_message["presence_status"] = presence.get("presence_status", "")

        online_count = 0
        if is_group and self._presence_enabled:
            # Informational only: read whatever is cached and refresh in the
            # background. Never await here - a slow chat.onlineCount used to
            # time out and take the whole incoming message down with it.
            try:
                online_count = client.cached_online_count(chat_id)
                self._refresh_online_count(chat_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug("[oldchat] 在线人数处理失败(已忽略): %s", exc)
                online_count = 0
        abm.raw_message["chat_online_count"] = online_count
        if is_group:
            group_name = ""
            try:
                info = await asyncio.wait_for(client.group_info(chat_id), timeout=4)
                group_name = info.get("title") or ""
            except Exception:
                group_name = ""
            abm.group = Group(group_id=chat_id, group_name=group_name)

        return abm

    async def _mention_names(
        self, chat_id: str, mention_ids: list, is_group: bool
    ) -> dict[str, str]:
        if not is_group or not mention_ids:
            return {}
        client = self._client
        if client is None:
            return {}
        try:
            members = await asyncio.wait_for(
                client.group_members(chat_id), timeout=4
            )
        except Exception:
            return {}
        return {m["user_id"]: m.get("name") or "" for m in members}

    # -- quoted media resolution -------------------------------------------- #

    @staticmethod
    def _quote_media_id(raw_quote: dict) -> tuple[int, str]:
        """Extract (media_id, kind) from a quote object if it carries media."""
        if not isinstance(raw_quote, dict):
            return 0, ""
        qtype = str(raw_quote.get("type") or "").lower()
        # Some servers inline the media id directly on the quote.
        for key in ("media_id", "image_id", "file_id", "mediaId"):
            try:
                mid = int(raw_quote.get(key) or 0)
            except (TypeError, ValueError):
                mid = 0
            if mid > 0:
                kind = (
                    qtype
                    if qtype in ("image", "voice", "resource", "file", "video")
                    else "image"
                )
                return mid, kind
        # A url may be inlined too.
        for key in ("url", "image_url", "media_url"):
            val = str(raw_quote.get(key) or "")
            if val.startswith("ocmedia://") or val.startswith(("http://", "https://")):
                return -1, val  # sentinel: value is a ref/url, not an id
        return 0, ""

    async def _resolve_quote_image(self, raw_quote: dict, chat_id: str) -> object | None:
        """Resolve the image attached to a quoted message into an Image comp.

        Tries, in order: media id inlined on the quote, a url on the quote, and
        finally a recent-media cache lookup by the quoted message id. Returns
        ``None`` when nothing usable is found, so callers can fall back to the
        plain ``[图片]`` text placeholder.
        """
        client = self._client
        if not client or not self._resolve_quote_media:
            return None

        ref = ""
        kind = "image"
        mid, extra = self._quote_media_id(raw_quote)
        if mid > 0:
            ref = f"ocmedia://{chat_id}/{mid}/orig"
            # ``extra`` carries the quoted media's real kind here. Keeping it
            # matters: without this, a quoted file/voice would be resolved and
            # emitted as an Image component.
            kind = extra or "image"
        elif mid == -1:
            ref = extra

        if not ref:
            # Cache lookup by quoted message id. Quoted ids come in several
            # shapes: "{chat_id}:{seq}", "{seq}", or a server-side message id.
            quote_id = str(raw_quote.get("id") or "")[:128]
            candidates = [quote_id]
            if ":" in quote_id:
                candidates.append(quote_id.split(":", 1)[1])
            for cand in candidates:
                if not cand:
                    continue
                hit = self._media_cache.get(cand)
                if hit and time.time() - hit[0] < 900:
                    ref = hit[1]
                    kind = hit[2]
                    break

        if not ref:
            return None
        # Only images belong in an Image component. Quoting a file/voice/video
        # used to resolve its URL and emit ``Image(file=<non-image>)``, which
        # AstrBot then failed to decode ("cannot identify image file").
        if kind in ("file", "voice", "video", "resource"):
            return None
        try:
            url = await asyncio.wait_for(
                client.resolve_media_url(ref, chat_id, "orig"), timeout=6
            )
        except Exception:
            url = ""
        if not url:
            return None
        return Image(file=url)

    def _remember_media(self, msg_id: str, seq: int, ref: str, kind: str) -> None:
        """Cache a media ref under all id shapes a quote may reference it by."""
        if not ref:
            return
        now = time.time()
        entry = (now, ref, kind)
        keys = {msg_id, str(seq), f"{seq}"}
        for key in keys:
            if key:
                self._media_cache[key] = entry
                self._media_cache.move_to_end(key)
        while len(self._media_cache) > 400:
            self._media_cache.popitem(last=False)

    # -- protection helpers ------------------------------------------------- #

    @staticmethod
    def _fingerprint(text: str) -> str:
        normalized = "".join(str(text).split())
        if not normalized:
            return ""
        return hashlib.sha256(normalized[:4000].encode("utf-8", "ignore")).hexdigest()

    def _remember_outbound(self, text: str) -> None:
        fp = self._fingerprint(text)
        if not fp:
            return
        self._outbound[fp] = time.time()
        while len(self._outbound) > 200:
            self._outbound.popitem(last=False)

    def _is_echo(self, text: str, sender_id: str, sender_name: str) -> bool:
        client = self._client
        # Definitive self-match: always drop to break any feedback loop.
        if client and sender_id and client.uid and sender_id == client.uid:
            return True
        if client and sender_name and client.name and sender_name == client.name:
            return True

        fp = self._fingerprint(text)
        if not fp:
            return False
        sent_at = self._outbound.get(fp)
        if sent_at is None:
            return False
        if time.time() - sent_at > 30:
            self._outbound.pop(fp, None)
            return False
        # A bounced copy of our own reply (possibly from a spoofed/unknown
        # sender). Only apply to substantive text to avoid dropping short,
        # legitimate phrases like "好的" from real users.
        return len("".join(str(text).split())) >= 12

    def _allow_message(self, chat_id: str, sender_id: str) -> bool:
        if self._rate_limit <= 0:
            return True
        now = time.time()
        key = f"{chat_id}:{sender_id}"
        hits = [t for t in self._sender_hits.get(key, []) if now - t < 1.0]
        if len(hits) >= self._rate_limit:
            return False
        hits.append(now)
        self._sender_hits[key] = hits
        if len(self._sender_hits) > 2000:
            for stale in list(self._sender_hits)[:500]:
                self._sender_hits.pop(stale, None)
        return True

    def _is_duplicate(self, msg_id: str) -> bool:
        now = time.time()
        cached = self._seen.get(msg_id)
        if cached is not None and now - cached < DEDUPE_TTL:
            return True
        self._seen[msg_id] = now
        self._seen.move_to_end(msg_id)
        while len(self._seen) > DEDUPE_MAX:
            self._seen.popitem(last=False)
        return False
