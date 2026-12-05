"""AstrBot event implementation for the OldChat (ocnext) adapter.

Media loading is hardened against local file disclosure and SSRF:

* ``file://`` / plain local paths are only honoured when the operator has
  explicitly enabled them (``allow_local_files``) and the resolved path is not
  inside a sensitive system directory.
* Remote downloads go through the client, which enforces scheme/SSRF checks
  and a hard size cap.
* Outbound text is sanitized and length-capped to prevent flooding.
"""

from __future__ import annotations

import asyncio
import base64
import difflib
import hashlib
import mimetypes
import re
import time
import unicodedata
from collections import OrderedDict, deque
from pathlib import Path
from urllib.parse import unquote, urlparse

from astrbot.api import logger
from astrbot.api.event import AstrMessageEvent, MessageChain
from astrbot.api.message_components import (
    At,
    AtAll,
    Face,
    File,
    Image,
    Plain,
    Reply,
)
from astrbot.api.platform import AstrBotMessage, PlatformMetadata

from .oldchat_client import (
    MAX_TEXT_CHARS,
    OldChatClient,
    sanitize_text,
    strip_think_tags,
)

_IMAGE_MAGIC = (
    (b"\xff\xd8\xff", "image/jpeg", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", "image/png", ".png"),
    (b"GIF87a", "image/gif", ".gif"),
    (b"GIF89a", "image/gif", ".gif"),
    (b"RIFF", "image/webp", ".webp"),
)

# Directories that must never be read back out to a chat, even if local file
# sending is enabled (blocks classic /etc/passwd style injection payloads).
_SENSITIVE_DIRS = (
    "/etc/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/boot/",
    "/var/run/",
    "/root/.ssh/",
    "/root/.aws/",
    "/root/.gnupg/",
    "/home/",
)


def _sniff_image(data: bytes) -> tuple[str, str]:
    for magic, mime, ext in _IMAGE_MAGIC:
        if data.startswith(magic):
            return mime, ext
    return "image/jpeg", ".jpg"


def _source_name(source: str, fallback: str) -> str:
    if source.startswith(("base64://", "data:")):
        return ""
    if source.startswith(("http://", "https://")):
        name = unquote(urlparse(source).path.rsplit("/", 1)[-1])
    else:
        name = Path(source.removeprefix("file://")).name
    return Path(name).name or fallback


def _is_safe_local_path(raw: str) -> bool:
    try:
        resolved = str(Path(raw).expanduser().resolve())
    except Exception:
        return False
    low = resolved.lower() + "/"
    for bad in _SENSITIVE_DIRS:
        if low.startswith(bad) or ("/" + bad) in low:
            return False
    return True


async def _load_source(client: OldChatClient, source: str) -> bytes:
    if source.startswith("base64://"):
        return base64.b64decode(source[len("base64://"):])
    if source.startswith("data:"):
        return base64.b64decode(source.partition(",")[2])
    if source.startswith(("http://", "https://")):
        # The client validates scheme, private-network access and size.
        return await client.download(source)

    # Local file: opt-in + path checks.
    if not client.allow_local_files:
        raise ValueError("本地文件发送已被禁用（allow_local_files=false）")
    local = source.removeprefix("file://")
    if local.startswith(("http://", "https://")):
        raise ValueError("非法的媒体地址")
    local = unquote(local)
    if not _is_safe_local_path(local):
        raise ValueError("拒绝读取敏感目录下的文件")
    return Path(local).read_bytes()


async def _resolve_media_bytes(
    client: OldChatClient, seg, kind: str
) -> tuple[bytes, str, str]:
    """Resolves Image/File segments into (bytes, filename, mime)."""
    if kind == "image":
        candidates = [seg.file, seg.url, seg.path]
    else:
        candidates = [getattr(seg, "file_", ""), seg.url]
    sources = [str(item) for item in candidates if item]
    if not sources:
        raise ValueError("media source is empty")

    data = None
    source = sources[0]
    last_error: Exception | None = None
    for candidate in sources:
        try:
            data = await _load_source(client, candidate)
            source = candidate
            break
        except Exception as exc:  # noqa: BLE001
            last_error = exc
    if data is None:
        raise last_error or ValueError("media source is empty")
    if len(data) > client.max_download_bytes:
        raise ValueError("媒体文件过大，已拒绝发送")

    if kind == "image":
        mime, ext = _sniff_image(data)
        name = _source_name(source, "") or f"image{ext}"
        guessed, _ = mimetypes.guess_type(name)
        if guessed and guessed.startswith("image/"):
            mime = guessed
        return data, name, mime

    fallback = "file.bin"
    name = _source_name(source, "")
    if not name and kind == "file":
        name = getattr(seg, "name", "") or ""
    name = Path(name or fallback).name
    guessed, _ = mimetypes.guess_type(name)
    mime = guessed or "application/octet-stream"
    return data, name, mime


# Outbound dedupe: the last line of defence against duplicate delivery.
# AstrBot's respond stage may send a result chain more than once across
# plugin hooks and its own segmented-reply logic (especially for mixed
# text+image chains, where the framework's plain-text dedupe does not apply).
# We remember a fingerprint of each just-sent chain per conversation and drop
# identical sends inside a short window. Keyed by chat id so two users never
# suppress each other, and short enough that legitimate retries still go out.
_OUTBOUND_DEDUPE: OrderedDict[str, float] = OrderedDict()
_OUTBOUND_DEDUPE_WINDOW = 12.0
_OUTBOUND_DEDUPE_MAX = 500

# Near-duplicate tracking. The exact fingerprint above only catches byte-equal
# text; in practice a reply is often re-sent with a stray space or a different
# quote character (``100 句"…"`` vs ``100句"…"``), which used to slip through and
# reach the user twice. We therefore compare normalized text with a similarity
# ratio over a longer window. Only long-ish texts are compared so ordinary short
# interjections (``嗯嗯`` / ``嗯嗯~``) are never treated as duplicates.
_OUTBOUND_RECENT: dict[str, deque] = {}
_OUTBOUND_RECENT_WINDOW = 90.0
_OUTBOUND_RECENT_MAX = 12
_SIMILAR_RATIO = 0.90
_SIMILAR_MIN_LEN = 12

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_QUOTE_FOLD = {
    "\u201c": '"',
    "\u201d": '"',
    "\u2018": "'",
    "\u2019": "'",
    "\u300c": '"',
    "\u300d": '"',
    "\u300e": '"',
    "\u300f": '"',
    "\u300a": '"',
    "\u300b": '"',
}
_EDGE_PUNCT = "。．.!！?？~～,，、;；:：\"'()（）[]【】…—-_*"


def _norm_text(text: str) -> str:
    """Normalizes text so cosmetic differences cannot defeat dedupe.

    Applies NFKC (full-width to half-width), drops zero-width/bidi controls,
    folds the common CJK quote styles and removes *all* whitespace plus edge
    punctuation. Two replies that differ only by a stray space, a full-width
    quote or a trailing ``~`` therefore normalize to the same string.
    """
    if not text:
        return ""
    out = unicodedata.normalize("NFKC", str(text))
    out = _ZERO_WIDTH_RE.sub("", out)
    for src, dst in _QUOTE_FOLD.items():
        out = out.replace(src, dst)
    out = "".join(ch for ch in out if not ch.isspace())
    return out.strip(_EDGE_PUNCT)


def _chain_fingerprint(chain: list) -> str:
    """Stable fingerprint of the *deliverable* content of a message chain."""
    parts: list[str] = []
    for seg in chain or []:
        if isinstance(seg, Plain):
            # Normalize away reasoning tags and cosmetic differences (spaces,
            # full-width quotes, zero-width chars) so a reply with a leaked
            # ``</think>`` or a stray space and its clean twin dedupe to one send.
            text = _norm_text(strip_think_tags(str(seg.text or "")))
            if text:
                parts.append("t:" + text)
        elif isinstance(seg, Image):
            src = str(getattr(seg, "file", "") or getattr(seg, "url", "") or "")
            parts.append("i:" + src)
        elif isinstance(seg, File):
            src = str(
                getattr(seg, "file_", "")
                or getattr(seg, "file", "")
                or getattr(seg, "url", "")
                or ""
            )
            name = str(getattr(seg, "name", "") or "")
            parts.append("f:" + src + "|" + name)
        elif isinstance(seg, Record):
            src = str(getattr(seg, "file", "") or getattr(seg, "url", "") or "")
            parts.append("r:" + src)
        elif isinstance(seg, Face):
            parts.append("e:" + str(getattr(seg, "id", "") or ""))
    if not parts:
        return ""
    return hashlib.sha256("|".join(parts).encode("utf-8", "ignore")).hexdigest()


def _plain_text_of(chain: list) -> str:
    return "".join(
        str(getattr(seg, "text", "") or "")
        for seg in chain or []
        if isinstance(seg, Plain)
    )


def _is_duplicate_text(chat_id: str, text: str) -> bool:
    """Near-duplicate check for a conversation's recent outbound texts."""
    norm = _norm_text(strip_think_tags(text))
    if not norm:
        return False
    now = time.time()
    seen = _OUTBOUND_RECENT.get(chat_id)
    if seen is None:
        seen = deque(maxlen=_OUTBOUND_RECENT_MAX)
        _OUTBOUND_RECENT[chat_id] = seen
    for sent_at, prev in list(seen):
        if now - sent_at > _OUTBOUND_RECENT_WINDOW:
            continue
        # Short interjections ("嗯嗯", "好的呀") legitimately repeat in a chat;
        # only the 12s exact-fingerprint window applies to them.
        if min(len(prev), len(norm)) < _SIMILAR_MIN_LEN:
            continue
        if prev == norm:
            return True
        if difflib.SequenceMatcher(None, prev, norm).ratio() >= _SIMILAR_RATIO:
            return True
    seen.append((now, norm))
    return False


def _is_duplicate_send(chat_id: str, chain: list) -> bool:
    fp = _chain_fingerprint(chain)
    if not fp:
        return False
    key = f"{chat_id}|{fp}"
    now = time.time()
    seen = _OUTBOUND_DEDUPE.get(key)
    exact = seen is not None and now - seen < _OUTBOUND_DEDUPE_WINDOW

    text = _plain_text_of(chain)
    near = _is_duplicate_text(chat_id, text) if text.strip() else False

    _OUTBOUND_DEDUPE[key] = now
    _OUTBOUND_DEDUPE.move_to_end(key)
    while len(_OUTBOUND_DEDUPE) > _OUTBOUND_DEDUPE_MAX:
        _OUTBOUND_DEDUPE.popitem(last=False)
    return exact or near


_MEDIA_REASON_MAP = {
    "MEDIA_TOO_LARGE": "文件太大",
    "INVALID_FILE_SIZE": "文件太大",
    "IMAGE_TOO_LARGE": "图片太大",
    "UPLOAD_FAILED": "服务器拒绝了上传",
    "UNSAFE_URL": "地址不安全",
    "HTTP_ERROR": "服务器返回错误",
    "FLOOD_WAIT": "发送太频繁被限流",
    "DECRYPT_FAILED": "连接加密异常",
    "EMPTY_RESULT": "服务器无响应",
}


def _media_error_reason(exc: BaseException | None) -> str:
    """Turns a send failure into something a human can read.

    ``str(asyncio.TimeoutError())`` is empty, which is exactly why the old
    code produced a bare ``[发送失败]`` with no explanation.
    """
    if exc is None:
        return "未知错误"
    code = str(getattr(exc, "code", "") or "")
    if code:
        # Keep unknown codes visible: they are the only clue the operator has
        # when the server omits a human-readable message.
        return _MEDIA_REASON_MAP.get(code, code[:60])
    detail = str(exc).strip()
    if isinstance(exc, asyncio.TimeoutError) or "timeout" in type(exc).__name__.lower():
        return "网络超时"
    if "timed out" in detail.lower() or "timeout" in detail.lower():
        return "网络超时"
    if detail:
        return detail[:60]
    return f"{type(exc).__name__}"


async def send_chain(
    client: OldChatClient,
    chat_id: str,
    is_group: bool,
    chain: list,
) -> None:
    """Sends an AstrBot message chain through the OldChat protocol."""
    if _is_duplicate_send(chat_id, chain):
        return
    text_parts: list[str] = []
    mentions: list[int] = []
    mention_all = False
    quote: dict | None = None
    media_items: list[tuple[str, object]] = []

    for seg in chain:
        if isinstance(seg, Plain):
            text_parts.append(sanitize_text(str(seg.text), MAX_TEXT_CHARS))
        elif isinstance(seg, AtAll):
            mention_all = True
            text_parts.append("@所有人 ")
        elif isinstance(seg, At):
            uid = str(seg.qq)
            name = sanitize_text(str(seg.name or uid), 64)
            if is_group and uid.isdigit() and 0 < int(uid) < (1 << 63):
                mentions.append(int(uid))
            text_parts.append(f"@{name} ")
        elif isinstance(seg, Reply):
            quote = {
                "id": str(seg.id)[:128],
                "from_uid": str(seg.sender_id or "")[:64],
                "from_name": sanitize_text(str(seg.sender_nickname or ""), 64),
                "type": "text",
                "text": sanitize_text(str(seg.message_str or ""), 1000),
            }
            quote = {k: v for k, v in quote.items() if v != ""}
        elif isinstance(seg, Image):
            media_items.append(("image", seg))
        elif isinstance(seg, File):
            media_items.append(("file", seg))
        elif isinstance(seg, Face):
            text_parts.append("[表情]")

    text = "".join(text_parts).strip()
    if text:
        await client.send_text(
            chat_id,
            text,
            mentions=mentions,
            mention_all=mention_all,
            quote=quote,
        )
        quote = None

    for kind, seg in media_items:
        label = "图片" if kind == "image" else "文件"
        data = None
        filename = "file.bin"
        mime = "application/octet-stream"
        sent = False
        last_exc: BaseException | None = None

        # One retry: slow mobile networks routinely time out a single upload
        # even though the next attempt succeeds. Never surface a bare
        # ``[发送失败]`` with an empty reason (asyncio.TimeoutError formats as
        # an empty string) - that used to leave the user with a cryptic marker
        # and the model still claiming the file had been delivered.
        for attempt in range(2):
            if attempt:
                await asyncio.sleep(1.5)
            try:
                if data is None:
                    data, filename, mime = await asyncio.wait_for(
                        _resolve_media_bytes(client, seg, kind), timeout=45
                    )
                if kind == "image":
                    await client.send_image(
                        chat_id, data, filename=filename, mime=mime, quote=quote
                    )
                else:
                    await client.send_file(
                        chat_id, data, filename=filename, mime=mime, quote=quote
                    )
                sent = True
                break
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                logger.warning(
                    "[oldchat] 发送%s失败(第%d次): %s: %s",
                    label,
                    attempt + 1,
                    type(exc).__name__,
                    exc or "(无错误信息)",
                )

        if not sent:
            reason = _media_error_reason(last_exc)
            logger.error("[oldchat] %s最终发送失败: %s", label, reason)
            try:
                await client.send_text(chat_id, f"（{label}没发出去：{reason}）")
            except Exception:  # noqa: BLE001
                pass
            continue
        quote = None


class OldChatEvent(AstrMessageEvent):
    """AstrBot event bound to one OldChat conversation."""

    def __init__(
        self,
        message_str: str,
        message_obj: AstrBotMessage,
        platform_meta: PlatformMetadata,
        session_id: str,
        client: OldChatClient,
        *,
        is_group: bool,
    ) -> None:
        super().__init__(message_str, message_obj, platform_meta, session_id)
        self.client = client
        self.is_group = is_group
        self.chat_id = session_id

    async def send(self, message: MessageChain) -> None:
        if message is not None and message.chain:
            raw = self.message_obj.raw_message or {}
            for seg in message.chain:
                if isinstance(seg, Reply):
                    if not seg.sender_id:
                        seg.sender_id = str(raw.get("sender_id", ""))[:64]
                    if not seg.sender_nickname:
                        seg.sender_nickname = sanitize_text(
                            str(raw.get("sender_name", "")), 64
                        )
                    if not seg.message_str:
                        seg.message_str = sanitize_text(
                            str(raw.get("text", "")), 1000
                        )
                    if not seg.id:
                        seg.id = str(raw.get("id", ""))[:128]
            await send_chain(self.client, self.chat_id, self.is_group, message.chain)
        await super().send(message)
