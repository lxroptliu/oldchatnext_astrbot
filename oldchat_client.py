"""OldChat (ocnext) protocol client.

Reimplements the client side of the OldChat "ocnext" RPC protocol:

* Noise_NK_25519_ChaChaPoly_SHA256 handshake over ``POST /v3/rpc``.
* Encrypted RPC batch calls (``{"token": ..., "calls": [...]}``).
* Encrypted WebSocket message stream at ``/v3/ws``.
* Media upload (init -> chunk -> complete) used to send images.

Security hardening in this version:

* ``base_url`` is only redirected by the bootstrap document for official
  hosts (default primary / discovery domain); a custom third-party server is
  never redirected (prevents credential exfiltration). Noise public keys are
  always discovered from the bootstrap document, independently of that switch.
* Optional ``pinned_pubkey`` / ``pinned_key_id`` trust anchor for the Noise
  handshake. When set, a mismatching server key aborts the connection.
* Media downloads are restricted to http(s); private/loopback/link-local
  targets are blocked by default to stop SSRF.
* Token state files are written with 0600 permissions.
* Incoming text is sanitized (control characters stripped, length capped).

Only the official server protocol is used; no Android code is required.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from astrbot.api import logger

DEFAULT_BOOTSTRAP = "http://oc.mcl0.cn/bootstrap.json"
DEFAULT_BASE = "http://39.106.204.155"

NAME = b"Noise_NK_25519_ChaChaPoly_SHA256"
PROLOGUE = b"ocnext-v3"
PROTOCOL_HTTP = "/v3/rpc"
PROTOCOL_KEYS = "/v3/keys"
PROTOCOL_WS = "/v3/ws"

MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MAX_TEXT_CHARS = 4096

# WebSocket tuning for unreliable mobile links. The defaults (10s handshake,
# no keepalive) produced a reconnect loop of ``1006`` disconnects on slow
# connections: the handshake timed out, and idle NAT mappings silently dropped
# established sockets because no ping was ever sent.
WS_OPEN_TIMEOUT = 30.0
WS_PING_INTERVAL = 25.0
WS_PING_TIMEOUT = 25.0
WS_HELLO_TIMEOUT = 30.0

CLIENTS: dict[str, "OldChatClient"] = {}
"""Active clients keyed by AstrBot platform id (adapter sets this)."""

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# Thinking/reasoning models leak tags such as ``</think>`` into visible text.
# Strip them on the outbound path as a last line of defence so no plugin can
# accidentally publish raw reasoning tags to the chat.
_THINK_WORD = r"(?:think|thinking|reasoning|thought|analysis)"
_THINK_PATTERNS = (
    re.compile(r"<\s*(" + _THINK_WORD + r")\b[^>]*>.*?<\s*/\s*\1\s*>", re.I | re.S),
    re.compile(r"<\s*/?\s*" + _THINK_WORD + r"\b[^>]*/?\s*>", re.I),
)


def strip_think_tags(text: str) -> str:
    """Remove reasoning tags (and their bodies) from model output."""
    out = str(text or "")
    if not out:
        return out
    for pattern in _THINK_PATTERNS:
        out = pattern.sub("", out)
    out = re.sub(r"\n{3,}", "\n\n", out.strip())
    return out


def sanitize_text(text: str, limit: int = MAX_TEXT_CHARS) -> str:
    """Strip control/escape characters and cap the length of untrusted text."""
    if not text:
        return ""
    cleaned = strip_think_tags(str(text))
    cleaned = _CONTROL_RE.sub("", cleaned).replace("\r", "")
    cleaned = "".join(ch for ch in cleaned if ch in ("\n", "\t") or ord(ch) >= 32)
    if limit > 0 and len(cleaned) > limit:
        cleaned = cleaned[:limit] + "…"
    return cleaned


def is_safe_http_url(url: str, block_private: bool = True) -> bool:
    """Return True only for well-formed http(s) URLs, optionally blocking LAN."""
    if not url:
        return False
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = parsed.hostname or ""
    if not host:
        return False
    if block_private:
        low = host.lower()
        if low == "localhost" or low.endswith(".localhost") or low.endswith(".local"):
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return True  # a DNS name; resolution happens inside aiohttp
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return False
    return True


def validate_base_url(url: str) -> str:
    """Validate and normalize the user-supplied server address."""
    base = (url or DEFAULT_BASE).strip().rstrip("/")
    if not base or not is_safe_http_url(base, block_private=False):
        raise OldChatError(
            "BAD_BASE_URL", "base_url 必须是合法的 http:// 或 https:// 地址"
        )
    return base


class OldChatError(Exception):
    """Raised when the server returns a failed RPC result."""

    def __init__(self, code: str = "", message: str = "") -> None:
        self.code = code or "ERROR"
        self.message = message or self.code
        super().__init__(f"{self.code}: {self.message}")


class OldChatAuthError(OldChatError):
    """Raised when the access token is missing or has expired."""


class OldChatFloodError(OldChatError):
    """Raised when the server applies a flood wait."""

    def __init__(self, seconds: int) -> None:
        self.seconds = max(1, int(seconds))
        super().__init__("FLOOD_WAIT", f"操作过于频繁，请 {self.seconds} 秒后再试")


# --------------------------------------------------------------------------- #
# Noise helpers
# --------------------------------------------------------------------------- #


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    prk = _hmac_sha256(ck, ikm)
    t1 = _hmac_sha256(prk, b"\x01")
    t2 = _hmac_sha256(prk, t1 + b"\x02")
    return t1, t2


def _noise_nonce(counter: int) -> bytes:
    buf = bytearray(12)
    for i in range(8):
        buf[i + 4] = (counter >> (i * 8)) & 0xFF
    return bytes(buf)


def _mix_hash(h: bytes, data: bytes) -> bytes:
    return hashlib.sha256(h + data).digest()


def _encode_header(frame_type: int, key_id: int, counter: int, sid: bytes) -> bytes:
    buf = bytearray(26)
    buf[0] = 1
    buf[1] = ((frame_type & 3) << 6) | (key_id & 63)
    buf[2:18] = sid[:16].ljust(16, b"\x00")
    for i in range(8):
        buf[18 + i] = (counter >> (56 - i * 8)) & 0xFF
    return bytes(buf)


def _next_random_id() -> int:
    # Cryptographically secure: unpredictable message ids make spoofing harder.
    return secrets.randbits(62) or 1


def format_size(size: int) -> str:
    """Formats a byte size the same way the official client does."""
    if size <= 0:
        return ""
    value = float(size)
    units = ("B", "KB", "MB", "GB")
    index = 0
    while value >= 1024 and index < 3:
        value /= 1024
        index += 1
    if index == 0:
        return f"{int(value)} B"
    return f"{value:.1f} {units[index]}"


class _NoiseSession:
    """One Noise NK session shared by HTTP RPC and the WebSocket."""

    def __init__(self) -> None:
        self.key_id = 1
        self.server_pub: bytes | None = None
        self.ck: bytes = b""
        self.h: bytes = b""
        self.eph: X25519PrivateKey | None = None
        self.sid: bytes = b""
        self.c2s: bytes = b""
        self.s2c: bytes = b""
        self.send_counter: int = (
            ((int(time.time() * 1000) * 1000) & ((1 << 48) - 1)) << 16
        )

    def start(self, server_pub: bytes, key_id: int) -> bytes:
        """Builds the first handshake message (``-> e, es, payload``)."""
        if len(server_pub) != 32:
            raise OldChatError("BAD_SERVER_KEY", "服务器公钥长度必须为 32 字节")
        self.key_id = key_id
        self.server_pub = server_pub
        self.eph = X25519PrivateKey.generate()
        eph_pub = self.eph.public_key().public_bytes_raw()

        h = bytearray(NAME)
        ck = bytes(h)
        h = _mix_hash(bytes(h), PROLOGUE)
        h = _mix_hash(h, server_pub)
        h = _mix_hash(h, eph_pub)
        shared = self.eph.exchange(X25519PublicKey.from_public_bytes(server_pub))
        ck, key = _hkdf2(ck, shared)

        payload = b'{"client":"ocnext-android"}'
        sealed = ChaCha20Poly1305(key).encrypt(_noise_nonce(0), payload, h)
        h = _mix_hash(h, sealed)

        self.ck = ck
        self.h = h
        header = _encode_header(1, key_id, 0, b"\x00" * 16)
        return header + eph_pub + sealed

    def finish(self, response: bytes) -> dict:
        """Processes the server handshake response and derives session keys."""
        if len(response) < 74:
            raise OldChatError("BAD_HANDSHAKE", "Noise 握手响应过短")
        if response[0] != 1 or (response[1] >> 6) != 2:
            raise OldChatError("BAD_HANDSHAKE", "Noise 握手帧类型异常")
        self.sid = response[2:18]
        rest = response[26:]
        if len(rest) < 48:
            raise OldChatError("BAD_HANDSHAKE", "无效的 Noise NK 响应")
        server_eph = rest[:32]
        ciphertext = rest[32:]

        h = _mix_hash(self.h, server_eph)
        assert self.eph is not None
        shared = self.eph.exchange(X25519PublicKey.from_public_bytes(server_eph))
        ck, key = _hkdf2(self.ck, shared)
        plaintext = ChaCha20Poly1305(key).decrypt(_noise_nonce(0), ciphertext, h)
        h = _mix_hash(h, ciphertext)

        c2s, s2c = _hkdf2(ck, b"")
        self.ck = ck
        self.h = h
        self.c2s = c2s
        self.s2c = s2c
        return json.loads(plaintext.decode("utf-8"))

    def encrypt(self, data: bytes) -> bytes:
        self.send_counter = (self.send_counter + 1) & ((1 << 64) - 1)
        header = _encode_header(0, self.key_id, self.send_counter, self.sid)
        sealed = ChaCha20Poly1305(self.c2s).encrypt(
            _noise_nonce(self.send_counter), data, header
        )
        return header + sealed

    def decrypt(self, frame: bytes) -> dict:
        if len(frame) < 42 or frame[0] != 1 or (frame[1] >> 6) != 0:
            raise OldChatError("BAD_FRAME", "服务器帧格式异常")
        counter = 0
        for i in range(8):
            counter = (counter << 8) | frame[18 + i]
        plaintext = ChaCha20Poly1305(self.s2c).decrypt(
            _noise_nonce(counter), frame[26:], frame[:26]
        )
        return json.loads(plaintext.decode("utf-8"))


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #


class OldChatClient:
    """Async OldChat client with RPC, WebSocket and media helpers."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE,
        *,
        token: str = "",
        username: str = "",
        password: str = "",
        state_path: str | os.PathLike | None = None,
        timeout: int = 30,
        pinned_pubkey: str = "",
        pinned_key_id: int | None = None,
        allow_bootstrap: bool | None = None,
        block_private_media: bool = True,
        allow_local_files: bool = True,
        max_download_bytes: int = MAX_DOWNLOAD_BYTES,
    ) -> None:
        self.base_url = validate_base_url(base_url)
        self.token = token or ""
        self.username = username or ""
        self.password = password or ""
        self.timeout = timeout
        self.state_path = Path(state_path) if state_path else None

        self.pinned_pubkey = re.sub(r"[^0-9a-fA-F]", "", pinned_pubkey or "").lower()
        if self.pinned_pubkey and len(self.pinned_pubkey) != 64:
            raise OldChatError(
                "BAD_PIN", "pinned_pubkey 必须是 64 位十六进制 X25519 公钥"
            )
        self.pinned_key_id = pinned_key_id
        # Service discovery: the bootstrap host (e.g. oc.mcl0.cn) is only a
        # discovery front door - it does NOT serve /v3/rpc (returns 404). The
        # real backend is advertised in bootstrap.json. If the user pointed
        # base_url at that host (or at the default primary), treat it as the
        # official server and let bootstrap resolve the real backend.
        # A genuinely custom third-party host is never redirected, which keeps
        # the credential-exfiltration / MITM protection intact.
        bootstrap_host = (urlparse(DEFAULT_BOOTSTRAP).hostname or "").lower()
        current_host = (urlparse(self.base_url).hostname or "").lower()
        self._is_discovery_host = bool(bootstrap_host) and current_host == bootstrap_host
        self._official_host = self.base_url == DEFAULT_BASE or self._is_discovery_host
        if self._is_discovery_host:
            # The discovery host never serves /v3/rpc; redirection is mandatory
            # for the connection to work at all, even if the caller explicitly
            # set allow_bootstrap=False (that switch is about NOT trusting a
            # document to move us OFF a custom server - we are not on one).
            self.allow_bootstrap = True
        elif allow_bootstrap is None:
            self.allow_bootstrap = self._official_host
        else:
            # An explicit False is respected for the default primary/custom
            # hosts. An explicit True only applies to official hosts, never to
            # an arbitrary third-party server.
            self.allow_bootstrap = bool(allow_bootstrap) and self._official_host
        self.block_private_media = bool(block_private_media)
        self.allow_local_files = bool(allow_local_files)
        self.max_download_bytes = max(1024, int(max_download_bytes))

        self.uid: str = ""
        self.ncuid: str = ""
        self.name: str = ""
        self.avatar: str = ""
        self.pts: int = 0
        self.user: dict = {}

        self._session: aiohttp.ClientSession | None = None
        self._noise = _NoiseSession()
        self.ws_connected: bool = False
        # True once a hello_ok was received on the current attempt. The adapter
        # uses it to reset its backoff after a *successful* run, since
        # ``ws_connected`` is cleared as soon as the socket closes.
        self.ws_ever_ok: bool = False
        self._rpc_lock = asyncio.Lock()
        self._auth_lock = asyncio.Lock()
        self._group_cache: dict[str, dict] = {}
        self._member_cache: dict[str, tuple[float, list[dict]]] = {}
        self._profile_cache: dict[str, tuple[float, dict]] = {}
        self._media_url_cache: dict[str, tuple[float, str]] = {}
        self._last_pts_save = 0.0
        self._last_pts_value = 0

        # Presence / typing state, kept in-memory and used by the adapter to
        # enrich inbound events. Refreshed lazily and cached per the doc's
        # "reuse cache" rule (friends.list / chat.onlineCount are rate-limited).
        self._presence: dict[str, dict] = {}  # user_id -> {is_online, presence_status, ts}
        self._presence_ts = 0.0
        self._online_count: dict[str, tuple[float, int]] = {}  # chat_id -> (ts, online)
        self.typing_state: dict[str, dict[str, float]] = {}  # chat_id -> {user_id -> ts}

    # -- lifecycle ---------------------------------------------------------- #

    async def _http(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                trust_env=True,
                auto_decompress=True,
            )
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()

    async def _raw_post(self, path: str, data: bytes) -> tuple[int, bytes]:
        session = await self._http()
        headers = {"Content-Type": "application/octet-stream"}
        async with session.post(self.base_url + path, data=data, headers=headers) as resp:
            return resp.status, await resp.read()

    async def _raw_get_json(self, url: str) -> dict:
        if not is_safe_http_url(url, block_private=False):
            raise OldChatError("UNSAFE_URL", "拒绝访问非法的地址")
        session = await self._http()
        async with session.get(url) as resp:
            resp.raise_for_status()
            return await resp.json(content_type=None)

    # -- handshake ---------------------------------------------------------- #

    async def ensure_session(self, force: bool = False) -> None:
        if not force and self._noise.sid and self._noise.c2s:
            return
        server_pub, key_id = await self._fetch_server_keys()
        frame = self._noise.start(server_pub, key_id)
        status, body = await self._raw_post(PROTOCOL_HTTP, frame)
        if status < 200 or status >= 300:
            raise OldChatError(
                "HANDSHAKE_HTTP",
                f"握手失败 HTTP {status}: {body.decode('utf-8', 'ignore')[:120]}",
            )
        self._noise.finish(body)

    async def _fetch_server_keys(self) -> tuple[bytes, int]:
        """Fetch, validate and (optionally) pin the server's Noise pubkey."""
        keys: list[dict] = []
        last_error: Exception | None = None

        # 1) A custom / self-hosted server may expose /v3/keys. The official
        #    server does NOT (it returns 404) - that is expected, not fatal.
        try:
            data = await self._raw_get_json(self.base_url + PROTOCOL_KEYS)
            if isinstance(data, dict):
                keys = data.get("keys") or []
        except Exception as exc:  # noqa: BLE001
            last_error = exc

        # 2) The official bootstrap document is the authoritative source of
        #    the Noise public keys. Always consult it for keys - even when the
        #    caller disabled base_url redirection. ``allow_bootstrap`` governs
        #    ONLY whether the document may change base_url, never whether we
        #    may learn the public key. Without this split, the official server
        #    (whose /v3/keys is 404) could not be contacted at all.
        if not keys:
            try:
                boot = await self._raw_get_json(DEFAULT_BOOTSTRAP)
                if isinstance(boot, dict):
                    if self.allow_bootstrap and boot.get("base_url"):
                        candidate = str(boot["base_url"]).strip().rstrip("/")
                        if is_safe_http_url(candidate, block_private=False):
                            self.base_url = candidate
                    keys = boot.get("server_keys") or []
            except Exception as exc:  # noqa: BLE001
                last_error = last_error or exc

        if not keys:
            if self.pinned_pubkey:
                logger.warning(
                    "[oldchat] 无法获取在线公钥，使用已配置的固定公钥继续连接"
                )
                return bytes.fromhex(self.pinned_pubkey), self.pinned_key_id or 1
            raise OldChatError(
                "NO_SERVER_KEYS", f"无法获取服务器公钥: {last_error or ''}"[:200]
            )

        chosen = None
        for item in keys:
            if not isinstance(item, dict):
                continue
            if item.get("public_hex") and (item.get("active") or chosen is None):
                chosen = item
                if item.get("active"):
                    break

        if not chosen:
            if self.pinned_pubkey:
                return bytes.fromhex(self.pinned_pubkey), self.pinned_key_id or 1
            raise OldChatError("NO_SERVER_KEYS", "服务器未提供可用的公钥")

        pub_hex = re.sub(r"[^0-9a-fA-F]", "", str(chosen["public_hex"])).lower()
        key_id = int(chosen.get("key_id") or 1)
        if len(pub_hex) != 64:
            raise OldChatError("BAD_SERVER_KEY", "服务器公钥格式非法")

        if self.pinned_pubkey and pub_hex != self.pinned_pubkey:
            raise OldChatError(
                "KEY_PIN_MISMATCH",
                "服务器公钥与配置的固定公钥不一致，已拒绝连接（疑似中间人攻击）",
            )
        if self.pinned_key_id and key_id != self.pinned_key_id:
            raise OldChatError(
                "KEY_PIN_MISMATCH", "服务器 key_id 与配置不一致，已拒绝连接"
            )
        return bytes.fromhex(pub_hex), key_id

    # -- RPC ---------------------------------------------------------------- #

    async def rpc(
        self,
        method: str,
        params: dict | None = None,
        *,
        auth: bool = True,
        _auth_retry: int = 0,
    ) -> dict:
        """Calls a single RPC method and returns its ``r`` object."""
        try:
            return await self._rpc_once(method, params, auth=auth)
        except OldChatAuthError:
            # Re-login outside the RPC lock: ``login()`` itself performs RPCs.
            if auth and self.username and self.password and _auth_retry < 1:
                await self.login()
                return await self.rpc(
                    method, params, auth=auth, _auth_retry=_auth_retry + 1
                )
            raise

    async def _rpc_once(
        self, method: str, params: dict | None, *, auth: bool
    ) -> dict:
        async with self._rpc_lock:
            await self.ensure_session()
            return await self._rpc_request(method, params, auth=auth, _retry=0)

    async def _rpc_request(
        self, method: str, params: dict | None, *, auth: bool, _retry: int
    ) -> dict:
        payload: dict[str, Any] = {"calls": [{"id": 1, "m": method, "p": params or {}}]}
        if auth and self.token:
            payload["token"] = self.token
        frame = self._noise.encrypt(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        )
        status, body = await self._raw_post(PROTOCOL_HTTP, frame)

        text = body.decode("utf-8", "ignore").strip() if body else ""
        if status == 429:
            seconds = 3
            if text.startswith("FLOOD_WAIT_"):
                try:
                    seconds = int(text[len("FLOOD_WAIT_"):])
                except ValueError:
                    pass
            raise OldChatFloodError(seconds)

        if status in (401, 403) or "SESSION_REQUIRED" in text:
            if _retry < 2:
                await self.ensure_session(force=True)
                return await self._rpc_request(
                    method, params, auth=auth, _retry=_retry + 1
                )
            if "UNAUTHORIZED" in text or auth:
                raise OldChatAuthError("UNAUTHORIZED", "登录状态已失效")
            raise OldChatError("SESSION_REQUIRED", "加密会话已过期")

        if status < 200 or status >= 300:
            raise OldChatError("HTTP_ERROR", f"HTTP {status}: {text[:160]}")

        try:
            result = self._noise.decrypt(body)
        except Exception as exc:
            raise OldChatError("DECRYPT_FAILED", f"响应解密失败: {exc}") from exc

        items = result.get("results") or []
        if not items:
            raise OldChatError("EMPTY_RESULT", "服务器未返回结果")
        item = items[0]
        if not isinstance(item, dict):
            raise OldChatError("BAD_RESULT", "服务器返回格式异常")
        if not item.get("ok"):
            code = str(item.get("err") or "ERROR")
            msg = sanitize_text(str(item.get("msg") or ""), 200)
            if code == "UNAUTHORIZED":
                raise OldChatAuthError(code, msg or "登录状态已失效")
            raise OldChatError(code, msg)
        return item.get("r") or {}

    # -- auth --------------------------------------------------------------- #

    async def login(self) -> dict:
        """Logs in with username/password (or validates an existing token)."""
        async with self._auth_lock:
            if self.username and self.password:
                result = await self.rpc(
                    "auth.login",
                    {
                        "username": self.username,
                        "password": self.password,
                        "model": "AstrBot",
                        "os_version": "Android 14",
                        "client_version": "1.0.0-ocnext",
                    },
                    auth=False,
                )
                self._apply_login(result)
            else:
                result = await self.rpc("users.me", {})
                self._apply_login(result)
            self._save_state()
            return self.user

    def _apply_login(self, result: dict) -> None:
        token = result.get("token") or result.get("access_token") or ""
        if token:
            self.token = token
        user = result.get("user")
        if not isinstance(user, dict):
            user = result
        self.user = user
        self.uid = str(
            user.get("user_id") or user.get("id") or user.get("uid") or self.uid
        )
        self.ncuid = str(user.get("uid_code") or user.get("ncuid") or "")
        self.name = str(
            user.get("nickname") or user.get("display_name") or user.get("username") or ""
        )
        self.avatar = str(user.get("avatar_url") or "")
        self.pts = int(result.get("pts") or self.pts or 0)

    def _save_state(self) -> None:
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            # Write privately, then lock down permissions (token at rest).
            tmp = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
            tmp.write_text(
                json.dumps(
                    {
                        "token": self.token,
                        "uid": self.uid,
                        "ncuid": self.ncuid,
                        "name": self.name,
                        "avatar": self.avatar,
                        "pts": self.pts,
                        "user": self.user,
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            os.chmod(tmp, 0o600)
            tmp.replace(self.state_path)
            os.chmod(self.state_path, 0o600)
        except Exception:
            pass

    def _maybe_save_pts(self) -> None:
        """Persist the WS cursor so reconnects resume instead of replaying."""
        now = time.time()
        if now - self._last_pts_save < 3:
            return
        if self.pts <= self._last_pts_value and now - self._last_pts_save < 30:
            return
        self._last_pts_value = self.pts
        self._last_pts_save = now
        self._save_state()

    def load_state(self) -> bool:
        if not self.state_path or not self.state_path.exists():
            return False
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return False
        if not isinstance(data, dict) or not data.get("token"):
            return False
        self.token = data["token"]
        self.uid = str(data.get("uid") or "")
        self.ncuid = str(data.get("ncuid") or "")
        self.name = data.get("name") or ""
        self.avatar = data.get("avatar") or ""
        self.pts = int(data.get("pts") or 0)
        self.user = data.get("user") or {}
        self._last_pts_value = self.pts
        return True

    # -- presence / typing -------------------------------------------------- #

    def note_typing(self, chat_id: int | str, user_id: int | str, active: bool = True) -> None:
        """Record/clear a peer's "is typing" state for a conversation."""
        key, uid = str(chat_id), str(user_id)
        bucket = self.typing_state.setdefault(key, {})
        if active:
            bucket[uid] = time.time()
        else:
            bucket.pop(uid, None)
        # Keep memory bounded.
        if len(self.typing_state) > 500:
            for stale_chat in list(self.typing_state)[:100]:
                self.typing_state.pop(stale_chat, None)

    def is_typing(
        self, chat_id: int | str, user_id: int | str, window: float = 8.0
    ) -> bool:
        """Whether a peer was seen typing recently (default 8s window)."""
        ts = self.typing_state.get(str(chat_id), {}).get(str(user_id), 0.0)
        return bool(ts) and (time.time() - ts) <= max(0.5, window)

    def _apply_presence(self, friends: list) -> None:
        now = time.time()
        for friend in friends or []:
            if not isinstance(friend, dict):
                continue
            user = friend.get("user") or {}
            uid = str(
                user.get("user_id")
                or user.get("id")
                or friend.get("user_id")
                or ""
            )
            if not uid:
                continue
            self._presence[uid] = {
                "is_online": bool(
                    friend.get("is_online", False)
                    or str(friend.get("presence_status") or "").lower() == "online"
                ),
                "presence_status": str(friend.get("presence_status") or ""),
                "ts": now,
            }
        self._presence_ts = now

    async def refresh_presence(self, ttl: float = 120.0) -> dict:
        """Refresh friend online states via ``friends.list`` (cached, low freq)."""
        now = time.time()
        if self._presence and now - self._presence_ts < ttl:
            return self._presence
        try:
            result = await self.rpc("friends.list", {})
            friends = result.get("friends") or []
            if isinstance(friends, list):
                self._apply_presence(friends)
        except Exception as exc:  # noqa: BLE001
            logger.debug("[oldchat] 刷新在线状态失败: %s", exc)
        return self._presence

    def friend_presence(self, user_id: int | str) -> dict:
        """Return cached presence for a user: {is_online, presence_status, fresh}."""
        item = self._presence.get(str(user_id))
        if not isinstance(item, dict):
            return {"is_online": False, "presence_status": "", "fresh": False}
        fresh = (time.time() - float(item.get("ts") or 0)) <= 300
        return {
            "is_online": bool(item.get("is_online")),
            "presence_status": str(item.get("presence_status") or ""),
            "fresh": fresh,
        }

    async def chat_online_count(
        self, chat_id: int | str, ttl: float = 60.0, timeout: float = 3.0
    ) -> int:
        """Return group online count via ``chat.onlineCount`` (cached).

        The value is informational only (it feeds the humanize plugin's typing
        delay), so a slow or unsupported ``chat.onlineCount`` must never block
        or fail message handling. This method therefore applies its own
        timeout, keeps the last known value on failure, and caches the failure
        with a short retry window instead of hammering the server per message.
        """
        key = str(chat_id)
        cached = self._online_count.get(key)
        now = time.time()
        if cached and now - cached[0] < ttl:
            return cached[1]
        count = cached[1] if cached else 0
        try:
            result = await asyncio.wait_for(
                self.rpc("chat.onlineCount", {"chat_id": int(chat_id)}),
                timeout=max(0.5, timeout),
            )
            count = int(result.get("online") or 0)
            self._online_count[key] = (now, count)
        except Exception as exc:  # noqa: BLE001  (incl. asyncio.TimeoutError)
            logger.debug("[oldchat] 获取群在线人数失败: %s", exc)
            # Negative offset: retry in ~15s instead of the full TTL, without
            # blocking the caller (the stale value is still returned above).
            self._online_count[key] = (now - ttl + 15.0, count)
        return count

    def cached_online_count(self, chat_id: int | str) -> int:
        """Return the last known group online count without any network I/O."""
        cached = self._online_count.get(str(chat_id))
        return cached[1] if cached else 0

    def online_count_fresh(self, chat_id: int | str, ttl: float = 60.0) -> bool:
        """Whether the cached group online count is still considered fresh."""
        cached = self._online_count.get(str(chat_id))
        return bool(cached) and time.time() - cached[0] < ttl

    # -- websocket ---------------------------------------------------------- #

    async def run_ws(self, on_event: Callable[[dict], Awaitable[None]]) -> None:
        """Connects to ``/v3/ws`` and dispatches decrypted JSON events."""
        import websockets
        from websockets.exceptions import ConnectionClosed

        await self.ensure_session()
        uri = self.base_url.replace("https://", "wss://").replace("http://", "ws://")
        uri = uri + PROTOCOL_WS
        self.ws_connected = False
        self.ws_ever_ok = False
        try:
            async with websockets.connect(
                uri,
                max_size=None,
                open_timeout=WS_OPEN_TIMEOUT,
                # Protocol-level keepalive: standard WS servers answer pings
                # automatically. Without it an idle socket is silently dropped
                # by NAT/carrier gateways and surfaces as code=1006.
                ping_interval=WS_PING_INTERVAL,
                ping_timeout=WS_PING_TIMEOUT,
                close_timeout=5,
            ) as ws:
                hello = {
                    "type": "hello",
                    "token": self.token,
                    "pts": self.pts,
                    "foreground": True,
                }
                await ws.send(self._noise.encrypt(json.dumps(hello).encode()))

                hello_ok = asyncio.Event()

                async def _hello_watchdog() -> None:
                    try:
                        await asyncio.wait_for(
                            hello_ok.wait(), timeout=WS_HELLO_TIMEOUT
                        )
                    except asyncio.TimeoutError:
                        logger.warning("[oldchat] WS hello 超时，主动断开重连")
                        try:
                            await ws.close(code=4001, reason="hello timeout")
                        except Exception:
                            pass

                watchdog = asyncio.create_task(_hello_watchdog())
                ping_task = asyncio.create_task(self._ping_loop(ws))
                try:
                    async for raw in ws:
                        if isinstance(raw, str):
                            continue
                        try:
                            event = self._noise.decrypt(raw)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("[oldchat] 丢弃无法解密的 WS 帧: %s", exc)
                            continue
                        if not isinstance(event, dict):
                            continue
                        etype = event.get("type", "")
                        if etype == "hello_ok":
                            self.ws_connected = True
                            self.ws_ever_ok = True
                            hello_ok.set()
                            continue
                        if etype == "error":
                            code = str(event.get("err", ""))
                            if code == "UNAUTHORIZED":
                                raise OldChatAuthError(code, "登录状态已失效")
                            raise OldChatError(code or "WS_ERROR", "服务器返回错误")
                        pts = event.get("pts")
                        if isinstance(pts, (int, float)) and pts > 0:
                            if int(pts) != self.pts:
                                self.pts = int(pts)
                                self._maybe_save_pts()
                        await on_event(event)
                finally:
                    for task in (watchdog, ping_task):
                        task.cancel()
                    for task in (watchdog, ping_task):
                        try:
                            await task
                        except (asyncio.CancelledError, Exception):
                            pass
        except ConnectionClosed as exc:
            # 1006 means the socket died without a close frame - on mobile
            # networks this is routine, not a bug worth a stack trace.
            was_ok = self.ws_connected
            logger.warning(
                "[oldchat] WS 断开 code=%s reason=%s", exc.code, exc.reason
            )
            code = "WS_CLOSED" if was_ok else "WS_HANDSHAKE_FAILED"
            raise OldChatError(
                code, f"WS 断开 code={exc.code} reason={exc.reason}"
            ) from exc
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise OldChatError(
                "WS_UNREACHABLE", "WS 握手超时（网络太慢或服务器无响应）"
            ) from exc
        except OSError as exc:
            raise OldChatError("WS_UNREACHABLE", f"WS 连接失败: {exc}") from exc
        finally:
            # Always clear the live flag: the adapter must not think the link
            # is still healthy after this coroutine returns.
            self.ws_connected = False

        if not self.ws_ever_ok:
            raise OldChatError("WS_HANDSHAKE_FAILED", "WS 未收到 hello_ok")

    async def _ping_loop(self, ws) -> None:
        while True:
            await asyncio.sleep(25)
            try:
                await ws.send(self._noise.encrypt(b'{"type":"ping"}'))
            except Exception:
                return

    async def get_state(self) -> int:
        """Returns the server pts (used as the WebSocket cursor)."""
        result = await self.rpc("sync.getState", {})
        pts = int(result.get("pts") or (result.get("state") or {}).get("pts") or 0)
        if pts:
            self.pts = pts
        return self.pts

    # -- message sending ---------------------------------------------------- #

    async def send_text(
        self,
        chat_id: int | str,
        text: str,
        *,
        mentions: list[int] | None = None,
        mention_all: bool = False,
        quote: dict | None = None,
    ) -> dict:
        try:
            cid = int(chat_id)
        except (TypeError, ValueError):
            raise OldChatError("BAD_CHAT_ID", "chat_id 非法") from None
        safe_text = sanitize_text(text, MAX_TEXT_CHARS)
        body = safe_text
        if quote:
            body = json.dumps(
                {"v": 2, "text": safe_text, "quote": quote},
                ensure_ascii=False,
                separators=(",", ":"),
            )
        params: dict[str, Any] = {
            "chat_id": cid,
            "random_id": _next_random_id(),
            "type": 1,
            "body": body,
        }
        ids = [
            int(x)
            for x in (mentions or [])
            if str(x).isdigit() and 0 < int(x) < (1 << 63)
        ]
        if ids:
            params["mentions"] = ids[:50]
        if mention_all:
            params["mention_all"] = True
        return await self.rpc("messages.send", params)

    async def send_image(
        self,
        chat_id: int | str,
        data: bytes,
        *,
        filename: str = "image.jpg",
        mime: str = "image/jpeg",
        caption: str = "",
        quote: dict | None = None,
    ) -> dict:
        return await self._send_media(
            chat_id,
            2,
            data,
            filename=filename,
            mime=mime,
            body=caption,
            quote=quote,
        )

    async def send_file(
        self,
        chat_id: int | str,
        data: bytes,
        *,
        filename: str = "file.bin",
        mime: str = "application/octet-stream",
        quote: dict | None = None,
    ) -> dict:
        return await self._send_media(
            chat_id,
            4,
            data,
            filename=filename,
            mime=mime,
            body=f"文件: {filename}\n大小: {format_size(len(data))}",
            quote=quote,
        )

    async def _send_media(
        self,
        chat_id: int | str,
        msg_type: int,
        data: bytes,
        *,
        filename: str,
        mime: str,
        body: str = "",
        duration_ms: int = 0,
        quote: dict | None = None,
    ) -> dict:
        media_id = await self.upload_bytes(data, filename=filename, mime=mime)
        if quote:
            body = json.dumps(
                {"v": 2, "text": sanitize_text(body, MAX_TEXT_CHARS), "quote": quote},
                ensure_ascii=False,
                separators=(",", ":"),
            )
        try:
            cid = int(chat_id)
        except (TypeError, ValueError):
            raise OldChatError("BAD_CHAT_ID", "chat_id 非法") from None
        params: dict[str, Any] = {
            "chat_id": cid,
            "random_id": _next_random_id(),
            "type": int(msg_type),
            "body": body,
            "media_id": int(media_id),
        }
        if duration_ms > 0:
            params["extra"] = {"duration_ms": int(duration_ms)}
        return await self.rpc("messages.send", params)

    # -- media -------------------------------------------------------------- #

    async def upload_bytes(
        self,
        data: bytes,
        *,
        filename: str = "file.bin",
        mime: str = "application/octet-stream",
    ) -> int:
        """Uploads bytes and returns a media id usable in ``messages.send``."""
        md5 = hashlib.md5(data).hexdigest()
        sha256 = hashlib.sha256(data).hexdigest()
        init_params = {
            "md5": md5,
            "sha256": sha256,
            "size": len(data),
            "mime": mime,
            "filename": Path(filename).name[:200],
            "accept_put": False,
            "transport": "proxy",
        }
        init = await self.rpc("media.uploadInit", init_params)
        if init.get("exists") and int(init.get("media_id") or 0) > 0:
            return int(init["media_id"])

        upload_id = str(init.get("upload_id") or "")
        if not upload_id:
            raise OldChatError("UPLOAD_FAILED", "服务器未返回 upload_id")

        mode = str(init.get("mode") or "direct")
        if mode == "proxy":
            await self._upload_proxy(upload_id, data)
        else:
            try:
                await self._direct_upload(init, data, mime)
            except Exception:
                retry = await self.rpc(
                    "media.uploadInit", {**init_params, "transport": "proxy"}
                )
                if retry.get("exists") and int(retry.get("media_id") or 0) > 0:
                    return int(retry["media_id"])
                upload_id = str(retry.get("upload_id") or "")
                if not upload_id:
                    raise OldChatError("UPLOAD_FAILED", "无法切换到分片上传")
                await self._upload_proxy(upload_id, data)

        complete = await self.rpc("media.uploadComplete", {"upload_id": upload_id})
        media_id = int(complete.get("media_id") or 0)
        if media_id <= 0:
            raise OldChatError("UPLOAD_FAILED", "上传完成但未返回 media_id")
        return media_id

    async def _upload_proxy(self, upload_id: str, data: bytes) -> None:
        # 256 KiB chunks: the gateway caps a whole request at 4 MiB and base64
        # inflates by ~33%, so smaller chunks keep slow mobile links from
        # timing out on every attempt.
        chunk_size = 262144
        offset = 0
        total = len(data)
        while offset < total:
            chunk = data[offset: offset + chunk_size]
            result = await self.rpc(
                "media.uploadChunk",
                {
                    "upload_id": upload_id,
                    "offset": offset,
                    "data_b64": base64.b64encode(chunk).decode(),
                },
            )
            # Always trust the server cursor: a mismatched offset makes the
            # server reject the remaining chunks and the upload never lands.
            try:
                next_offset = int(result.get("next_offset") or 0)
            except (TypeError, ValueError):
                next_offset = 0
            offset = next_offset if next_offset > offset else offset + len(chunk)

    async def _direct_upload(self, init: dict, data: bytes, mime: str) -> None:
        session = await self._http()
        method = str(init.get("upload_method") or "PUT").upper()
        if method == "PUT" and init.get("put_url"):
            if not is_safe_http_url(str(init["put_url"]), block_private=False):
                raise OldChatError("UNSAFE_URL", "服务器返回了非法的上传地址")
            headers = dict(init.get("put_headers") or {})
            headers.setdefault("Content-Type", mime)
            async with session.put(init["put_url"], data=data, headers=headers) as resp:
                if resp.status >= 300:
                    raise OldChatError("UPLOAD_FAILED", f"S3 PUT 失败 HTTP {resp.status}")
            return
        if init.get("post_url"):
            if not is_safe_http_url(str(init["post_url"]), block_private=False):
                raise OldChatError("UNSAFE_URL", "服务器返回了非法的上传地址")
            form = aiohttp.FormData()
            for key, value in (init.get("form_fields") or {}).items():
                form.add_field(str(key), str(value))
            form.add_field(
                "file",
                data,
                filename=init.get("filename") or "file",
                content_type=mime,
            )
            async with session.post(init["post_url"], data=form) as resp:
                if resp.status >= 300:
                    raise OldChatError("UPLOAD_FAILED", f"表单上传失败 HTTP {resp.status}")
            return
        raise OldChatError("UPLOAD_FAILED", "服务器未提供可用的上传方式")

    async def download(self, url: str) -> bytes:
        """Downloads media with scheme/SSRF checks and a hard size cap."""
        if not is_safe_http_url(url, block_private=self.block_private_media):
            raise OldChatError("UNSAFE_URL", "拒绝访问不安全的内网或非法媒体地址")
        session = await self._http()
        headers = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) OldChat/AstrBot"}
        async with session.get(url, headers=headers, allow_redirects=True) as resp:
            resp.raise_for_status()
            raw_len = resp.headers.get("Content-Length") or ""
            try:
                if raw_len and int(raw_len) > self.max_download_bytes:
                    raise OldChatError("MEDIA_TOO_LARGE", "媒体文件过大，已拒绝下载")
            except ValueError:
                pass
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.content.iter_chunked(65536):
                total += len(chunk)
                if total > self.max_download_bytes:
                    raise OldChatError("MEDIA_TOO_LARGE", "媒体文件过大，已拒绝下载")
                chunks.append(chunk)
            return b"".join(chunks)

    async def resolve_media_url(
        self, ref: str, chat_id: int | str = 0, kind: str = "orig"
    ) -> str:
        """Resolves an ``ocmedia://`` reference (or returns plain URLs as-is)."""
        if not ref:
            return ""
        if ref.startswith("http://") or ref.startswith("https://"):
            return ref if is_safe_http_url(ref, self.block_private_media) else ""
        if not ref.startswith("ocmedia://"):
            return ""
        key = f"{ref}:{chat_id}:{kind}"
        cached = self._media_url_cache.get(key)
        if cached and cached[0] > time.time():
            return cached[1]
        parts = ref[len("ocmedia://"):].split("/")
        if len(parts) < 2:
            return ""
        try:
            owner = 0 if parts[0] == "pub" else int(parts[0] or 0)
            media_id = int(parts[1] or 0)
        except ValueError:
            return ""
        if media_id <= 0:
            return ""
        try:
            result = await self.rpc(
                "media.getUrls",
                {
                    "chat_id": int(chat_id) or owner,
                    "items": [{"media_id": media_id, "kind": kind}],
                },
            )
        except OldChatError:
            return ""
        urls = result.get("urls") or []
        if not urls or not isinstance(urls[0], dict):
            return ""
        item = urls[0]
        url = item.get("url") or item.get("fallback_url") or ""
        if not is_safe_http_url(str(url), self.block_private_media):
            return ""
        ttl = int(item.get("ttl_ms") or 180000) / 1000
        if url:
            self._media_url_cache[key] = (time.time() + max(30, ttl - 15), url)
        return url

    # -- users / groups ----------------------------------------------------- #

    async def user_profile(
        self,
        *,
        user_id: int | str | None = None,
        uid_code: str | None = None,
        q: str | None = None,
    ) -> dict:
        if user_id is None and not uid_code and not q:
            return self.normalize_user(await self.rpc("users.me", {}))
        params: dict[str, Any] = {}
        if user_id and str(user_id).isdigit():
            params["user_id"] = int(user_id)
        elif uid_code:
            params["uid_code"] = uid_code
        elif q:
            params["q"] = sanitize_text(str(q), 128)
        return self.normalize_user(await self.rpc("users.profile", params))

    @staticmethod
    def normalize_user(result: dict) -> dict:
        user = result.get("user") if isinstance(result.get("user"), dict) else result
        return {
            "user_id": str(user.get("user_id") or user.get("id") or ""),
            "uid_code": user.get("uid_code") or user.get("uid") or user.get("ncuid") or "",
            "username": sanitize_text(str(user.get("username") or ""), 128),
            "nickname": sanitize_text(
                str(user.get("nickname") or user.get("display_name") or ""), 128
            ),
            "title": sanitize_text(str(user.get("title") or user.get("user_title") or ""), 64),
            "avatar_url": str(user.get("avatar_url") or ""),
            "cover_url": str(user.get("cover_url") or ""),
            "bio": sanitize_text(str(user.get("bio") or user.get("signature") or ""), 500),
            "coins": result.get("coins", user.get("coins", 0)),
            "reputation_score": result.get(
                "reputation_score", user.get("reputation_score", 100)
            ),
            "is_friend": bool(result.get("is_friend", False)),
            "checked_in_today": bool(result.get("checked_in_today", False)),
            "checkin_streak": int(result.get("checkin_streak", 0)),
            "scratch_remaining": int(result.get("scratch_remaining", -1)),
            "raw": result,
        }

    async def get_user_profile_cached(self, user_id: str) -> dict:
        now = time.time()
        cached = self._profile_cache.get(str(user_id))
        if cached and cached[0] > now:
            return cached[1]
        profile = await self.user_profile(user_id=user_id)
        self._profile_cache[str(user_id)] = (now + 300, profile)
        return profile

    async def group_info(self, chat_id: int | str) -> dict:
        key = str(chat_id)
        if key in self._group_cache:
            return self._group_cache[key]
        try:
            cid = int(chat_id)
        except (TypeError, ValueError):
            raise OldChatError("BAD_CHAT_ID", "chat_id 非法") from None
        result = await self.rpc("chats.getInfo", {"chat_id": cid})
        chat = result.get("chat") or {}
        ext = chat.get("ext") or {}
        info = {
            "chat_id": key,
            "title": sanitize_text(str(ext.get("title") or ""), 128),
            "member_count": int(chat.get("member_count") or 0),
            "avatar_url": str(ext.get("avatar_url") or ""),
        }
        self._group_cache[key] = info
        return info

    async def group_members(self, chat_id: int | str) -> list[dict]:
        key = str(chat_id)
        now = time.time()
        cached = self._member_cache.get(key)
        if cached and cached[0] > now:
            return cached[1]
        members: list[dict] = []
        try:
            cid = int(chat_id)
        except (TypeError, ValueError):
            return members
        try:
            result = await self.rpc(
                "chat.members.diff",
                {"chat_id": cid, "since_ver": 0, "limit": 200},
            )
            users = {
                str(u.get("user_id")): u for u in (result.get("users") or []) if u
            }
            for m in result.get("members") or []:
                if not isinstance(m, dict) or m.get("left"):
                    continue
                uid = str(m.get("user_id") or "")
                if not uid:
                    continue
                u = users.get(uid, {})
                members.append(
                    {
                        "user_id": uid,
                        "uid_code": str(u.get("uid_code") or ""),
                        "username": sanitize_text(str(u.get("username") or ""), 64),
                        "name": sanitize_text(
                            str(
                                m.get("group_nick")
                                or u.get("nickname")
                                or u.get("username")
                                or uid
                            ),
                            64,
                        ),
                        "title": sanitize_text(
                            str(m.get("group_title") or u.get("title") or ""), 64
                        ),
                        "avatar_url": str(u.get("avatar_url") or ""),
                        "role": int(m.get("role", 0) or 0),
                    }
                )
        except OldChatError:
            members = []
        self._member_cache[key] = (now + 120, members)
        return members


# --------------------------------------------------------------------------- #
# Helpers shared by the adapter
# --------------------------------------------------------------------------- #


def extract_text(msg_type: str, body: str) -> str:
    """Converts an OldChat message body into human readable text."""
    msg_type = (msg_type or "text").lower()
    if msg_type == "recall":
        return "[已撤回]"
    parsed = None
    if body:
        try:
            value = json.loads(body)
            if isinstance(value, dict):
                parsed = value
        except Exception:
            parsed = None
    if msg_type == "red_packet":
        title = sanitize_text(str((parsed or {}).get("text") or ""), 200) or "恭喜发财，大吉大利"
        return f"[红包] {title}"
    if msg_type in ("resource", "file"):
        name = (parsed or {}).get("file_name") or (parsed or {}).get("name") or ""
        if not name:
            name = extract_file_name(body, "")
        return f"[文件] {sanitize_text(str(name), 200)}".strip()
    if msg_type == "image":
        return "[图片]"
    if msg_type == "voice":
        text = sanitize_text(str((parsed or {}).get("voice_text") or ""), 500)
        return f"[语音] {text}".strip()
    if msg_type == "video":
        return "[视频]"
    if msg_type == "card":
        return "[名片]"
    if msg_type == "miniapp":
        return "[小程序]"
    if parsed is not None:
        if parsed.get("card"):
            return sanitize_text(str(parsed.get("text") or ""), 200) or "[名片]"
        if parsed.get("miniapp"):
            return sanitize_text(str(parsed.get("text") or ""), 200) or "[小程序]"
        if parsed.get("packet_id"):
            return "[红包] " + (
                sanitize_text(str(parsed.get("text") or ""), 200) or "恭喜发财，大吉大利"
            )
        if parsed.get("file_name") or parsed.get("size_bytes"):
            return "[文件] " + sanitize_text(str(parsed.get("file_name") or ""), 200)
        if parsed.get("forward_v2") or parsed.get("forward"):
            return "[聊天记录]"
        if parsed.get("video"):
            return "[视频]"
        quote = parsed.get("quote")
        prefix = ""
        if isinstance(quote, dict) and quote:
            qtext = sanitize_text(str(quote.get("text") or ""), 200)
            prefix = f"[引用: {qtext}]\n" if qtext else "[引用] "
        text = parsed.get("text")
        if text is None:
            text = parsed.get("body")
        if text is None:
            text = parsed.get("voice_text")
        return prefix + sanitize_text(str(text or ""), MAX_TEXT_CHARS)
    return sanitize_text(body, MAX_TEXT_CHARS)


def extract_file_name(body: str, default: str = "文件") -> str:
    """Extracts a file name from a resource/file message body."""
    if not body:
        return default
    try:
        value = json.loads(body)
        if isinstance(value, dict):
            name = value.get("file_name") or value.get("name")
            if name:
                return Path(sanitize_text(str(name), 200)).name or default
    except Exception:
        pass
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("文件:") or line.startswith("文件："):
            name = Path(line[3:].strip()).name
            if name:
                return name
    return default


def build_quote(raw: dict) -> dict:
    """Builds the quote object used by ``messages.send`` bodies."""
    if not raw:
        return {}
    quote = {
        "id": str(raw.get("id") or "")[:128],
        "from_uid": str(raw.get("sender_id") or raw.get("from_uid") or "")[:64],
        "from_name": sanitize_text(
            str(raw.get("from_name") or raw.get("sender_name") or ""), 64
        ),
        "type": str(raw.get("type_name") or "text")[:32],
        "text": sanitize_text(str(raw.get("text") or ""), 1000),
    }
    ncuid = raw.get("sender_ncuid") or raw.get("from_ncuid")
    if ncuid:
        quote["from_ncuid"] = str(ncuid)[:64]
    return {k: v for k, v in quote.items() if v != ""}
