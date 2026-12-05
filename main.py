"""AstrBot plugin for OldChat (ocnext).

Provides only a platform adapter (``oldchat``) that can send text, images and
files. It intentionally ships no LLM tools, no chat games and no automatic
red packet claiming.

The adapter includes protection against message echo/flood loops (the
"Switched to new conversation" spam) and hardens account/platform security
(public-key pinning, SSRF/local-file guards, access lists and rate limits).
"""

from __future__ import annotations

from astrbot.api.star import Context, Star, register

from . import oldchat_adapter  # noqa: F401  (registers the platform adapter)


@register(
    "oldchatnext_astrbot",
    "ruansik",
    "旧聊 Next (ocnext) 平台适配器，支持群聊/私聊、@、引用与唤醒词，含防刷屏与账号安全加固",
    "1.3.4",
)
class Main(Star):
    def __init__(self, context: Context, config: dict | None = None) -> None:
        super().__init__(context)
        self.config = config or {}
