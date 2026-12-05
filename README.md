# 旧聊 Next (ocnext) 平台适配器

让 [AstrBot](https://github.com/AstrBotDevs/AstrBot) 接入「旧聊 Next」的第三方平台适配器。基于 `Noise_NK_25519_ChaChaPoly_SHA256` 加密协议直连主服，支持群聊 / 私聊、`@`、引用消息、图片/语音/文件收发，并内置防刷屏、防注入与账号保护机制。

- **插件名称**：`oldchatnext_astrbot`
- **作者**：ruansik
- **适配器标识**：`oldchat`
- **显示名称**：旧聊 Next
- **当前版本**：2.1.1
- **协议**：`POST /v3/rpc` + `WS /v3/ws`（Noise 加密）

## 功能特性

| 分类 | 能力 |
|---|---|
| 消息收发 | 群聊 / 私聊文本、`@` 全体与单人、引用消息（Reply）、图片 / 语音 / 文件发送与接收 |
| 引用识别 | 引用一条图片/文件消息再说「识别这张图」，会把被引用的媒体一并解析交给 AI |
| 在线状态 | 缓存好友在线状态（`friends.list`）、群在线人数（`chat.onlineCount`）、识别「对方正在输入」事件，写入事件供拟人插件的打字延迟联动 |
| 登录 | 用户名 / 密码登录，token 落盘复用，断线指数退避自动重连，`pts` 游标节流持久化防止历史消息重放 |
| 安全加固 | 服务器公钥 pin、防中间人、SSRF 拦截、用户白/黑名单、速率限制、文本清洗、敏感目录防护 |

## 安装

1. 将本目录（含 `logo.png`）整体放到 AstrBot 的插件目录：

   ```
   <AstrBot根路径>/data/plugins/oldchatnext_astrbot/
   ```

2. 安装依赖（通常 AstrBot 已自带）：

   ```
   cryptography, aiohttp
   ```

3. 在 AstrBot 管理面板 → **平台适配**，新增一个「旧聊 Next」适配器，填写配置后保存并重启。

> 图标说明：`logo.png`（256×256）会在 v4.5.0+ 的插件市场/插件页中作为插件 Logo 展示；低版本不报错但不生效。

## 从旧版本升级（`oldchat_astrbot_rainyday` → `oldchatnext_astrbot`）

插件已改名，`name` 与目录名都变了，AstrBot 会把它当成**另一个插件**。只覆盖文件不会生效，还会出现新旧两个插件并存、两个适配器同时收消息导致重复回复。

升级步骤：

1. 停掉 AstrBot。
2. **先删掉旧插件目录** `<AstrBot根路径>/data/plugins/oldchat_astrbot_rainyday/`。
3. 再把新目录 `oldchatnext_astrbot/` 放进 `data/plugins/`。
4. 启动 AstrBot，打开插件页确认显示为 `oldchatnext_astrbot` / 作者 `ruansik` / 版本 `2.1.1`。
5. 原有适配器配置与登录态**不用重填**：适配器标识仍是 `oldchat`，登录 token 从 `data/plugin_data/oldchat_astrbot_rainyday/` 自动兼容读取。

> 自检：如果插件页显示的还是 `oldchat_astrbot_rainyday` / `astrbot-community` / `1.3.x`，说明加载的仍是旧目录，按上面第 2 步删干净重装即可。

## 配置项

在 WebUI 添加适配器时可配置下列项目，带 `*` 为建议关注项：

| 配置项 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `base_url` * | string | `http://39.106.204.155` | 旧聊服务器地址。填官方引导域名 `oc.mcl0.cn` 会自动解析到真实主服；第三方自定义地址不会被 bootstrap 覆盖，防止账号被劫持。修改后需重启。 |
| `username` / `password` | string | 空 | 登录凭据，与 `token` 二选一。密码仅用于换取 token，登录成功后建议清空。 |
| `token` | string | 空 | 访问令牌，填写后优先使用，留空则用账号密码登录。 |
| `pinned_pubkey` * | string | 空 | 固定服务器 Noise 公钥（64 位十六进制，不带 `0x`）。留空则自动从 bootstrap 获取；填错会导致连接被拒绝，请确认来源可信。 |
| `pinned_key_id` | int | `0` | 固定公钥对应的 `key_id`，配合 `pinned_pubkey` 使用；`0` 表示不校验。 |
| `allow_bootstrap` | bool | `true` | 是否允许官方 bootstrap 文档解析真实服务器地址。仅对官方域名/默认主服生效；第三方地址永不重定向。注意：公钥始终从 bootstrap 获取，不受此开关影响。 |
| `allowed_users` | string | 空 | 用户白名单，仅这些 `user_id` 能触发机器人；留空不限制。多个用逗号或空格分隔。 |
| `blocked_users` | string | 空 | 用户黑名单，这些 `user_id` 的消息直接丢弃。 |
| `max_text_len` | int | `2000` | 单条入站消息最大字符数，超出截断，防刷屏。范围 1–20000。 |
| `rate_limit` | int | `8` | 每个会话每秒最多处理多少条消息，超出丢弃；`0` 表示不限制。范围 0–60。 |
| `allow_private_media` | bool | `false` | SSRF 防护：是否允许从内网/本地地址下载媒体。图床在内网时才需开启。 |
| `allow_local_files` | bool | `true` | 是否允许发送本地文件/图片。敏感系统目录始终禁止读取。 |
| `max_download_mb` | int | `64` | 单个媒体最大下载/发送大小（MB）。范围 1–512。 |
| `resolve_quote_media` | bool | `true` | 引用图片识别：引用图片/文件消息时把被引用媒体一并解析给 AI。 |
| `enable_presence` | bool | `true` | 在线状态与「对方正在输入」：登录后低频缓存状态并写入事件，供拟人插件打字延迟联动。 |

## 安全设计说明

- **防中间人（公钥 pin）**：Noise 握手使用的服务器公钥可固定。若服务器返回的公钥与配置不一致，连接会被安全中止（`KEY_PIN_MISMATCH`）。
- **公钥发现与重定向解耦**：官方 `/v3/keys` 接口恒返回 404，公钥唯一来源是 `bootstrap.json`。因此公钥获取始终走 bootstrap，不受 `allow_bootstrap` 开关影响；该开关只控制「是否用 bootstrap 公布的主服地址替换当前地址」。
- **防域名劫持**：官方引导域名 `oc.mcl0.cn` 只用于服务发现，会自动解析到 bootstrap 公布的真实主服；用户配置的第三方地址永远不会被 bootstrap 文档重定向，避免凭据被送往恶意服务器。
- **防刷屏 / 消息回环**：`pts` 游标节流落盘避免重连重放；自身消息按 `uid` + 昵称双重过滤；发出文本生成指纹，短时间内被回弹的内容丢弃；每会话速率限制。
- **去重发送**：出站消息先按「会话 + 内容指纹」在 12 秒内精确去重（指纹计算前剥离推理标签并做 NFKC 归一），再用 90 秒的近似文本窗口拦截「只差一个空格 / 全角引号 / 零宽字符」的重复回复。近似比较只作用于 12 字以上的文本，避免把「嗯嗯」「好的呀」这类正常重复的短句误杀。
- **SSRF 防护**：媒体下载强制 http(s)，默认拦截内网 / 回环 / 链路本地地址；`file://` 与本地路径默认可关，且始终禁止读取 `/etc`、`~/.ssh`、`/home` 等敏感目录。
- **隐私保护**：token 状态文件以 `0600` 权限原子写入；入站文本剥离控制字符与 ANSI 转义并截断。
- **日志规范**：全插件只使用 `from astrbot.api import logger`，不使用 Python 内置 `logging`，也不向标准输出 `print`，日志级别与 AstrBot 本体保持一致。

## 与拟人插件联动

本适配器会把「对方是否正在输入 / 在线」写入事件的 `raw_message`（字段：`peer_typing`、`peer_online`、`presence_status`、`chat_online_count`）。搭配 `astr_people_bot` 真人插件时，打字延迟会自动感知这些状态：对方正在输入时缩短延迟，让对话节奏更像真人。两个插件需同时安装并开启 `enable_presence` 才会联动。

这些状态都是**尽力而为**的：在线人数只读缓存、由后台任务定时刷新，取不到就沿用上次的值，绝不会阻塞或中断消息的接收与回复。

## 常见问题

**Q：启动时报 `NO_SERVER_KEYS: 404 ... /v3/keys`？**
A：官方服务器的 `/v3/keys` 本就返回 404，公钥来自 `bootstrap.json`。请确保适配器为 1.3.2+；该版本已解耦公钥发现与 bootstrap 重定向。若 `base_url` 填的是 `oc.mcl0.cn`，会自动解析到真实主服。

**Q：回复里出现 `</think>` 或同一句发两次？**
A：请确保适配器 ≥1.3.4 且 `astr_people_bot` ≥1.1.2，两者均已处理推理标签剥离与出站去重。

**Q：日志里反复出现 `TimeoutError` / `chat.onlineCount`，机器人不回复？**
A：1.3.6 已修复。群在线人数属于「锦上添花」的信息，原先它在每条群消息里同步等待，服务器稍慢（>4s）就会抛 `TimeoutError` 把整条消息丢掉。现在改为**只读缓存 + 后台刷新**，失败时保留上一次的值并在 15 秒后重试，消息链路不再等待这个 RPC。

**Q：发图提示「没收到图」？**
A：若图床在内网，把 `allow_private_media` 打开；引用图片识别需开启 `resolve_quote_media`。1.3.6 起，引用**文件 / 语音 / 视频**不再被误当成图片解析（此前会生成一个无法解码的 Image 组件，日志报 `cannot identify image file`）。

**Q：发文件只看到 `[发送失败]`，后面什么都没有？**
A：2.1.1 已修复。旧版本把异常原文直接拼进提示，而 `asyncio.TimeoutError` 的字符串是空的，于是只剩一个没有信息量的 `[发送失败]`。现在：失败会自动重试一次；仍失败则显示可读原因（如「（文件没发出去：网络超时）」），服务器返回错误码时显示映射后的中文（`INVALID_FILE_SIZE` → 文件太大），未知错误码原样显示便于排查。分片上传也改为 256 KiB 并跟随服务器的 `next_offset` 游标，弱网下不再盲发导致整包失败。

**Q：bot 说「文件已经发给你了」，但其实没收到？**
A：这是旧版失败提示为空导致的错觉——模型在同一条回复里就写了「已发送」。2.1.1 起失败会明确告知「没发出去 + 原因」，并与 `astr_people_bot` 1.1.3 配合：图文混合的消息由插件按「文字 → 附件」顺序一次性发出，不会再出现失败提示排在解释之前。

**Q：日志反复出现 `WS 断开 code=1006`、`WS hello 超时`、`timed out during opening handshake`？**
A：2.1.1 起针对弱网重做过连接层。此前握手只等 10 秒（手机网络常常不够），连接建立后又没有任何心跳，空闲 NAT 映射被运营商回收时就会以 `1006`（无关闭帧）断开，随后每一轮都打印一整段 `TimeoutError` 堆栈，并把 1006 误判成「hello 失败」去反复重建会话、重新登录。现在：

| 项目 | 旧 | 新 |
|---|---|---|
| 握手超时 | 10 s | **30 s** |
| 心跳 | 无 | 协议级 ping，**25 s** 一次（服务端自动回 pong） |
| `hello_ok` 等待 | 12 s | **30 s** |
| 1006 断开 | 打整段堆栈 + 误判 hello 失败 | 一行 WARN，按普通重连处理 |
| 重建会话/重登录 | 连续 2 次 hello 失败 | 连续 **3 次**握手失败才触发 |
| 重连退避 | 1→30 s，且断开后立即重置 | 1→**60 s** 指数退避，连上过才重置 |

如果一直连不上，先确认 `base_url` 指向真实主服（不是引导域名）以及本机网络能访问该地址。

**Q：日志里有 `stat_service.py ... 'NoneType' object has no attribute 'platform'`？**
A：这是 AstrBot v4.27.0 自带 WebUI 统计接口的 bug（打开「统计」页时触发），与本插件无关，不影响消息收发，等 AstrBot 更新即可。

**Q：插件页显示的名字/作者还是旧的？**
A：说明 `data/plugins/` 下还留着旧目录 `oldchat_astrbot_rainyday`，见上面「从旧版本升级」。

## 文件结构

```
oldchatnext_astrbot/
├── __init__.py            # 包入口
├── main.py                # 插件注册（@register 声明名称/作者/版本）
├── metadata.yaml          # 元数据（名称/作者/版本）
├── _conf_schema.json      # WebUI 配置项定义
├── oldchat_adapter.py     # AstrBot 平台适配器（事件接入、发送链路、状态注入）
├── oldchat_client.py      # Noise 协议客户端（握手/RPC/WS/媒体/公钥）
├── oldchat_event.py       # 消息事件与发送（组件转换、去重、兜底清洗）
├── requirements.txt       # 依赖
├── logo.png               # 插件图标（256×256 PNG）
└── README.md              # 本文档
```
