# clum MCP 工具文档

> clum 是一个 MCP Server，使 AI Agent 能够通过 RMUX SDK 远程控制 Linux 主机的交互式终端会话。所有工具通过 `host` 参数路由到目标主机。

## 约定

- `host` — 主机名，对应 `config/hosts.yaml` 中的 `name` 字段
- `session_name` — 会话名（如 `s1`、`agent`）
- `pane_id` — 窗格 ID（如 `%0`、`%4`）。大多数工具中可选，省略时自动探测会话首个存活窗口（优先 window 0）中编号最小的 pane。`close_pane`、`paste_buffer`、`respawn_pane` 必须显式指定。省略时响应会附带 `resolved_pane_id`（实际操作的 pane），自动探测时另有 `auto_resolved: true`。
- `window_index` — 窗口索引，从 0 开始
- `timeout_ms` — 超时毫秒数，默认 30000（`exec` / `batch_exec` / `wait_for_bytes` 为 600000）
- 返回值统一为 JSON：`{"ok": true/false, ...}`

### 错误返回结构

业务失败（主机不存在、pane 不存在、超时、安全拒绝等）统一返回 result 信封，并标记 MCP `isError: true`：

```json
{
  "ok": false,
  "error": "pane id %99 was not found",
  "error_code": "PANE_NOT_FOUND",
  "recovery_hint": "confirm the current pane_id with list_window_panes (the pane may have been closed)",
  "retryable": false
}
```

| 字段 | 说明 |
|------|------|
| `error` | 原始错误字符串（人读） |
| `error_code` | 稳定错误码（Agent 分支用），见下表 |
| `recovery_hint` | 建议的恢复动作 |
| `retryable` | 是否可安全重试同一调用 |
| `audit_warning` | **仅审计写失败时出现**（成功调用也可能带）：该操作已执行但未写入审计链。含 `recorded:false`、`reason`、`total_write_failures`、`note`。**不要因此重试**——`ok` 反映真实执行结果，重试会重复执行；须告知用户该操作无法事后归属。授权判定早于审计，不受影响 |

| error_code | 含义 |
|-----------|------|
| `HOST_NOT_FOUND` | 主机名不在注册表，用 `host_list` 核对 |
| `INVALID_PARAMS` | 缺少/非法参数（`missing 'x'`、`invalid direction`、`must be`、`unknown layout` 等），对照该工具的 inputSchema |
| `SESSION_NOT_FOUND` / `SESSION_EXISTS` | 会话不存在 / 同名会话已存在（**注意：MCP 的 `session_create` 幂等复用，`SESSION_EXISTS` 对 MCP 路径不可达**，按"只增不改"契约保留） |
| `PANE_NOT_FOUND` / `PANE_BUSY` | pane 无效/不存在（含 `invalid pane_id`）/ 非空闲 |
| `WINDOW_NOT_FOUND` / `FORWARD_NOT_FOUND` | 窗口 / 隧道不存在 |
| `PATH_TRAVERSAL` | 路径含 `..` / null 字节 / 目录过深 / 越界 recordings 目录被拒绝 |
| `FORWARD_DENIED` | 隧道目标不在 `allowed_forward_targets` 白名单 |
| `AUTH_FAILED` | 直连（direct）模式 bridge token 认证失败；enrolled 模式 token 校验失败表现为连接建立失败（`BRIDGE_UNREACHABLE` / `CONNECT_TIMEOUT`） |
| `FORBIDDEN` | API Key 分组隔离：主机不在该 key 可访问的分组内 |
| `BRIDGE_UNREACHABLE` / `CONNECTION_LOST` | bridge 未运行/注册失败 / 连接中断（可重试） |
| `CONNECT_TIMEOUT` | 连接超时（可重试）：确认主机在线、Server 9788 端口可达 |
| `TIMEOUT` | 命令执行/等待超时（exec 超时不杀进程，先 capture_pane 看进度再决定，勿盲目重跑；连接超时见 `CONNECT_TIMEOUT`） |
| `REFUSED_STATE` | exec 安全检查拒绝（终端非 ready），`error` 含具体恢复建议 |
| `CLI_FAILED` | bridge 端 rmux CLI 回退失败：检查 rmux 安装完整性（`rmux list-commands`） |
| `PROTOCOL_ERROR` | 桥侧帧协议错误（不应发生）：检查 bridge 版本是否过旧，考虑升级 |
| `COMMAND_DENIED` | 命令被规则硬拒绝，或审批被 Decline/Cancel/无 form 能力/重放/指纹错配拒绝：**不要重试**，看 `rule_id`/`recovery_hint` |
| `APPROVAL_REQUIRED` | **历史（2026-10 移除）**：旧审批错误码，仅旧日志中可见；A1 审批走 form 弹窗（`InputRequiredResult`），不再产生此码 |
| `APPROVAL_INVALID` | **历史（2026-10 移除）**：仅旧日志中可见 |
| `UNKNOWN` | 未分类错误，看 `error` 详情 |

> 错误码由 MCP 与 bridge 共用 `clum_core::error_code` 分类器产生：bridge 响应出口自动注入 `error_code`，旧 bridge（无注入）由 MCP 侧消息分类兜底，两者结果一致。`REFUSED_STATE` 例外——由 MCP 层在 exec 安全检查拒绗时特判注入，不在共享分类器内。
>
> `deploy_bridge` 使用独立的 `status` 字段（`first_time_deploy` / `path_mismatch` 等 9 种，见部署章节状态表）表达部署子状态，其 `error_code` 由通用分类器补充——调用部署工具时优先看 `status`，其余工具看 `error_code`。

未知工具名按 MCP 规范返回 JSON-RPC `-32602`；未知方法返回 `-32601`。

---

## 主机管理

### `host_list`

列出所有主机（enrolled 优先）。Enrolled 主机来自 bridge 注册（`via: "enrolled"`, `online: true`），直连主机来自 hosts.yaml（`via: "direct"`, `online: null`）。同一主机两边都有时，enrolled 元数据优先。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| 无 | | |

**返回** `{"hosts": [...], "count": N}`

### `host_filter`

按条件过滤主机。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `group` | string | | 按分组过滤 |
| `tags` | string[] | | 同时匹配所有 tag |
| `label_key` | string | | 标签键 |
| `label_value` | string | | 标签值 |
| `pattern` | string | | 主机名 glob 模式，如 `prod-web-*` |

### `host_set_meta`

设置 enrolled 主机的元数据（group/tags/labels），持久化到 SQLite，立即生效于 `host_list`/`host_filter`。仅对通过 `bridge add` 注册的主机有效。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名 |
| `group` | string | | 分组名，如 production, infra |
| `tags` | string[] | | 替换 tags 列表 |
| `labels` | object | | 键值对标签，如 `{"role": "mcp-server"}` |

---

### `reload_config`

重新加载 `hosts.yaml`、**命令知识库覆盖文件**（`config/command-kb.toml`）与**命令规则文件**（`config/command-rules.toml`），无需重启 MCP Server。修改这些文件后调用此工具即可生效。任一文件加载失败时**保留原有内容不变**（绝不因配置解析错误退化为「无规则」）。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| 无 | | |

**返回** `{"ok": true, "hosts_count": 3, "command_kb": "reloaded 1607", "command_rules": "reloaded 2", "message": "successfully reloaded 3 hosts"}`

`command_kb` / `command_rules` 是状态字符串：成功为 `reloaded <N>`，失败为 `unchanged (<N> kept): <原因>`。**据此确认规则是否真的生效**，不要只看 `ok`——主机加载成功但规则解析失败时，`ok` 仍是 `true`。

主机加载失败时返回 `{"ok": false, "error": "failed to parse hosts YAML: ...", "command_kb": "...", "command_rules": "..."}` — 此时运行中服务不受影响。

> **两种触发方式**：除了通过此 MCP 工具触发，运维人员也可以通过 `kill -HUP <pid>` 向 MCP Server 进程发送 SIGHUP 信号来触发配置重载。

---

## 会话管理

### `session_create`

在指定主机上创建新的终端会话。**幂等：会话已存在则复用，并返回首个 pane id。**

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名称 |
| `session_name` | string | | 会话名称（可选，默认 `clum`） |

**返回** `{"ok": true, "session_name": "...", "pane_id": "%N"}`

### `session_list`

列出指定主机上的所有活动会话。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |

**返回** `{"ok": true, "sessions": [{"session_name": "..."}]}`

### `session_attach`

检查会话是否存在。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |

> **注意**：当前仅检查存在性，不执行真正的 attach。此为可选的前置检查——`session_create` 幂等，需查看已有会话时才需先调用本工具。

> **迁移提示**：`session_detach` 已移除；存在性检查请使用 `session_attach`。

---

## 终端输入

### `send_keys`

向窗格发送按键。用于特殊键（Ctrl-C=`\x03`、Enter=`\n`、Tab=`\t`、Escape=`\x1b` 等）。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `keys` | string | ✅ |
| `sensitive` | boolean | | 标记输入为敏感内容，审计 detail 脱敏为 `[REDACTED:N bytes]` |

> 终端处于 `password` 状态时发送的输入**无条件自动脱敏**（无法关闭），审计事件带 `redacted: true` 标志，detail 附服务端提取的提示行上下文 `(prompt: "...")`。

### `send_text`

向窗格发送字面文本。与 `send_keys` 区别：`send_text` 发送纯文本，`send_keys` 额外支持特殊键 token。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `text` | string | ✅ |
| `sensitive` | boolean | | 标记输入为敏感内容，审计 detail 脱敏为 `[REDACTED:N bytes]` |

> 终端处于 `password` 状态时发送的输入**无条件自动脱敏**（无法关闭），审计事件带 `redacted: true` 标志，detail 附服务端提取的提示行上下文 `(prompt: "...")`。

---

## 终端输出

### `capture_pane`

捕获窗格文本（默认最后 200 行，`max_lines=0` 返回全部 scrollback）。支持高级选项：ANSI 保留、行范围截取、换行拼接、空格保留、交替屏捕获、写入 buffer。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `max_lines` | integer | | 默认 200，0=不限制 |
| `ansi` | boolean | | 保留 ANSI 转义码（默认 false），true 时 text 为 base64 |
| `start_line` | integer | | 起始行（负数 = 从末尾算），覆盖 max_lines |
| `end_line` | integer | | 结束行（负数 = 从末尾算） |
| `join_wrapped` | boolean | | 拼接终端自动换行的行（默认 false） |
| `preserve_spaces` | boolean | | 保留尾部空格（默认 false） |
| `alternate` | boolean | | 捕获交替屏（如 vim/less），默认 false |
| `buffer_name` | string | | 写入指定 buffer 而非返回文本 |

**返回** `{"ok": true, "text": "...", "terminal_state": "ready", "cursor": {"row": 0, "col": 14, "visible": true}}`

> `terminal_state` 为终端状态分类：`ready`（shell 提示符）、`running`（命令执行中）、`password`（等待密码）、`confirm`（等待确认）、`repl`（交互式环境）、`editor`（编辑器）、`pager`（分页器）、`unknown`。

### `wait_for_text`

等待窗格中出现指定文本（带超时）。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `text` | string | ✅ | 等待出现的文本 |
| `timeout_ms` | number | | 等待超时毫秒数，默认 30000 |

**返回** `{"ok": true, "found": true, "terminal_state": "ready", "cursor": {"row": 0, "col": 14, "visible": true}}`

超时：`{"ok": false, "found": false, "error": "timeout waiting for: ...", "partial_output": "...", "terminal_state": "...", "cursor": {...}}` —— 超时响应同样回填 `partial_output`/`terminal_state`/`cursor`，便于判断终端当前状态而不是盲目重试。

### `stream_pane`

**阻塞读取窗格输出流**。首次调用自动创建流（返回当前快照 + 后续增量输出），后续调用复用同一流（只返回新增内容）。阻塞直到有新数据或超时。适用于长命令（编译、日志监控）的实时输出跟踪，替代 capture_pane 轮询。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `timeout_ms` | number | ❌ (默认 10000) |

**返回** `{"text": "新增输出内容..."}`；超时返回 `{"ok": false, "text": "", "error": "timeout after ...ms — stream_pane again to continue"}`（再次调用即可继续，不是错误状态）；上游流断开后不会继续收到数据，后续等待会超时。输出按跨 chunk UTF-8 增量重组，等待新数据为事件唤醒（非 100ms ping 轮询）。

> 服务端为每个 pane 维护最多 10000 帧的内部缓冲——消费不及时会丢弃帧（记日志告警），长时间不调用流将丢失中间输出。

### `find_pane_text`

在窗格可见文本中搜索，返回第一个匹配的位置。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `pattern` | string | ✅ |

**返回** `{"ok": true, "found": true, "match": {"start_row": 0, "start_col": 0, "end_row": 0, "end_col": 4, "text": "root"}}`

---

### `find_text_all`

搜索可见文本中**所有**匹配（包括同一行上的重叠匹配）。`find_pane_text` 只返回第一个，此工具返回全部。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `pattern` | string | ✅ |

**返回** `{"ok": true, "matches": [{"start_row": 5, "start_col": 0, "end_row": 5, "end_col": 5, "text": "ERROR"}], "count": 2}`

---

### `wait_for_bytes`

等待原始字节流中出现指定模式。比 `wait_for_text` 更底层，可匹配 ANSI 序列和控制字符。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `bytes` | string | ✅ | base64 编码的目标字节串 |
| `only_new` | boolean | | 仅匹配新数据（跳过历史），默认 false |
| `timeout_ms` | number | | 默认 600000；超时返回 `ok:false` + 当前屏幕回填 |

**返回** `{"ok": true, "found": true}`

超时：`{"ok": false, "found": false, "error": "timeout waiting for bytes after 600000ms", "partial_output": "...", "terminal_state": "...", "cursor": {...}}`

---

## 发现与查询

跨 session/pane 的发现和过滤。

### `find_panes`

跨 session 按标题、命令、工作目录或进程状态发现 pane。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名 |
| `session_name` | string | | 按 session 过滤 |
| `title` | string | | 标题精确匹配 |
| `title_prefix` | string | | 标题前缀匹配 |
| `command_contains` | string | | 命令包含此字符串 |
| `cwd_contains` | string | | 工作目录包含此字符串 |
| `window_index` | integer | | 按窗口索引过滤 |
| `running` | boolean | | 仅运行中 |
| `exited` | boolean | | 仅已退出 |

**返回** `{"ok": true, "panes": [{"pane_id": "%2", "session_name": "clum", "window_index": 0, "title": "nginx-log", "command": [...], "working_directory": "/var/log", "process": "running", "pid": 12345}], "count": 1}`

> SDK discovery 失败时（如 `pane_start_command` 含字面 `%` 触发 rmux 0.11 的 percent-escape 解析错误）自动回退 `rmux list-panes` CLI，响应额外带 `"fallback": true`，过滤参数与主要字段语义保持一致（`tags` 固定为空、`command` 为启动命令单元素数组）。

### `find_sessions`

按名称发现 session。**与 `session_list` 的区别**：`session_list` 仅返回名称列表，`find_sessions` 返回 live handle，适合后续查询 pane 和窗口。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名 |
| `name` | string | | session 名称（省略返回全部） |

**返回** `{"ok": true, "sessions": [{"session_name": "clum"}], "count": 1}`

### `get_pane_title`

获取指定 pane 的标题。配合 `set_pane_title` 使用。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |

**返回** `{"ok": true, "pane_id": "%0", "title": "nginx-log"}` — 无标题时 `"title": null`

### `get_pane_by_title`

按标题精确查找单个 pane（要求恰好 1 个匹配，0 或多个均报错）。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `title` | string | ✅ |

**返回** `{"ok": true, "found": true, "pane": {"pane_id": "%2", "session_name": "clum", "title": "nginx-log", ...}}`

### `host_capabilities`

查询主机 daemon 支持的功能列表。在执行高级操作（如 web share 等）前验证兼容性。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名 |
| `check` | string | | 检查特定 capability（可选，如 `"stream.control"`） |

**返回** `{"ok": true, "capabilities": ["web.share", "sdk.waits", ...], "count": 20}` — 指定 `check` 时额外返回 `"has_capability": true/false`

### `capture_region`

捕获 pane 矩形区域或全屏截图。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `row` | integer | | 起始行（0-based） |
| `col` | integer | | 起始列（0-based） |
| `rows` | integer | | 高度（行数） |
| `cols` | integer | | 宽度（列数） |
| `styled` | boolean | | 保留样式标记，默认 false |

四个坐标参数要么全传（矩形区域），要么全不传（全屏截图）。部分传参报错。

**返回** `{"ok": true, "text": "...", "styled": false}`

---

## 命令执行

### `exec`

一站式命令执行。内部自动完成：安全检查 → 发送命令（注入 start/end 标记）→ 事件驱动等待结束标记 → 从 scrollback 渐进扩大窗口捕获 → 截取标记区间原文返回。

**输出格式**：`output` 为 start_marker → sentinel 区间内的**完整终端上下文**（含 shell 提示符、命令回显），不做行级过滤——所见即所得。大输出命令（数百/数千行）在 daemon history-limit（默认 50000 行）内完整捕获。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名称 |
| `session_name` | string | | 会话名称，默认 `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `command` | string | ✅ | shell 命令 |
| `timeout_ms` | number | | 兜底超时毫秒数，默认 600000（10 分钟）。正常命令（含编译、apt/yum 安装、docker pull）无需设置——等待命令执行完毕是默认行为 |
| `max_lines` | integer | | 保留输出的最后 N 行（默认 200，0=不限制）。完整输出始终从 scrollback 捕获，此参数仅截断返回量 |
| `clear_screen` | boolean | | 执行前是否清屏，默认 false |

> **安全检查（fail-closed）**：exec 执行前会检测终端状态。如果终端不在 `ready` 状态（如 vim、less、password prompt、REPL 等），exec 会拒绝执行并返回 `refused: true`；**状态检测不可用时（快照失败、传输错误、旧版 bridge 无 terminal_state 字段）同样拒绝，不会缺字段放行**（自 0.17.1 起 fail-closed）。这是为了防止命令注入到非 shell 环境。若 precheck 的 `capture_pane` 明确返回业务错误（如 `PANE_NOT_FOUND`），则透传原始错误与错误码，不标记 `refused`。

**新增响应字段**：
- `pre_terminal_state`：执行前检测到的终端状态（`ready` / `running` / `password` / `confirm` / `repl` / `editor` / `pager` / `unknown`）
- `refused`：仅在被安全检查拒绝时出现，值为 `true`

**成功返回** `{"ok": true, "output": "...", "exit_code": 0, "duration_ms": 70, "terminal_state": "ready", "pre_terminal_state": "ready", "cursor": {"row": 5, "col": 14, "visible": true}}`

**超时返回**：`{"ok": false, "output": "...", "exit_code": null, "error": "timeout...", "terminal_state": "running", "pre_terminal_state": "ready", "cursor": {"row": 5, "col": 0, "visible": true}}`

**安全检查拒绝**：
```json
{"ok": false, "refused": true, "error": "Terminal is in editor (vim/nano). Use send_keys to interact with editor, or exit editor first. Or open a temporary window with split_window and run there (pass the returned pane_id explicitly) — leaves this terminal untouched.", "pre_terminal_state": "editor"}
```

> 💡 拒绝建议（precheck 失败除外）均附带临时窗口选项：用 `split_window` 开新窗口执行，不打扰当前终端。

> `terminal_state`、`pre_terminal_state` 和 `cursor` 由 bridge 检测后返回；旧版 bridge（无 `terminal_state` 能力）下 exec 直接拒绝（见上方 fail-closed），不会以缺字段的方式"向后兼容"放行。

✅ 适用：一次性会自行退出的命令（`ls`、`cat`、`grep`、`systemctl`、`kubectl`、`apt-get`、`curl` 等）
❌ 不适用：交互式程序（`vim`、`htop`、`less`）、不自动退出的命令（`tail -f`、`nc -l`、`ping`）

> 对不自动退出的命令，请用 `send_keys` 发送，然后用 `wait_for_text`/`capture_pane` 观察输出，用 `send_keys("\x03")` 发送 Ctrl-C 中断。

> **断连自愈**：等待期间连接断开（bridge 重启、网络抖动、QUIC idle）时，exec 自动退避重连并继续等待——sentinel 标记存在于远端 pane 上，重连不影响命令执行，整个恢复过程计入同一时间预算。

> ⚠️ **超长时间命令**（如 `ansible-playbook`、`terraform apply`、超大型编译等可能超过 10 分钟的任务）：推荐用 `send_keys`/`shell_command` 启动 + `collect_until_exit`/`stream_pane` 收集结果，比 exec 更合适。`exec` 超时后**命令仍在远端运行**，session 保留，可以后期 `capture_pane` 查看进度、`wait_for_text("PLAY RECAP")` 等完成标志 |

### `wait_exit`

等待窗格中进程退出并返回退出状态。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `timeout_ms` | number | | 超时毫秒数，默认 30000 |

**返回** `{"ok": true, "exited": true, "exit_code": 0, "signal": null}`

超时同样回填 `partial_output`/`terminal_state`/`cursor`（终端此刻的可见文本与状态）。

> daemon 支持 `sdk.pane.state_events` 时使用 `Exited`/`Closed` 事件等待退出；事件不可用、订阅失败或流异常时回退 100ms `pane.info()` 轮询。响应字段契约不变。

### `collect_until_exit`

收集 pane 从此刻到进程退出的全部输出。适合大输出量的命令。

> ⚠️ Pane 进程**必须先已运行**（通过 `send_keys` 或 `shell_command` 启动）。输出以 base64 编码返回。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `max_bytes` | integer | | 最大收集字节数，默认 1048576 (1MB) |
| `timeout_ms` | number | | 超时毫秒数，默认 60000 |
| `starting_at` | string | | `"now"`（默认，从最新输出后开始）或 `"oldest"`（从保留的最旧输出开始） |

**返回** `{"ok": true, "output": "<base64>", "collected_bytes": 4096, "exit_code": 0, "signal": null, "truncated": false, "lagged": false, "missed_events": 0}`

> daemon 支持 `sdk.pane.state_events` 时组合 `output_stream` 与退出状态事件收集（不再走 SDK 内部 25ms `pane.info()` 轮询）；旧 daemon 回退原 SDK 路径。超时与截断/丢事件字段语义不变。

> ⚠️ **超时行为**：超时后**收集被取消（已收集的字节丢失）**，但远端进程**继续运行**（与 `exec` 类似，命令不会被杀）。可用 `capture_pane` 查看进度或 `wait_for_text` 等完成标志。如果你需要"fire and forget"式的长时间执行且保留输出，请用 `shell_command` + 后期 `capture_pane`/`wait_for_text`，而不是 `collect_until_exit`。

---

### `wait_stable`

等待 pane 输出稳定（无变化持续指定毫秒）。适合在 `exec` 或 `send_keys` 发送命令后，等终端渲染完成再 capture。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `stable_ms` | number | | 稳定持续毫秒数，默认 500 |
| `timeout_ms` | number | | 最大等待毫秒数，默认 30000 |

**返回** `{"ok": true, "stable": true, "terminal_state": "ready", "cursor": {"row": 5, "col": 14, "visible": true}}`

超时：`{"ok": false, "stable": false, "error": "timeout: pane did not stabilize within ...", "partial_output": "...", "terminal_state": "...", "cursor": {...}}` —— 回填字段同 `wait_for_text`。

---

## 窗格操作

### `split_pane`

在当前窗格内分屏，返回新 pane 的 ID。**仅用于真·同屏并行**（如监控 + 操作并排）；独立任务或默认 pane 被占用时用 `split_window` 开临时窗口——反复 split 会把 pane 越切越小。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `direction` | string | | `vertical`（左右分屏）或 `horizontal`（上下分屏），默认 `horizontal` |

**返回** `{"ok": true, "pane_id": "%N"}` — 新 pane 的 ID

### `split_window`

在会话中创建新窗口（非 pane 分屏），作为独立任务的全尺寸临时工作区。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `direction` | string | | `horizontal` 或 `vertical`（当前无效，仅兼容保留） |

**返回** `{"ok": true, "window_created": true, "window_index": N, "pane_id": "%X"}` —— `pane_id` 为新窗口初始 pane；后续调用必须**显式传该 pane_id**（自动探测只看首个存活窗口）。pane 枚举失败时 `pane_id` 为 null 但窗口已创建，用 `list_window_panes(window_index=N)` 找回。

> **注意**：`split_window` 创建全新空 window，仅含默认 shell 的初始 pane。如需 pane 级别的左右/上下分屏，请用 `split_pane`。新窗口默认成为活动窗口（会切换人类 `term --mux` 视图；raw 直通不受影响）。

### `split_pane_with`

分屏并同时在新 pane 中启动命令（原子操作，避免先分屏再 spawn 的中间状态）。**仅用于真·同屏并行**；独立任务用 `split_window`。多次 split 后 pane 尺寸不均时用 `select_layout` 重排。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 | |
| `direction` | string | ✅ | `horizontal` 或 `vertical` |
| `command` | string | ✅ | 在新 pane 中运行的命令 |
| `args` | string[] | | 命令参数 |
| `shell` | boolean | | `true`=通过 `/bin/sh -c` 执行，默认 `true` |
| `cwd` | string | | 新 pane 的工作目录 |
| `env` | object | | 环境变量，`KEY:VALUE` 键值对 |
| `title` | string | | 新 pane 的标题 |
| `keep_alive_on_exit` | boolean | | 命令退出后保留 pane（默认 false） |

**返回** `{"ok": true, "new_pane_id": "%N"}`

### `resize_pane`

调整窗格尺寸（列数 × 行数）。

| 参数 | 类型 | 必填 | 默认 | 说明 |
|------|------|:---:|:---:|------|
| `host` | string | ✅ | | |
| `session_name` | string | | default `clum` | |
| `pane_id` | string | | 可选，省略时自动探测 |
| `cols` | integer | | 80 | 列数（宽度） |
| `rows` | integer | | 24 | 行数（高度） |

### `set_pane_title`

设置窗格标题。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `title` | string | ✅ |

### `clear_history`

清除 pane 滚动历史。与 `exec` 的 `clear_screen` 不同（后者仅清可见区域），此工具移除全部保留的输出。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |

### `close_pane`

关闭窗格（杀死 pane 进程）。

> ⚠️ **WARNING**: NEVER use this unless the user explicitly asks to close/kill/destroy the pane. Closing a pane will terminate any running process and discard all output. If you need to restart the process, use `respawn_pane` instead.

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | ✅ | 窗格 ID，如 `%4` |

**返回** `{"ok": true, "closed": true}`

### `break_pane`

将 pane 从当前窗口分离为独立窗口（或移到指定窗口）。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 源 pane（省略则使用当前活跃 pane） |
| `destination_window` | integer | | 目标窗口索引（省略则创建新窗口） |
| `detached` | boolean | | 不切换焦点到新窗口（默认 false） |

> ⚠️ **已知实现瑕疵（2026-09-13 生产实测）**：返回体中的 `pane_id` / `window_index` 字段当前未回填（为空），操作本身成功。操作后用 `pane_info` 确认 pane 实际归属的窗口（`window_id:` 字段）。

### `join_pane`

将 pane 移动到另一个窗口，拆分到目标 pane 旁边。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `source_pane_id` | string | ✅ | 要移动的 pane |
| `target_pane_id` | string | ✅ | 目标 pane（源 pane 将放到它旁边） |
| `direction` | string | | `horizontal`（上下）或 `vertical`（左右），默认 vertical |
| `size` | integer | | 新 pane 尺寸（行数/列数），省略则均分 |

### `swap_pane`

交换两个 pane 在窗口布局中的位置。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `source_pane_id` | string | ✅ | |
| `target_pane_id` | string | ✅ | |
| `detached` | boolean | | 不改变焦点（默认 false） |

---

## 窗口操作

### `close_window`

关闭窗口（杀死其中所有 pane）。

> ⚠️ **WARNING**: NEVER use this unless the user explicitly asks to close/kill/destroy the window. Use `list_window_panes` to verify window contents before closing.

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ |

**返回** `{"ok": true, "closed": true}`；窗口不存在时返回 `{"ok": false, "error": "window not found: <session>:<window_index>", "error_code": "WINDOW_NOT_FOUND"}`

### `rename_window`

重命名窗口。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ |
| `name` | string | ✅ |

### `resize_window`

调整窗口尺寸。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ | |
| `width` | integer | | 宽度（可选） |
| `height` | integer | | 高度（可选） |

### `select_window`

将指定窗口设为活跃窗口。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ |

### `select_layout`

应用窗口布局。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ | |
| `layout` | string | ✅ | `even-horizontal` / `even-vertical` / `main-horizontal` / `main-vertical` / `tiled` |

---

## 信息查询

### `pane_exists`

检查窗格是否存在。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |

**返回** `{"ok": true, "exists": true}`

### `pane_info`

获取窗格详细信息。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |

**返回** `{"ok": true, "info": {"pane_id": "%0", "window_id": "@0", "session_id": "$0", "index": 0, "size_cols": 170, "size_rows": 39, "command": null, "working_directory": "/root", "tags": []}, "terminal_state": "ready", "cursor": {"row": 0, "col": 14, "visible": true}}`

> `terminal_state` 和 `cursor` 为附加字段，snapshot 失败时值为 `null`。

### `window_info`

获取窗口详细信息（名称、尺寸、索引）。需列出窗格请用 `list_window_panes`。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ |

**返回** `{"ok": true, "info": {"window_id": "@0", "name": "ops", "size_cols": 170, "size_rows": 40, "index": 0}}`

### `list_window_panes`

列出窗口中所有窗格。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `window_index` | integer | ✅ |

**返回** `{"ok": true, "panes": [{"pane_id": "%0", "active": true}]}`

---

## 生命周期

### `kill_session`

销毁整个会话（所有 window/pane/进程）。

> ⚠️ **WARNING**: NEVER use this unless the user explicitly asks to close/kill/destroy the session. Sessions may contain ongoing work, unsaved data, or long-running processes. Use `session_list` or `find_sessions` to verify session contents before destroying.

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |

**返回** `{"ok": true, "killed": true}`

---

## 进程控制

### `shell_command`

通过 shell 执行命令（`/bin/sh -c`），替换 pane 的进程。**pane 必须处于 dead 状态**（进程已退出、经 `keep_alive_on_exit` 保留）——门槛比"空闲"严格：只要前台有活进程（**包括空闲等待输入的交互 shell**）就会被 rmux daemon 以稳定错误信息拒绝（`error_code: PANE_BUSY`）；本工具没有 kill 选项，要替换活进程请改用 `respawn_pane(kill=true)`。被接受后命令接管 pane，不等待完成、不捕获输出，需配合 `stream_pane` / `capture_pane` / `wait_for_text` / `wait_exit` 监控。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | | 可选，省略时自动探测 |
| `command` | string | ✅ | 要执行的 shell 命令 |

### `respawn_pane`

重新 spawn 窗格进程，pane ID 保持不变。**不传 `command` 时会原样重跑该 pane 当前的进程规格**（例如先前用 `split_pane_with(sleep 300)` 起的 pane 会再跑一次 `sleep 300`，而不是回到默认 shell）；需运行别的内容请显式传 `command`。若进程仍在运行，先以 `kill=true` 强制结束。支持工作目录、环境变量、`keep_alive_on_exit`。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | ✅ | |
| `command` | string | | 要运行的命令（省略则**原样重跑 pane 当前的进程规格**） |
| `args` | string[] | | 命令参数（`shell=false` 时使用） |
| `shell` | boolean | | 通过 `/bin/sh -c` 执行（默认 false） |
| `cwd` | string | | 工作目录 |
| `env` | object | | 环境变量，`KEY:VALUE` 键值对 |
| `kill` | boolean | | 强制 kill 当前进程再 respawn（默认 false） |
| `keep_alive_on_exit` | boolean | | 进程退出后保留 pane（默认 false） |

---

## 高级编排

### `broadcast_keys`

向同一会话中的多个 pane 同时发送相同按键。支持特殊键（同 `send_keys`）。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `session_name` | string | | default `clum` |
| `pane_ids` | string[] | | 目标 pane ID 列表（省略则广播到所有 pane） |
| `keys` | string | ✅ |
| `sensitive` | boolean | | 标记输入为敏感内容，审计 detail 脱敏为 `[REDACTED:N bytes]` |

> 终端处于 `password` 状态时发送的输入**无条件自动脱敏**（无法关闭），审计事件带 `redacted: true` 标志，detail 附服务端提取的提示行上下文 `(prompt: "...")`。

### `cmd_escape`

直接调用 rmux 命令行工具。当 bridge 协议未覆盖某些操作时使用。

> ⚠️ **已知限制（2026-09-13 生产实测）**：rmux CLI 多数子命令需要真实 TTY 上下文，经 bridge 调用时回报 `open terminal failed: not a terminal`（`exit_code: 1`）。本工具在自动化场景普遍不可用，使用前先对目标子命令做一次单台验证。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `args` | string[] | | rmux CLI 参数（如 `["list-sessions"]`） |

**返回** `{"ok": true, "stdout": "...", "stderr": "", "exit_code": 0}`（stdout/stderr 为字节数组，可按 ASCII 解码）

---

## 粘贴板操作

### `list_buffers`

列出所有粘贴板 buffer。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |

**返回** `{"ok": true, "buffers": [{"name": "buffer0", "size": 1024, "preview": "..."}], "count": 1}`

### `paste_buffer`

将 buffer 内容粘贴到指定 pane。

> ⚠️ 如果 pane 运行着 bash shell，bash 会逐行解释执行粘贴内容。务必先用 `list_buffers` 检查内容后再粘贴。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | |
| `session_name` | string | | default `clum` |
| `pane_id` | string | ✅ | |
| `buffer_name` | string | | buffer 名称（省略则粘贴最近一个） |

### `delete_buffer`

删除指定 buffer。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| `host` | string | ✅ |
| `buffer_name` | string | ✅ |

---

## 文件传输

### `file_upload`

上传文件或目录到远程主机（通过 bridge QUIC 通道）。目标目录不存在时自动创建。支持覆盖策略和 glob 排除。Bridge 端会拒绝包含 `..` 的路径（防路径穿越攻击）；Server 端同样校验 `local_path` 参数（拒绝包含 `..` 或 null byte 的路径，触发 `PATH_TRAVERSAL`）。

> ⚠️ **Central Server 模式（推荐部署方式）**：`local_path` 指的是 **SERVER 文件系统**，不是客户端/AI 本地机器。客户端本地文件传远程请用 `clum-cli push <host> <local> <remote>`（通过 Bash 工具调用）。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名称 |
| `local_path` | string | ✅ | Server 上的文件路径（⚠️ 非客户端本地） |
| `remote_path` | string | ✅ | 远程目标路径 |
| `overwrite` | string | | 覆盖策略: `overwrite`(默认) / `skip` / `rename` / `error`（=放弃，文件已存在时报错） |
| `exclude` | string[] | | glob 排除模式，如 `["*.log", "target/**/*"]` |
| `bandwidth_limit_mbps` | integer | | 限速 Mbps（默认 0 = 不限速，本流上传/下载各自计算） |

**返回** `{"ok": true, "files": [...], "total": N, "uploaded": N, "skipped": N, "failed": 0}`

每个 file 对象：`{"path": "...", "status": "uploaded"|"skipped", "size": N, "sha256": "..."}`

> ⚠️ **AI Agent 使用约束**：除非用户明确指定，不要自作主张添加 `exclude` 或修改 `overwrite`。用户说传什么就传什么，不明白就二次确认。

### `file_download`

从远程主机下载文件或目录（通过 bridge QUIC 通道）。自动检测远程路径类型：单文件直接下载；目录则递归下载所有文件，保持目录结构。返回文件大小和 SHA256 校验值。Bridge 端会拒绝包含 `..` 的路径（防路径穿越攻击）；MCP 端会验证远端返回的相对路径不含 `..` 且非绝对路径，同时校验 Server 侧 `local_path` 参数（拒绝包含 `..` 或 null byte 的路径，触发 `PATH_TRAVERSAL`）。

> ⚠️ **Central Server 模式（推荐部署方式）**：`local_path` 写入的是 **SERVER 文件系统**，不是客户端/AI 本地机器。下载到客户端本地请用 `clum-cli pull <host> <remote> <local>`（通过 Bash 工具调用）。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `host` | string | ✅ | 主机名称 |
| `remote_path` | string | ✅ | 远程文件或目录路径 |
| `local_path` | string | ✅ | Server 上的保存路径（⚠️ 非客户端本地；目录下载时为本地根目录） |
| `bandwidth_limit_mbps` | integer | | 限速 Mbps（默认 0 = 不限速，本流上传/下载各自计算） |

**单文件返回** `{"ok": true, "file": {"uri": "...", "local_path": "...", "size": N, "sha256": "..."}}`

**目录返回** `{"ok": true, "files": [...], "total": N}`

> ⚠️ **AI Agent 使用约束**：除非用户明确指定，不要添加额外过滤或修改路径。用户说下载什么就下载什么，不明白就二次确认。

---

## 操作审计

审计系统自动记录所有 MCP 工具调用到 SQLite 数据库，支持安全审计、运维排错、用量统计。

**数据库路径**：`~/.clum/audit.db`（可通过 `--audit-db` 自定义）
**保留策略**：90 天 + 500MB 上限（先触发者生效）
**自动清理**：MCP Server 启动时后台每 10 分钟检查一次

审计数据通过 CLI 子命令查询，不依赖 MCP 协议：

### `audit query`

```bash
clum-mcp audit query [--db <path>] [--host <host>] [--action <action>]
    [--agent <agent>] [--since <ISO8601>] [--until <ISO8601>]
    [--success <true|false>] [--limit <n>] [--format <table|json|jsonl>]
```

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `--db` | path | | 数据库路径，默认 `~/.clum/audit.db` |
| `--host` | string | | 按主机名过滤 |
| `--action` | string | | 按操作类型过滤（Exec、FileUpload 等） |
| `--agent` | string | | 按 AI Agent 名称过滤 |
| `--since` | string | | 起始时间（ISO 8601） |
| `--until` | string | | 截止时间（ISO 8601） |
| `--success` | bool | | 按成功/失败过滤 |
| `--limit` | int | | 返回条数，默认 50 |
| `--format` | string | | 输出格式：`table`（默认）、`json`、`jsonl` |

### `audit stats`

```bash
clum-mcp audit stats [--db <path>] [--since <ISO8601>]
```

输出总数、成功率、Top 主机/操作/Agent、平均耗时、最近失败。

### `audit cleanup`

```bash
clum-mcp audit cleanup [--db <path>] [--older-than <days>] [--max-size <mb>]
```

手动触发清理。

### 审计事件字段

| 字段 | 类型 | 说明 |
|------|------|------|
| `id` | int | 自增主键 |
| `event_id` | uuid | 事件唯一 ID |
| `timestamp` | ISO 8601 | 操作时间（UTC） |
| `agent_name` | string | AI Agent 名称（来自 MCP initialize） |
| `host_name` | string | 目标主机 |
| `session_name` | string | 会话名 |
| `pane_id` | string | 窗格 ID（非 pane 操作为空） |
| `action` | string | 操作类型（73 种 AuditAction） |
| `detail` | string | 操作参数 |
| `output_summary` | string | Exec/CmdEscape 的输出摘要（前 500 字符） |
| `success` | bool | 操作是否成功 |
| `duration_ms` | int | 操作耗时（毫秒） |
| `error_message` | string | 失败时的错误信息 |

---

## 命令规则引擎

所有携带命令的工具在执行前会经过规则裁决：`exec`、`shell_command`、`batch_exec`（读 `command`）、`send_keys`、`batch_send_keys`、`broadcast_keys`（读 `keys`）、`send_text`（读 `text`）、`respawn_pane` / `split_pane_with`（读 `command` + `args`）、`cmd_escape`（读 rmux CLI 参数）。

> `send_keys` 族在裁决**之前**统一解码 `\n` / `\xNN` 等转义：裁决与执行看到同一个字符串。历史缺陷是「评估原始转义串、执行解码串」，`ls \x0arm -rf /` 曾因此被判 `allow` 却执行了两条命令。

| 裁决 | 返回 | AI 应如何反应 |
|---|---|---|
| allow | 正常执行（无额外字段） | — |
| deny | `{"ok":false,"error_code":"COMMAND_DENIED","rule_id":"...","recovery_hint":"..."}` | **不要重试、不要换写法绕过**；看 `rule_id`，确属误伤时请管理员调整 `config/command-rules.toml` |
| ask（审批开启） | `InputRequiredResult`（form 弹窗） | 由**用户本人**在 Agent UI 决定 Submit/Decline；不替用户决定、被拒不绕过、不伪造重试凭证 |

`ask` 的处置取决于 `approval.enabled`（`server-config.yaml`）：

| 审批 | `ask` 语义 | 人工确认 |
|---|---|---|
| `enabled=true`（A1） | form 弹窗（MRTR，仅 HTTP）：Submit 执行 / Decline·Cancel 拒绝 / 无 form 能力 fail-closed | 有（用户本人） |
| `enabled=false`（默认）+ `permissive` | 视为 allow | 无 |
| `enabled=false` + `strict` | 视为 deny（`COMMAND_DENIED`） | 无 |

旧错误码 `APPROVAL_REQUIRED` / `APPROVAL_INVALID` / `approval_id` / `pending_approvals` 已于 2026-10 移除，仅出现在旧日志中；A1 审批决定写入命令事件 `detail` 入审计链。裁决在权限层（`authorize` 的 capability + resource selector 判定）之后生效——规则不能授予权限层已拒绝的访问。

> **`require_approval` 升格**：`clum-mcp role grant … --require-approval` 命中的 grant 会把原本 `allow` 的调用升格为 `ask`；审批开启走弹窗，关闭时 permissive 放行、strict 拒绝。`deny` 不会被放宽。
>
> **显式 allow 规则优先于结构启发式**：命中 `action=allow` 的命令规则不被危险结构（`$()`/写文件重定向等）升格盖回 `ask`——管理员的明确放行意图优先。据此可用按主机组的兜底 allow 规则实现「某些主机组默认放行不弹窗」（破坏性 `deny` 护栏 priority 更高，仍先拦）。`deny`/`ask` 规则与 KB 分类不受此豁免。
>
> **`command:read`**：只读执行能力。只放行 `exec`/`batch_exec` 中被显式标记为只读且最终 `Allow` 的命令；未标记、未知、危险结构/flag、`sudo`/`doas` 一律拒绝。规则 `allow` 不能提升为只读。

> **与 AI 客户端自身权限层的关系**：OpenCode v2 等客户端有自己的 `permissions` 配置（可 deny 掉 `clum_*` 工具）。那是**客户端侧、用户可改**的一层；本节的 deny 由 **MCP 服务端强制**，客户端配置无法放松它。两层是纵深防御关系，不互相替代。

### 两个运行时可改的文件（都不需要重新编译）

| 文件 | 层 | 作用 |
|---|---|---|
| `config/command-kb.toml` | 分类 | 修正/新增"某条命令是只读还是会写盘"。同名命令整条覆盖二进制内嵌的默认值（约 1,600 条，来自 safe-chains） |
| `config/command-rules.toml` | 策略 | 谁、在什么环境、能否执行（`deny`/`allow`；permissive 下未命中即放行，strict 下 `ask` 视为拒绝；按 tool/program/host_group/argv 匹配） |

两者都由 `reload_config`（或 `kill -HUP`）热重载。要"更严"优先改策略层。知识库覆盖文件**缺失 = 用内嵌默认值**；**存在但解析失败 = 启动失败**（避免静默退回默认值）。

### 无命令载荷的通道（可用 `tool` 规则强制 deny）

| 工具 | 为什么无法静态检查 |
|---|---|
| `paste_buffer` | 内容在远端 paste buffer，服务端拿不到 |

`paste_buffer` 默认不裁决（否则每次粘贴都被拦，闸门会被运维关掉），但 `config/command-rules.toml` 里按 `tool` 限定的规则对它**确实生效**——取消注释示例规则即可强制 `deny` 或 `ask`（审批开启时 `ask` 走弹窗，指纹为 `sha256(tool+args)`）。

> `respawn_pane` / `split_pane_with` 带 `command` 时是**真实执行载荷**，已纳入裁决；**不带 `command` 的 `respawn_pane` 会重跑 pane 既有进程规格**——permissive 下放行，strict 下拒绝。`cmd_escape` 的参数是 rmux CLI（tmux 兼容命令面，可能触达 shell），按命令文本评估；未收录的 rmux 子命令同样按策略模式处理。管理员可用 `deny` 规则收紧这些通道。

这些通道仍受权限层（`authorize` 的 capability + selector 判定）约束——不裁决 ≠ 无约束。

### CLI 通道边界

`clum-cli term/forward/push/pull/list` 走 QUIC 服务端中继，**不经过**本规则引擎，也没有逐命令裁决与命令级审计；连接建立时按 purpose 做 capability 判定（`term` 还需 `session:attach` + `terminal:input` + `session:read`）。它是持 API Key 的人类通道；Agent 不得通过 Bash 调用 `clum-cli` 绕过 MCP 工具。主机名不存在时服务端返回 `host not found: <host>`，客户端会显示 `server rejected connection: host not found: <host>`，不再只报 `connection lost / closed by peer: 0`。`clum-cli replay` 不走中继，而是 HTTPS `GET /recordings`，按 host + `recording:read` + selector 判定。

## 快速参考

| 场景 | 工具 |
|------|------|
| 看主机列表 | `host_list` / `host_filter` |
| 重载主机配置 | `reload_config` |
| 跑命令看结果 | `exec` |
| 收集大输出 | `collect_until_exit`（比 exec 更高效） |
| 交互式程序 | `send_keys` + `capture_pane` |
| 等命令完成 | `wait_for_text` |
| 等进程退出 | `wait_exit` |
| 发现 pane | `find_panes` / `get_pane_by_title` |
| 发现 session | `find_sessions` |
| 查看信息 | `pane_info` / `window_info` / `list_window_panes` |
| 多窗格分屏 | `split_pane` / `split_pane_with` |
| 布局调整 | `break_pane` / `join_pane` / `swap_pane` |
| 粘贴板 | `list_buffers` / `paste_buffer` / `delete_buffer` |
| 清理 | `close_pane` → `close_window` → `kill_session` / `clear_history` |
| 特殊按键 | `send_keys`（`\x03`=Ctrl-C, `\n`=Enter） |
| 搜索 | `find_pane_text` / `find_text_all` / `wait_for_bytes` |
| 能力检测 | `host_capabilities` / `wait_stable` |
| 审计查询 | `clum-mcp audit query --host tf01 --action exec --format table` |
| 审计统计 | `clum-mcp audit stats` |
| 多机并发执行 | `batch_exec`（同步等待）/ `batch_send_keys`（发完不等） |

---

## 批量操作

### `batch_exec`

Execute the same command on multiple hosts concurrently. Sends the command to all specified hosts in parallel, waits for each to complete via sentinel markers (event-driven detection), captures output per host, and returns results keyed by hostname. Host-level failures (connection refused, timeout) do not affect other hosts. Non-zero exit codes set per-host ok=false (but output is always captured — check per-host exit_code). For self-terminating commands only.

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `hosts` | string[] | ✅ | 主机名列表 |
| `command` | string | ✅ | 要在每台主机上执行的命令 |
| `timeout_ms` | number | | 每台主机超时毫秒数（默认 600000 = 10 分钟） |
| `max_lines` | integer | | 每台主机最大返回行数（默认 200，0=不限制） |
| `concurrency` | integer | | 最大并发连接数（默认 5，0=不限制） |

**返回**

```json
{
  "ok": false,
  "command": "uptime",
  "total": 3,
  "success": 2,
  "failed": 1,
  "total_duration_ms": 2345,
  "results": {
    "tf01": {
      "ok": true,
      "output": "12:34:56 up 30 days ...",
      "exit_code": 0,
      "duration_ms": 1234
    },
    "tf02": {
      "ok": false,
      "output": "",
      "exit_code": null,
      "duration_ms": 5000,
      "error": "connect: connection refused"
    }
  }
}
```

- `results` 以主机名为 key，直接取值不遍历
- 单台主机故障（连接失败/超时/命令错误）不抛异常，在对应 result 中标记 `ok: false` + `error`
- `total_duration_ms` 是墙钟时间（所有主机中最长的那台），反映并发效果
- 非零 exit_code 会导致对应主机的 `ok: false`，但输出始终会捕获——检查 per-host 的 `exit_code` 字段判断命令实际结果
- 顶层 `ok` 仅当所有主机成功（`failed == 0`）时为 `true`，任一主机失败即为 `false`（见上方示例）
- 内部为每台主机创建（或复用）`clum` 会话并在其默认 pane 执行，命令语义与 `exec` 一致（sentinel 等待与输出截取）；主机级失败（连接/会话创建失败）直接标记 per-host `ok: false`，不做单机 `exec` 的断连重连续等

### `batch_upload`

Upload a file or directory to multiple hosts concurrently.

> ⚠️ **Central Server 模式（推荐部署方式）**：`local_path` 指的是 **SERVER 文件系统**，不是客户端/AI 本地机器。客户端本地文件批量上传请先 `clum-cli push` 到 Server 或用单机循环 `clum-cli push`。

> 🔒 **路径校验**：Server 端校验 `local_path` 参数（拒绝包含 `..` 或 null byte，触发 `PATH_TRAVERSAL`）；Bridge 端校验 `remote_path`（同上）。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `hosts` | string[] | ✅ | 主机名列表 |
| `local_path` | string | ✅ | Server 上的文件或目录路径（⚠️ 非客户端本地） |
| `remote_path` | string | ✅ | 远程目标路径 |
| `overwrite` | string | | 覆盖策略: `overwrite`(默认) / `skip` / `rename` / `error`（=放弃，文件已存在时报错） |
| `exclude` | string[] | | 排除 glob 模式 |
| `concurrency` | integer | | 最大并发连接数（默认 5，0=不限制） |

**返回**

```json
{
  "ok": false,
  "total": 3,
  "success": 2,
  "failed": 1,
  "total_duration_ms": 5678,
  "results": {
    "tf01": {
      "ok": true,
      "files": [{"path": "/opt/app", "status": "uploaded", "size": 12345, "sha256": "abc..."}],
      "total": 1, "uploaded": 1, "skipped": 0, "failed_count": 0
    },
    "tf02": {
      "ok": false,
      "error": "connect: connection refused"
    }
  }
}
```

### `batch_download`

Download a file from multiple hosts concurrently. Each host's file is saved to `local_dir/<hostname>/<filename>`. ⚠️ Multiple runs to the same `local_dir` WILL overwrite previous downloads — use different `local_dir` per run to preserve history.

> ⚠️ **Central Server 模式（推荐部署方式）**：`local_dir` 写入的是 **SERVER 文件系统**，不是客户端/AI 本地机器。下载到客户端本地请逐台 `clum-cli pull`。

> 🔒 **路径校验**：Server 端校验 `local_dir` 参数（拒绝包含 `..` 或 null byte，触发 `PATH_TRAVERSAL`）；Bridge 端校验 `remote_path`（同上）。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `hosts` | string[] | ✅ | 主机名列表 |
| `remote_path` | string | ✅ | 远程文件路径 |
| `local_dir` | string | ✅ | Server 上的目录（⚠️ 非客户端本地；自动创建 `<hostname>/` 子目录） |
| `concurrency` | integer | | 最大并发连接数（默认 5，0=不限制） |

**返回**

```json
{
  "ok": false,
  "total": 2,
  "success": 1,
  "failed": 1,
  "total_duration_ms": 3456,
  "results": {
    "tf01": {
      "ok": true,
      "file": {
        "remote_path": "/var/log/syslog",
        "local_path": "./logs/tf01/syslog",
        "size": 987654,
        "sha256": "def..."
      }
    },
    "tf02": {
      "ok": false,
      "error": "download failed: file not found"
    }
  }
}
```

### `batch_send_keys`

Send the same keystrokes to a single pane on multiple hosts concurrently. Fire-and-forget (delivery confirmation): returns once the keys are written into each host's pane — it does NOT wait for the command to finish and returns no output/exit_code. Use this to trigger the same interactive/non-terminating command (or any fire-and-forget operation like restarting a service) across many machines in one round.

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `hosts` | string[] | ✅ | 主机名列表 |
| `keys` | string | ✅ | 按键序列（支持 `\n`、`\t`、`\x03`、`\xNN` 等转义） |
| `session_name` | string | | 会话名（默认 `clum`） |
| `pane_id` | string | | Pane ID（省略时自动探测会话首个存活窗口（优先 window 0）中编号最小的 pane） |
| `concurrency` | integer | | 最大并发连接数（默认 5，0=不限制） |
| `sensitive` | boolean | | 标记输入为敏感内容，审计 detail 脱敏为 `[REDACTED:N bytes]` |

> 终端处于 `password` 状态时发送的输入**无条件自动脱敏**（无法关闭），审计事件带 `redacted: true` 标志，detail 附服务端提取的提示行上下文 `(prompt: "...")`。

**返回**

```json
{
  "ok": true,
  "total": 2,
  "success": 2,
  "failed": 0,
  "total_duration_ms": 45,
  "results": {
    "tf01": {"ok": true, "pane_id": "%0"},
    "tf02": {"ok": false, "error": "connect: connection refused"}
  }
}
```

- **投递确认语义**：`ok:true` 只表示按键已写入 pane 输入，不代表命令执行成功；无 output/exit_code
- 命令在远端 rmux session 里继续执行，结果用 `capture_pane` / `wait_for_text` / `wait_exit` 逐台查
- 适合批量 restart 服务等会断连的场景：发完即返回，不受断连影响，之后用 `host_list` 确认上线

---

## 端口转发

### `forward_create`

创建本地端口转发隧道，通过 QUIC 加密通道访问远程主机的内部服务（如数据库、Redis、内部 API）。在本地指定地址和端口开启 TCP 监听，将连接转发到远程目标。如果主机配置了 `allowed_forward_targets` 白名单，只有匹配的目标才允许创建隧道（不配置则全部允许）。

| 参数 | 类型 | 必填 | 默认值 | 说明 |
|------|------|:---:|--------|------|
| `host` | string | ✅ | — | 远程主机名 |
| `local_port` | integer | ✅ | — | 本地监听端口 |
| `remote_host` | string | ✅ | — | 远程目标主机（可以是内网地址） |
| `remote_port` | integer | ✅ | — | 远程目标端口 |
| `local_addr` | string | | `127.0.0.1` | 本地监听地址 |

**返回**

```json
{
  "ok": true,
  "forward_id": "t_abc123",
  "local_addr": "127.0.0.1:15432",
  "remote": "db-server:5432"
}
```

**使用示例**

```
// 访问远程数据库
forward_create host="tf01" local_port=15432 remote_host="db-server" remote_port=5432
// 然后通过 localhost:15432 连接 PostgreSQL

// 访问远程内网 API
forward_create host="tf01" local_port=8080 remote_host="api.internal" remote_port=8080
// 然后通过 localhost:8080 访问 API
```

### `forward_list`

列出所有活跃的端口转发隧道。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| 无 | | |

**返回**

```json
{
  "ok": true,
  "forwards": [
    {
      "forward_id": "t_abc123",
      "local_addr": "127.0.0.1:15432",
      "local_port": 15432,
      "remote_host": "db-server",
      "remote_port": 5432,
      "created_at": "2026-07-03T12:34:56Z",
      "active_connections": 3,
      "group": "tddh"
    }
  ],
  "count": 1
}
```

> `group` 字段仅当隧道由分组 API Key 创建时返回（标识隧道归属的分组），无分组时省略。

### `forward_close`

关闭指定的端口转发隧道。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `forward_id` | string | ✅ | 隧道 ID（由 forward_create 返回） |

**返回**

```json
{
  "ok": true,
  "closed": "t_abc123"
}
```

---

## 部署升级

### `deploy_bridge`

将编译好的 rmux-bridge 二进制部署到远程主机并重启服务。仅支持升级场景（目标主机必须已有 bridge 运行）。首次部署请通过 SSH 执行 `deploy/install-bridge.sh`。

内部流程：查询 systemd ExecStart → 校验路径 → 上传二进制 → 设权限 → 替换 → `systemctl restart` 重启服务（fire-and-forget，不等待重连验证）。

> ⚠️ **Central Server 模式（推荐部署方式）**：`binary_path` 指的是 **SERVER 文件系统**上的路径，不是客户端/AI 本地机器。客户端本地编译的产物请先用 `clum-cli push <server-host> <local-bin> <server-path>` 传到 Server，再把那个 Server 路径作为 `binary_path`（直接传客户端路径会报 `binary not found`）。

> ⚠️ **本工具不做备份**：它直接覆盖目标机 `ExecStart` 指向的二进制，不保留旧版本、也没有回滚动作。需要回滚能力时请先自行保存旧版，例如 `clum-cli pull <host> /usr/local/bin/rmux-bridge <local-path>`。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:---:|------|
| `hosts` | string[] | ✅ | 目标主机名 |
| `binary_path` | string | ✅ | **Server 文件系统**上的二进制路径（⚠️ 非客户端本地） |
| `remote_path` | string | | 远程目标路径（不传则从 systemd 自动获取） |
| `concurrency` | integer | | 最大并发数，默认 3 |

**返回**

```json
{
  "ok": true,
  "binary": "target/x86_64-unknown-linux-musl/release/rmux-bridge",
  "binary_size": 11052600,
  "total": 2,
  "success": 2,
  "failed": 0,
  "total_duration_ms": 3899,
  "results": {
    "tf001": { "ok": true, "status": "restart_sent" }
  }
}
```

| status | 含义 |
|--------|------|
| `restart_sent` | ✅ 部署成功，重启命令已发送（fire-and-forget，不等待重连验证；用 `host_list` 的 `online` 字段确认恢复） |
| `first_time_deploy` | systemd unit 不存在，走 SSH 首次部署 |
| `host_not_found` | 主机不在 registry 中 |
| `bridge_unreachable` | 无法连接目标主机 |
| `session_failed` | 创建 session 失败 |
| `path_mismatch` | 指定的路径与 systemd ExecStart 不一致 |
| `upload_failed` | 文件传输失败 |
| `replace_failed` | 替换二进制文件失败 |
| `exec_refused` | exec fail-closed 门控拒绝（终端非 `ready` 或预检不可用）——安全拒绝而非部署失败，确认终端状态后重试 |

---

## 审计与录制

### `audit_query`

查询 Server 侧集中审计日志。记录所有 MCP 工具调用（谁、什么时间、哪台机器、什么操作、是否成功）。Central Server 模式下查询操作历史的首选工具。

| 参数 | 类型 | 必填 | 说明 |
|------|------|:----:|------|
| `host` | string | | 按主机名过滤 |
| `action` | string | | 按操作类型过滤（如 Exec, SessionCreate） |
| `agent` | string | | 按 agent 名过滤 |
| `since` | string | | 起始时间（RFC3339） |
| `until` | string | | 截止时间（RFC3339） |
| `success` | boolean | | 按成功/失败过滤 |
| `limit` | integer | | 返回条数上限（省略时返回全部匹配事件） |

### `query_bridge_audit`

查询目标主机 bridge 侧的连接事件日志（认证失败、CLI 会话 attach/detach/exit、录制清理等）。

**参数**

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `host` | string | ✅ | 目标主机名 |
| `event_type` | string | | 事件类型过滤：`auth_failure`, `attach`, `detach`, `exit`, `recording_cleanup` |
| `session_name` | string | | 会话名过滤 |
| `since` | string | | 起始时间（RFC3339） |
| `until` | string | | 截止时间（RFC3339） |
| `limit` | integer | | 返回条数上限，默认 50 |

**返回**

```json
{
  "events": [
    {
      "event_id": "019f8a6f-810c-70d3-b302-52e61503e5d2",
      "timestamp": "2026-07-22T15:26:31+00:00",
      "client_addr": "10.230.21.231:52743",
      "event_type": "attach",
      "session_name": "clum",
      "pane_id": "%0",
      "detail": null,
      "duration_secs": null,
      "exit_code": null
    }
  ]
}
```

---

### `list_recordings`

列出已同步到本地的 PTY 会话录制文件（asciinema v2 格式）。

**参数**

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `host` | string | | 按主机名过滤 |
| `date` | string | | 按日期过滤（YYYY-MM-DD） |
| `session` | string | | 按会话名前缀过滤 |

**返回**

```json
{
  "recordings": [
    {
      "host": "tf001",
      "date": "2026-07-22",
      "file": "clum__0_1784733267_4899.cast",
      "size_bytes": 199466,
      "path": "/Users/xxx/.clum/recordings/tf001/2026-07-22/clum__0_1784733267_4899.cast",
      "user": "clum",
      "session": "",
      "pane": "0",
      "duration_secs": 372.5,
      "started_at": "2026-07-22T10:34:27+00:00"
    }
  ],
  "count": 1
}
```

> `duration_secs` / `started_at` 在缺少 `.meta` 元数据时为 `null`（`started_at` 会尽量从文件名时间戳回退推算）。

---

### `get_recording`

获取指定录制文件的内容（asciinema v2 JSONL 格式）。访问本身会被审计记录。

**参数**

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `path` | string | ✅ | 录制文件路径（从 `list_recordings` 获取） |

**返回**

```json
{
  "path": "/Users/xxx/.clum/recordings/tf001/2026-07-22/clum__0_1784733267_4899.cast",
  "content": "{\"version\":2,...}\n[0.011, \"o\", \"...\"]\n..."
}
```

**安全限制**：路径必须在 recordings 目录内，路径穿越会被拒绝。返回的 `path` 为 canonicalize 后的绝对路径。

**回放方式**：使用 CLI `clum-cli replay <file.cast> [--speed 2.0] [--idle 1.0]` 或第三方工具 `asciinema play`。

---

### `search_recordings`

搜索录制内容（asciinema v2 格式），支持 substring 和 regex 匹配，ANSI 转义码自动剥离。用于查找"某个命令何时执行过"或"终端里哪里出过这个错误"。

**参数**

| 参数 | 类型 | 必填 | 默认 | 说明 |
|------|------|:---:|------|------|
| `query` | string | ✅ | — | 搜索关键词或 regex |
| `host` | string | | | 按主机名过滤 |
| `date_from` | string | | | 起始日期（YYYY-MM-DD，含） |
| `date_to` | string | | | 截止日期（YYYY-MM-DD，含） |
| `session` | string | | | 会话名前缀过滤 |
| `match_mode` | string | | `plain` | `plain`（substring）或 `regex` |
| `search_input` | boolean | | `true` | 是否搜索输入事件 |
| `search_output` | boolean | | `true` | 是否搜索输出事件 |
| `context_lines` | integer | | 2 | 匹配行前后各返回几行上下文（最大 10） |
| `limit` | integer | | 50 | 最多返回条数（最大 200） |
| `offset` | integer | | 0 | 分页偏移 |

**返回**

```json
{
  "ok": true,
  "total": 2,
  "matches": [{
    "host": "tf01",
    "date": "2026-08-06",
    "file": "root_clum__%0_1723000000.cast",
    "session": "clum",
    "user": "root",
    "pane": "%0",
    "line": 847,
    "elapsed_secs": 234.5,
    "event_type": "i",
    "matched_text": "systemctl restart nginx",
    "context_before": ["root@tf01:~# uptime", "12:34:56 up 30 days"],
    "context_after": ["", "root@tf01:~# systemctl status nginx"]
  }],
  "scanned_files": 1,
  "scanned_bytes": 20480
}
```

**限制**：单次最多扫描 100 个录制文件（按 mtime 从新到旧遍历）。不可解析的行（损坏/binary）静默跳过；解密失败的文件计入响应中的 `decrypt_errors` 字段（其余文件正常返回匹配）。

---

## 系统

### `clum_usage_rules`

⚠️ 占位工具，**不要调用**。使用规则已内置于 MCP server instructions，无需通过工具获取。

| 参数 | 类型 | 必填 |
|------|------|:---:|
| 无 | | |

**返回** `{}` — 空对象。
