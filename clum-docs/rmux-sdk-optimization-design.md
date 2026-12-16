# rmux SDK 能力优化方案（SDK 0.11 / wire 9）

> 状态：已完成代码实施与全量部署（2026-12-16）：rmux-sdk 0.11 / bridge 0.11 / rmux-daemon 0.11（wire 9）覆盖全部 11 台纳管主机；`rmux-bridge` 0.19.3（含 `close_window` / 等待与状态检测变更）和 `clum-mcp` 0.19.3（含 `exec` precheck / 未知主机修复）已按原地替换方式更新，`host_list` 11/11 online。
> 日期：2026-12-16
>
> **实施偏差与最终结论（2026-12-16）**：`pane_start_command` 含字面 `%`（如 `date +%s`）的 pane 在 dns-backup 0.11 上仍会触发 SDK discovery 失败：bridge 日志报 `rmux protocol error: server error: invalid percent escape digit`（错误字符 `s`，SDK `handles/pane/info/parse.rs::percent_decode_string` 按 `%XX` 解码，daemon 返回值未把字面 `%` 编码为 `%25`）。非 `%` pane 实测 `find_panes` 返回 `ok:true` 且无 `fallback` 字段；`%` pane 实测返回 `ok:true, fallback:true`。触发面仅为 pane 启动命令含 `%`（`respawn_pane` / `shell_command` / `split_pane_with` 的 command 含 `%`）；普通 `exec`、`send_keys`、`term` 及默认 shell 的 `session_create` / `split_window` 不受影响。一旦 session 中存在该 pane，`find_panes` / `get_pane_by_title` 的整 session discovery 失败，且无自动重试。**决定：暂保留 `find_panes_cli_fallback`，不删除；删除会导致该场景直接报错。** CLI 回退已覆盖全部过滤条件和主要字段，仅在 SDK discovery 报错时触发；正常路径仍走 typed discovery。待 daemon 修复 `%` 转义或改为按错误类型选择性回退后再评估删除。
> 范围：`rmux-bridge` 内部等待/状态检测优化；SDK/daemon 升级到 0.11 后的能力接入；bridge/MCP 调用点成本优化
> 关联文档：`INVARIANTS.md`、`terminal-state-design.md`、`TOOLS.md`

## 1. 目标与边界

目标：使用 rmux 0.11 的能力减少轮询、IPC、外部进程启动和重复解析，并提升终端状态（尤其 vim/less）识别准确性。

必须遵守：

1. **同时支持 MCP 工具操作与人工 `term` 操作**：不注入 shell rc，不修改用户终端输入输出，不做 pane 独占控制；所有新状态查询都是对 daemon 真实状态的只读查询。
2. **审计契约不变**：不新增/修改 `AuditAction`、审计字段、哈希链；各 MCP 工具仍在原调用点写原审计记录；人工 `term` 操作仍不进入 MCP 审计。
3. **既有设计逻辑不改，只做优化**：
   - exec 仍使用远端屏幕 marker/sentinel 判定完成与截取输出，保留 `INVARIANTS §10`；
   - `terminal_state` 枚举、返回字段、启发式优先级、exec fail-closed 门禁不变；
   - 不引入 OSC 133/633 依赖，不改用 C..D 原始流提取 exec 输出；
   - 工具面维持 68 个，不改 schema、命令规则、授权/审批流程；
   - 录制逐字节无损、加密、raw `term` 透传语义不变；
   - bridge 不保存执行状态，不作为跨请求状态机。

## 2. 已核实基线

### 2.1 SDK 版本与协议

- 仓库当前依赖：`rmux-sdk = "0.11"`，`Cargo.lock` 解析为 `0.11.0`（`crates/rmux-bridge/Cargo.toml:22`）；升级前为 `0.10.0`。
- `rmux-sdk 0.11.0` 依赖 `rmux-ipc/os/proto/types 0.11.0`，需要 daemon 为 **wire 9**；0.10.0 为 **wire 8**。
- 部署脚本已固定 `RMUX_VERSION=0.11.0`（`deploy/deploy-bridge.sh:54`、`deploy/install-bridge.sh:32`、`deploy/install-daemon.sh:16`、`deploy/install.sh:123`；`clum-docs/DEPLOY.md:109` 同步为 0.11.0）。
- **本次 dns-backup 实施记录**：按用户要求采用手工原地替换（备份后缀 `20261216-053739`；CLI helper 另备份 `20261216-054023`），未走部署脚本；替换前先核对全部 SHA256，替换后用 `systemd-run` 独立于 rmux-daemon cgroup 重启 `rmux-daemon` 与 `rmux-bridge`，确认 MainPID/ActiveEnterTimestamp 变化、`/proc/<pid>/exe` 不再为 `(deleted)`、`rmux -V` 为 0.11.0、`rmux list-commands` 成功。daemon 重启清空了 dns-backup 原有 sessions（符合官方升级前置提示）。实机确认 daemon capabilities 包含 `sdk.pane.foreground`、`sdk.pane.state_events`、`sdk.pane.state_events.exit`；临时窗口 `respawn_pane` 运行 `sleep 1; exit 7` 后 `wait_exit` 返回 `exit_code=7, exited=true, signal=null`；`less -X` 场景前台识别为 `pager` 且 `exec` 返回 `REFUSED_STATE`，退出后恢复 `ready`。
- **会话影响（官方文档确认，升级前风险评估）**：官方 Get Started 页面（<https://rmux.io/docs/get-started/>）明确写明 “Before upgrading from 0.10, save your work and close existing sessions.”；同页架构说明为 “In-memory sessions, panes, layouts, hooks”。因此升级前评估：各主机（如 tf001）的 daemon 升级/重启会丢失现有 rmux sessions（包括 `aws`/`clum`/`mutong` 等），不能把会话保留作为部署前提；全量升级已完成，本项保留为历史风险记录。
- 升级必须 SDK、bridge、rmux-daemon 全链同步；不能只改 `Cargo.toml`。

### 2.2 关键 API 事实

- 官方 API 文档（<https://rmux.io/docs/api/>）参考目标为 0.11.0。
- `PaneProcessState` 只有 `Unknown / Running { pid } / Exited`，表示 **pane 根进程**（通常为 shell）状态，不是前台进程；不能用于判断 vim/less。
- `Pane::foreground_state()` / `foreground_state_with_revision()`：返回 `ForegroundState { pid, command, cwd, exe, sources }`；仅 `sources.command == Process` 可作为前台进程依据，`RootProcess` 只是根 shell 兜底。daemon 周期探测，best-effort，可能滞后约 1 秒。
- `Pane::state_events(PaneStateEventsOptions)`：打开后首条为 `Snapshot`，后续为 `TitleChanged / OptionSet / OptionUnset / ForegroundChanged / Lagged / Closed / Exited`。
  - 0.11 新增 `Exited { reason, exit_status, exit_signal }`，需 capability `sdk.pane.state_events.exit`。
  - `Closed` 与 `Exited` 都必须视为流终止事件；旧 daemon 只发 `Closed`。
  - `Lagged` 不是终止事件，其后会补发新的 `Snapshot`。
- `Pane::state_events` 的 `include_title`、`include_options` 默认 `true`，`include_foreground` 默认 `false`。
- 0.10.0 已包含 `foreground_state`、`state_events`、`surface_stream`、`render_stream`、`line_stream`、`output_stream`、`wait_for_text_next`、`wait_for_next`、`expect_stable`、`wait_for_load_state` 等 API；0.11 主要增量是 `PaneStateEvent::Exited`、退出码/信号、部分行为修正及 wire 9。

### 2.3 成本基线

- 当前 `wait_exit`（`crates/rmux-bridge/src/protocol/output.rs:330-368`）每 100ms 调一次 `pane.info()`。
- `pane.info()` 正常稳定 pane id 路径约 **8 次 daemon 请求**：定位 pane 的 `ListPanes` + `ListSessions` + `ListWindows` + `ListPanes` + live details `ListPanes` + identity 校验（`ListSessions`、`ListWindows`、`ListPanes`）。
- 因此单个 `wait_exit` 空闲轮询约 **80 RPC/s**；30s 约 2,400 次，10min 约 48,000 次，并随并发线性增长。
- `foreground_state()` 正常路径约 **2 次 daemon 请求**：稳定 pane target 解析（1 次 `ListPanes`）+ `PaneForegroundState`（1 次）；SDK transport 复用连接，capability 握手结果缓存在 transport 状态中。高频率查询不会突破约 1 秒的 daemon 探测刷新周期。
- `state_events` 空闲时是 1 个挂起长轮询；每个活跃等待者占用 1 条专用 daemon 连接 + 1 个订阅。
- 当前 `collect_until_exit`（`crates/rmux-bridge/src/protocol/output.rs:442-562`）委托 SDK `pane.collect_output_until_exit[_starting_at]`；SDK 0.11 内部（`extract.rs:186-218`）每轮调用 `wait.rs:276-287 pane_exit_observation()`，其内部调用 `pane.info()`；轮询间隔为 `automation/mod.rs:12 POLL_INTERVAL = 25ms`。无输出等待时约 40 轮/s，按 `pane.info()` ≈ 8 RPC 基线估算为**数百 RPC/s 量级**（有输出时每轮处理输出后仍会观测退出，频率可能更高；实际值需压测确认）。入口前还有一次 dead-pane 快路径 `pane.info()`（`output.rs:467`）。
- 当前 `wait_for_text`（`output.rs:173-177`）与 `wait_stable`（`output.rs:397-400`）使用 SDK visible/load-state 等待，默认 `poll_interval = TEXT_POLL_INTERVAL = 25ms`（`wait/visible.rs:149,192-214`、`load_state.rs:39,146-155`），无匹配/不稳定时约 40 轮/s 的 `snapshot` / `listed_snapshot` 轮询量级估算（snapshot 正常约 1 次请求；实际受输出与退出状态影响）。
- `WaitTimeoutError` 携带最后一次 `PaneSnapshot`：`RmuxError::WaitTimeout { source }`（`error.rs:73-78`），`WaitTimeoutError::last_snapshot()`（`wait/visible.rs:379-382`）。当前 bridge 在 `wait_for_text`/`wait_stable` 超时后仍重新调用 `pane.snapshot()`（`output.rs:197,423`），可省 1 次 RPC；成功路径已直接复用返回的 snapshot（`output.rs:179,402`）。

## 3. 方案总览

### 3.1 做

1. 升级 rmux SDK/daemon 到 0.11 / wire 9，确认所需 capability。
2. `wait_exit` 改为事件驱动等待，保留现状轮询作为兼容/失败回退。
3. `collect_until_exit` 改为事件驱动/摆脱 SDK 内部 25ms `pane.info()` 轮询；保留 dead-pane 快路径与旧 daemon fallback（P0 候选，详见 §4.4.1）。
4. `terminal_state` 在现有启发式基础上按需接入 `foreground_state()`，增强 vim/less/编辑器/分页器识别；不改变枚举和优先级安全规则。
5. 辅助优化：typed `find_panes` / `get_pane_by_title` 消除 CLI 回退和重复解析、`wait_for_text`/`wait_stable` 超时复用 `WaitTimeoutError::last_snapshot` 并评估 `poll_interval`、流式路径跨 chunk UTF-8 重组与 MCP `stream_pane` 唤醒、`window_index_of_pane` 去外部进程等（详见 §4.3、§4.4）。
6. 如需长期观察，可后续评估 `surface_stream` / `render_stream` / `state_events(include_foreground=true)`；本期不作为默认路径。

### 3.2 不做

- 不把 OSC 133/633 作为状态判定前提，不注入 shell rc。
- 不用 OSC 133 C..D 原始流替换 exec 输出/完成机制。
- 不让 bridge 维护全局 `state_events` 缓存或执行状态。
- 不修改 `PaneProcessState` 语义，不用根进程 pid 判断 vim/less。
- 不改 68 工具面、schema、审计动作/字段、命令规则、录制格式、raw term 字节透传。
- 不用 `Pane::wait_for_text_next` 直接替换 `wait_for_text`（两者语义不同：前者只匹配 arm 后的新输出，后者匹配当前可见文本）。

## 4. 详细设计

### 4.1 `wait_exit` 事件化（P0，核心收益）

代码位置：`crates/rmux-bridge/src/protocol/output.rs::handle_wait_exit`。

订阅参数固定为：

```rust
PaneStateEventsOptions {
    include_title: false,
    include_options: false,
    include_foreground: false,
}
```

只保留终止相关事件，避免 shell 标题/选项/前台进程变化造成额外事件流量。

#### 事件 → 现有响应映射

必须保持与当前 `handle_wait_exit` 完全一致的响应字段：

| 来源 | 条件 | 响应 | 说明 |
|---|---|---|---|
| `PaneStateEvent::Exited` | `exit_status` 或 `exit_signal` 存在 | `{"ok":true,"exited":true,"exit_code":exit_status,"signal":exit_signal}` | 直接映射原字段名，不再补查 `info()` |
| `PaneStateEvent::Exited` | `exit_status`/`exit_signal` 均无 | 补查一次 `pane.info()`，按下方 info 映射 | 兼容无详情事件 |
| `PaneStateEvent::Closed` | 任意 `reason` | 补查一次 `pane.info()`，按下方 info 映射 | 旧 daemon 只有 `Closed` |
| 补查 `pane.info()` | `exit_state` 存在 | `{"ok":true,"exited":true,"exit_code":state.code,"signal":state.signal}` | 与现实现 `output.rs:341-343` 一致 |
| 补查 `pane.info()` | `PaneProcessState::Exited` 且无 `exit_state` | `{"ok":true,"exited":false}` | 与现实现 `output.rs:344-346` 一致 |
| 补查 `pane.info()` | `info.panes` 为空 / pane 缺失 | `{"ok":true,"exited":false}` | 与现实现 `output.rs:338-339` 一致 |
| 补查 `pane.info()` | 仍为 `Running` | 不立即返回；重开订阅或回退轮询 | 事件与状态不一致，不能误报退出 |
| 超时 | 原 deadline 到期 | `{"ok":false,"error":"timeout waiting for exit"}` + 原 `partial_output` / `terminal_state` / `cursor` | 保持现有超时字段结构 |
| `Lagged` | 任意 | 先补查一次 `pane.info()`；未退出则继续等后续事件 | `Lagged` 非终止事件，防止窗口内退出漏判 |

#### 打开失败/流错误的竞态处理

以下情况必须先补查一次 `pane.info()`，再决定返回或回退轮询：

- `state_events` 订阅打开失败；
- `next()` 返回 `Err`；
- 未收到 `Closed`/`Exited` 前返回 `None`。

补查结果映射：

- 已退出（`exit_state` 或 `Exited`）→ 按上表返回 `exited:true` 和 code/signal；
- pane 缺失 → `{"ok":true,"exited":false}`；
- 仍为 `Running` → 回退现有 100ms `pane.info()` 轮询，使用原 deadline 的剩余时间；
- 补查自身失败 → 保持现有错误返回语义（`ok:false` + `error`）。

这覆盖“首次 `info()` 后、订阅建立前 pane 已退出”的窗口，不会因订阅失败原地报错或漏掉退出事件。

#### 其他约束

- 先做已退出/不存在快路径；避免为已退出 pane 建立订阅。
- `Closed` 与 `Exited` 均视为终止；`reason` 不改变响应结构；`Exited` 带 `exit_status`/`exit_signal` 时直接使用事件字段，其余终止路径由 `pane.info()` 结果决定 `exited/code/signal`。
- 流终止后不保留订阅；等待者释放专用连接。
- 高并发下每等待者一条专用 daemon 连接；如压测发现连接数过高，再评估限流/聚合，不引入 bridge 常驻状态。
- 审计不变：仍是 `AuditAction::WaitExit`，`success = response["ok"]`，参数不变。

### 4.2 `terminal_state` 接入前台进程（P0，准确性优化）

代码位置：
- `crates/rmux-bridge/src/terminal_state.rs`
- `crates/rmux-bridge/src/protocol/exec.rs`（`pane_pre_context`）
- `crates/rmux-bridge/src/protocol/output.rs`（capture/wait/collect 等状态返回点）
- `crates/rmux-bridge/src/protocol/pane.rs`（`pane_info`）

处理流程：

1. 先用现有 snapshot 文本/cursor 启发式计算状态；
2. 若命中 `password` 或 `confirm`，**立即返回**，不查前台进程，保证 `send_keys` 密码审计脱敏优先级不变；
3. 其他情况按需调用 `pane.foreground_state()`（每次调用约 2 次 daemon 请求，不做循环轮询）；
4. 合并：
   - 查询失败、返回 `None`、或 `sources.command != Process` → 保留原启发式结果；
   - `command`/`exe` basename 命中编辑器集合（vim/vi/nvim/neovim/nano/emacs 等）→ `editor`；
   - 命中分页器集合（less/more/most/man/pg 等）→ `pager`；
   - 命中 REPL 集合（python/node/irb/mysql 等非 shell）→ `repl`；
   - 其他非 shell 前台进程 → `running`（可覆盖屏幕尾部像 prompt 的误判）；
   - shell 前景 → 保留当前启发式结果，不额外调用 `pane.info()` 查根 PID（控制调用成本）。
5. 不增加 `terminal_state` 枚举值或响应字段；`exec` 预检仍要求 `terminal_state == "ready"`，字段缺失仍 fail-closed。
6. 前台状态为 best-effort（约 1 秒滞后）：短命令可能无法观测；vim/less 等持续占用前台的应用可稳定识别；包装命令/`ssh`/远端应用无法拿到真实应用名时至少判为 `running`，不误判 `ready`。
7. `state_events(include_foreground=true)` 不作为常规状态查询路径；本期按需调用 `foreground_state()`，避免长期订阅与连接占用。

### 4.3 辅助优化（P1/P2）

1. **typed `find_panes` / `get_pane_by_title`**：
   - 使用 `PaneFinder` 过滤（`running/exited/command_contains/cwd_contains/title/session/window_index/collect_paneset`）和稳定 pane handle；
   - 原计划移除 `find_panes_cli_fallback`，避免 SDK 失败时启动外部 `rmux` 进程并解析文本；但 2026-12-16 实测 dns-backup 0.11 上含 `%` 的 `pane_start_command` 仍触发 SDK 解析失败，**决定暂保留 fallback**（已覆盖全部过滤条件与主要字段），见文首；
   - `get_pane_by_title` 直接基于一次 `find_panes().title(title).all()` 结果映射，避免拿到 handle 后再次查询 `title/id/info`；
   - 返回字段与错误语义保持，明确 0/1/多个匹配的行为。
2. **跨 chunk UTF-8 处理**：
   - `rmux-bridge` 的 `subscribe_pane_output`（`protocol/pane.rs:63,67`）对每个 Rebase/Bytes 事件独立 `String::from_utf8_lossy`，多字节 UTF-8 跨 chunk 会被替换；改用增量 UTF-8 重组，并在 `Rebase` 时重置重组状态；
   - `raw term` 输出本身按字节透传，不经过该文本转换；输入侧已有 `Utf8Assembler`；录制字节/加密格式不变；
   - 不直接切换 `stream_pane` 到 `line_stream`，除非另行确认 `recover_output` 重连 Rebase 语义等价。
3. **`wait_stable`**：
   - 升级 0.11 后沿用现有 `wait_until_stable_for` 调用，自动获得 0.11 对进程退出/pane 关闭的处理修正；不改方法和响应；
   - 可按 §4.4.2 评估显式 `poll_interval`，并在超时路径复用错误携带的 snapshot。
4. **`recover_output_with(include_snapshot)`**：
   - 可选，未来 raw 模式需要 Rebase 附带 typed snapshot 时使用；本期不强制改动。
5. **`foreground_state_with_revision` / `state_events`**：
   - 仅在需要与事件流排序或连续观察 UI/watch 时使用；常规按需查询用 `foreground_state()`。

### 4.4 其它调用点优化审计（新增候选）

> 成本数字除已标注源码事实外，均为基于设计文档 `pane.info()` ≈ 8 RPC 基线的**量级估算**，不是实测值；实际受输出活跃度、pane 退出状态、daemon 版本影响。

#### 4.4.1 `collect_until_exit` 事件化（P0 候选）

代码位置：`crates/rmux-bridge/src/protocol/output.rs:442-562`。

现状：
- 启动前调用一次 `pane.info()` 做 dead-pane 快路径（`output.rs:467`）；
- 运行中委托 SDK `pane.collect_output_until_exit[_starting_at]`（`output.rs:505-512`）；
- SDK 0.11 内部 `extract.rs:186-218` 每轮处理 ready output 后调用 `wait.rs:276-287 pane_exit_observation()`，其内部调用 `pane.info()`；无输出时每轮间隔 `POLL_INTERVAL = 25ms`（`automation/mod.rs:12`）。按 40 轮/s × ~8 RPC 估算可达数百 RPC/s 量级（有输出时每轮也可能观测退出），与 `wait_exit` 原轮询同类但更重。

处理原则：
1. 保留 dead-pane 快路径：当前对已退出 pane 返回可见 snapshot 文本作为输出，而 SDK 对已关闭/已退出 pane 的 `collect_output_until_exit` 返回空字节，不能直接删除快路径改变现有返回语义。
2. 运行中路径组合 `pane.output_stream_starting_at(start_kind)` 与 `pane.state_events(全 false)`：
   - 持续收集原始字节，保留 `max_bytes` 截断、`lagged`、`missed_events` 及 `starting_at` 语义；
   - `Exited` 带 `exit_status/exit_signal` 时直接映射退出字段；无详情、`Closed` 或事件流提前结束时在收尾补查一次 `pane.info()` 获取 `exit_state`（查询失败则退出字段保持 null）；
   - `state_events` 流错误记录告警并继续排空输出流；输出流错误直接返回错误；`Lagged` 不当作终止事件；
   - 超时仍 abort 收集任务并返回现有 `partial_output/terminal_state/cursor` 结构。
3. 旧 daemon 或不支持 `sdk.pane.state_events` capability 时保留现有 `collect_output_until_exit` 调用作为 fallback；`state_events` 订阅打开失败按错误返回。
4. 不改 MCP 工具 schema、审计调用点与响应字段；等待结束后释放流与订阅，不在 bridge 保存跨请求状态。

#### 4.4.2 `wait_for_text` / `wait_stable` 调用点优化（P1）

代码位置：`crates/rmux-bridge/src/protocol/output.rs`。

1. **超时 snapshot 复用（立即可做，语义不变）**：
   - `handle_wait_for_text` 超时分支当前重新 `pane.snapshot()`（`output.rs:197`）；
   - `handle_wait_stable` 超时分支当前同样重新 `pane.snapshot()`（`output.rs:423`），成功路径已复用返回 snapshot（`output.rs:402`）；
   - SDK `RmuxError::WaitTimeout { source }` 携带 `WaitTimeoutError`，其 `last_snapshot()` 返回最后一次 `PaneSnapshot`（`wait/visible.rs:379-382`；`load_state.rs:140-143` 也如此构造）；直接取该 snapshot 生成 `partial_output/terminal_state/cursor`，省 1 次 RPC；
   - `wait_for_text` 的 `WaitTimeout` 之外错误保持原通用错误路径；`wait_stable` 现有 Err 分支不区分错误类型，只把 `WaitTimeout` 的 snapshot 取用替换为 `last_snapshot()`，其他错误路径与响应结构不变；不改审计。
2. **轮询间隔（需实测权衡）**：
   - `VisibleTextWait` 与 `TerminalLoadStateWait` 提供 `.poll_interval(...)`，当前 bridge 未设置，默认 25ms（`wait/visible.rs:149`、`load_state.rs:39`）；
   - 可按场景评估显式设为 50ms/100ms 以降低轮询 RPC 与唤醒；代价是匹配/稳定返回延迟增加；改动前需测延迟与 RPC；
   - 不能用 `wait_for_next` 替代 `wait_for_text`：前者只匹配 arm 后新输出字节，后者匹配当前可见屏幕文本。

#### 4.4.3 `find_panes` / `get_pane_by_title` 调用点清理（P1）

代码位置：`crates/rmux-bridge/src/protocol/pane.rs`。

> **2026-12-16 复核决定：保留 CLI fallback，暂不删除。** dns-backup 0.11 上含 `%` 的 `pane_start_command` 仍会使 SDK `pane.info()` 报 `invalid percent escape digit`；非 `%` pane 正常走 typed discovery（无 `fallback`），`%` pane 命中 `fallback:true`。删除后该场景会直接报错且不会自动重试（见文首）。

- `handle_find_panes`（`pane.rs:369-442`）：SDK 失败时调用 `find_panes_cli_fallback`，启动外部 `rmux list-panes -a`；当前 fallback 已覆盖全部过滤条件与主要字段（`tags` 固定为 `[]`、`command` 仅启动命令单元素数组、顶层返回 `fallback:true`）。原计划删除并由 SDK 失败直接返回错误；因上述 0.11 `%` 问题暂保留。
- `handle_get_pane_by_title`（`pane.rs:697-765`）：已改为一次 `find_panes().title(title).all()`，直接映射 `DiscoveredPane`（含 `pane_id/session_id/window_id/window_index/pane_index/title/command/working_directory/process/tags`）；SDK 失败时仍回退一次 `find_panes_cli_fallback({"title": title})`，固定 0/1/多匹配语义。原计划同时移除该回退，因上述 `%` 问题暂保留。

#### 4.4.4 `window_index_of_pane` 与 `.cmd` 调用点（P2）

- `window_index_of_pane`（`window.rs:110-126`）使用 `rmux.cmd(["display-message", ...])`；SDK `Rmux::cmd` 会运行外部 `rmux` 二进制（`command.rs:13-15`）。该函数在每次 `term` attach 时调用（`interactive.rs:286`）。
- 可在 attach 已持有 `pane`（`interactive.rs:244`）的基础上传入 handle，通过 `pane.info()` 的 `InfoSnapshot` 映射：`PaneInfo.window_id -> InfoSnapshot.windows[].index`（`info.rs:320-330`），避免再次 `get_pane_by_id` 与外部进程/文本解析；但 `pane.info()` 正常路径约 8 RPC，是否比启动外部进程更快需实测后再决定。
- 其它外部 `rmux` 进程调用点：`buffer.rs:7,57,74`（buffers）与 `pane.rs:485,684,741,774`（clear-history/break-pane/join-pane/swap-pane）通过 `rmux.cmd`；`interactive.rs:605,647` 直接 `Command::new("rmux")`（attach-session/watchdog 每 2s 一次 `list-clients`）。本地 SDK 0.11 未发现这些操作的公开 typed API，暂不替换；`--mux` attach 自身依赖 rmux client UI，保留。

#### 4.4.5 `stream_pane` / `subscribe_pane_output` 调用点（P1/P2）

- MCP `clum-mcp/src/stream.rs:174-187` 消费端每 100ms `sleep` 轮询 buffer；改为 `tokio::sync::Notify`：reader task push 后 notify，消费端等待 notify（带 `timeout`），消除最长 100ms 的额外延迟和周期唤醒。
- bridge `subscribe_pane_output`（`protocol/pane.rs:54-78`）：
  - 每次订阅重新 `Regex::new` 编译 ANSI 清理正则，改为静态缓存（当前实现 `LazyLock`）；
  - `while let Ok(Some(event)) = stream.next().await` 遇 `Err` 静默退出转发任务，客户端连接仍在但没有后续数据，只能等超时；现改为记录错误并结束转发任务（客户端按断开/超时处理）；
  - 跨 chunk UTF-8 修复见 §4.3 第 2 项。

#### 4.4.6 低优先级调用点

- `handle_broadcast_keys`（`protocol/exec.rs:145-167`）：先串行对每个 pane `get_pane_by_id`，再串行 `pane_pre_context`（每个含 snapshot）；N 个 pane 产生 2N 次串行往返。可用有界并发并行解析/取快照，保留错误顺序与 password 优先级语义。
- `split_pane` / `split_pane_with`（`protocol/pane.rs:107,564`）：split 后 `new_pane.id().await` 多一次 `ListPanes`；SDK 内部已拿到 `outcome.pane_id`（`proto SplitWindowIdentityResponse`），但公开 `Pane` 没有稳定 id getter，暂不处理，除非推动 SDK 增加 accessor。
- `handle_pane_info`（`protocol/pane.rs:237-241`）：`get_pane_by_id` + `pane.info()` + `pane.snapshot()` 约 10 RPC；接入 `foreground_state()` 后最终响应约多 2 RPC。没有更轻的公开替代 API；约束 `foreground_state()` 只在最终状态响应点调用一次，不进入循环或每个 chunk。

## 5. 成本与步骤对比

| 路径 | 正常成本（含估算） | 结论 |
|---|---:|---|
| `wait_exit` 每次 100ms `pane.info()` | 按 ~8 RPC/次基线估算约 80 RPC/s；30s 约 2,400 次、10min 约 48,000 次 | 仅保留为 fallback |
| `wait_exit` `state_events` | 一次性目标解析 + 专用连接 + 握手/订阅（几次请求）；空闲 1 个长轮询；事件到达即返回 | **默认路径** |
| `collect_until_exit` 当前 SDK 内部轮询 | SDK 无输出时 25ms/轮（约 40 轮/s），每轮 `pane.info()`；按 ~8 RPC/次基线估算可达数百 RPC/s 量级，有输出时也可能每轮观测退出 | 改事件驱动候选（P0，§4.4.1） |
| `wait_for_text` / `wait_stable` snapshot 轮询 | 默认 25ms/轮（约 40 轮/s）量级估算；snapshot/listed_snapshot 每次约 1 次请求 | 可评估增大 `poll_interval`（需测延迟） |
| `wait_for_text` / `wait_stable` 超时路径 | 当前额外 1 次 `pane.snapshot()` | 复用 `WaitTimeoutError::last_snapshot()`，省 1 RPC |
| `foreground_state()` 按需查 | ~2 RPC/次（`ListPanes` + `PaneForegroundState`） | 采用：每次状态操作最多 1 次 |
| `foreground_state()` 100ms 轮询 | ~20 RPC/s，且约 1s 才刷新 | 不采用 |
| `state_events(include_foreground=true)` | 1 条专用连接/订阅 + 事件流 | 仅用于连续 watch/UI |

> 表中 RPC 频率/次数均为基于设计文档基线和本地源码轮询间隔的**量级估算**，不是实测数据；实际值受输出活跃度、pane 退出状态、daemon 行为和并发影响，实施后需压测确认。

## 6. 人、MCP、审计约束检查

- **人 + MCP 共用 pane**：所有新 API 调用均为只读 daemon 查询/订阅；不向 pane 写入、不改终端模式、不独占 pane；人工在 `term` 中操作 vim/less 与 AI 查询看到同一真实前台进程。
- **审计**：
  - `wait_exit` 仍写 `AuditAction::WaitExit`，成功判定仍为 `response["ok"]`；
  - `collect_until_exit` 保持现有 MCP 调用点、审计动作/字段和成功判定不变；
  - `exec` 仍走 marker/sentinel，`AuditAction::Exec` 和 `output_summary` 逻辑不变；
  - `send_keys`/`send_text`/`broadcast_keys`/`batch_send_keys` 的 password 脱敏仍由现有 `pre_terminal_state == "password"` 触发；foreground 查询不覆盖 `password`/`confirm`；
  - 人 `term` 操作不新增 MCP 审计记录；哈希链和表结构不变。
- **设计逻辑**：
  - exec 门禁仍 fail-closed，缺失 `terminal_state` 仍拒绝；
  - `terminal_state` 枚举/响应字段不变；
  - 工具数、schema、规则引擎、录制、raw term 通道不变。

## 7. 实施阶段（后续代码改动）

> 实施状态（2026-12-16）：Phase 0–3 已落地并通过 `cargo fmt --check`、`just check`、`cargo clippy --workspace -- -D warnings` 及针对性单测；`find_panes_cli_fallback` 因 0.11 含 `%` 启动命令的解析缺陷按实测结论保留。

### Phase 0：升级与确认

- 升级 `rmux-sdk` 到 0.11.0，要求 daemon 同步安装 0.11.0（wire 9）；
- 更新 `deploy/*` 固定版本与 `INVARIANTS.md` 中 SDK/wire 版本记录（实施后）；
- 升级后校验 capability：
  - `sdk.pane.by_id`
  - `sdk.pane.foreground`
  - `sdk.pane.state_events`
  - `sdk.pane.state_events.exit`
  - `sdk.pane.raw_recovery`
  - `sdk.waits.armed`
- 回归 ensure/session 创建、exec/shell_command、raw term、录制、既有测试。

### Phase 1：`wait_exit` 事件化

- 改 `crates/rmux-bridge/src/protocol/output.rs::handle_wait_exit`；
- 按 §4.1 映射表与竞态回退实现；
- 保留旧 daemon/订阅失败 fallback；
- 不改 MCP `tools/output.rs` 与审计。

### Phase 1.5：`collect_until_exit` 事件化（P0 候选）

- 按 §4.4.1 保留 dead-pane 快路径与旧 SDK fallback；
- 运行中组合 `output_stream_starting_at` + `state_events(全 false)`，保持输出/截断/lag/超时响应语义；
- 验证长等待不再触发 SDK 内部 25ms `pane.info()` 轮询；
- 不改 MCP 工具 schema 与审计调用点。

### Phase 2：`terminal_state` 前台进程补强

- `terminal_state.rs` 增加前台信息合并的纯函数逻辑及测试；
- 各 bridge handler 在非 password/confirm 时调用 `foreground_state()`；
- 不改 MCP exec 的 sentinel/等待/输出解析；不改工具 schema。

### Phase 3：调用点辅助优化

- `wait_for_text` / `wait_stable` 超时路径复用 `WaitTimeoutError::last_snapshot()`；`poll_interval` 经评估本期保持 SDK 默认 25ms（未改）；
- `get_pane_by_title` 已基于一次 discovery 的 `DiscoveredPane` 映射；`find_panes` / `get_pane_by_title` 的 CLI 回退经 2026-12-16 实测后决定暂保留（见文首），不删除；
- `stream_pane` MCP 消费端 `Notify` 唤醒；`subscribe_pane_output` 流式 UTF-8 增量重组、静态 ANSI regex、流错误上报；
- 评估 `window_index_of_pane` 改用 typed `pane.info()` 映射并实测成本；`broadcast_keys` 并发化按收益决定；
- 复核 `wait_stable`、`recover_output_with`、`capture_pane` 选项是否需要后续接入。

## 8. 验收测试

1. **wait_exit**：
   - 已退出快路径；
   - 运行中退出、订阅建立窗口内退出、`Closed`/`Exited`、`DiedKept`、无 status 的 `Exited`；
   - `Lagged`、订阅打开失败、流错误、提前 `None` 的补查与 fallback；
   - 超时 `partial_output`/`terminal_state`/`cursor` 结构；
   - 审计记录字段与 `success` 不变。
2. **collect_until_exit**：
   - 运行中退出并收集原始字节，`starting_at=oldest/now`、`max_bytes` 截断、lag/missed 字段一致；
   - 已退出 pane 快路径仍返回 snapshot 文本，不被 SDK 空字节语义替换；
   - `Exited` 带/不带退出码、`Closed`、流错误、提前结束、超时回退；
   - 长等待不出现 SDK 内部 25ms `pane.info()` 轮询；
   - 审计与响应字段不变。
3. **terminal_state**：
   - vim 正常/自定义状态栏（无 `-- INSERT --`/`~`）；
   - less 顶部（无 `(END)`）、`less -X`；
   - `sudo`/`ssh` 密码提示仍优先 `password`；
   - `RootProcess`/capability 缺失/查询失败回退原 heuristic；
   - shell 前景保留原 heuristic，不误判。
4. **wait_for_text / wait_stable 调用点**：
   - 超时响应复用 `WaitTimeoutError::last_snapshot()`，不再额外调用 `pane.snapshot()`；
   - 成功路径继续直接使用返回 snapshot；
   - 本期未调整 `poll_interval`（保持 SDK 默认 25ms），匹配/稳定结果与既有行为一致。
5. **find_panes / get_pane_by_title**：
   - 保留 CLI fallback：非 `%` pane 走 SDK discovery；`%` pane 返回 `fallback:true`，全部过滤条件与字段语义完整；
   - 所有过滤条件（`title_prefix/command_contains/cwd_contains/window_index/running/exited`）生效；
   - `get_pane_by_title` 响应字段与 0/1/多匹配错误语义符合约定。
6. **stream_pane**：
   - 多字节 UTF-8 跨 chunk 不被替换；`Rebase` 后重组状态正确重置；
   - 上游流错误可被客户端感知，不再静默等到超时；
   - MCP 消费端有新数据立即返回，无须 100ms 轮询等待；
   - 确认 raw `term` 输出与录制字节不变。
7. **人工 + MCP 并发**：
   - 同一 pane 人工敲命令与 AI 查询/发送并存，无输入输出/终端模式干扰；
   - 人在 `term` 打开 vim/less 后 AI `capture_pane`/`pane_info` 可见 `editor`/`pager`。
8. **回归**：
   - exec sentinel 成功/超时/拒绝路径；
   - 68 工具 schema、审计链、命令规则拒绝；
   - 录制字节与加密；raw term 输出；
   - `find_panes` 响应字段与既有工具错误语义。
9. **成本验证**：
   - 长等待 `wait_exit` 与 `collect_until_exit` 的 RPC 数量从轮询量级降到一次性订阅/事件 + 必要快照；
   - 确认 `foreground_state()` 不出现在 100ms 循环/每个输出 chunk 中；
   - 记录实测数字并与本文件估算基线对照。

## 9. 风险与待确认

- capability 已在 dns-backup 实测确认：`sdk.pane.foreground`、`sdk.pane.state_events`、`sdk.pane.state_events.exit` 均存在；其余主机已统一升级 0.11 daemon。
- `foreground_state` 为周期探测缓存，约 1 秒滞后；短命令不可见，vim/less 等持续应用可见；包装命令/`ssh` 可能只显示 wrapper。
- 每个活跃 `wait_exit` / `collect_until_exit` 订阅会占用专用 daemon 连接；高并发场景需压测，必要时限流/回退轮询。
- `collect_until_exit` 事件化需保持 dead-pane 快路径的 snapshot 文本语义、原始字节输出、截断/lag 和超时结构，回归范围大于 `wait_exit`；旧 daemon 必须保留 fallback。
- `wait_for_text` / `wait_stable` 的 `poll_interval` 本期保持默认 25ms（若后续调整需实测 RPC 与延迟权衡）；`WaitTimeoutError::last_snapshot()` 仅用于超时错误分支，不能改变其他错误语义。
- `window_index_of_pane` 改用 `pane.info()` 是否更快未实测；若不快则保留外部命令，仅记录其进程成本。
- 本文件中轮询 RPC 数字为量级估算，不是实测值；实施后需以压测/计数验证。
- 0.11 升级为 wire 9，必须整链同步；`INVARIANTS` 已更新为 `rmux-sdk 0.11 / wire 9`。
- 不提供完整进程树/argv；`PaneInfo.command` 是启动 argv，不是当前前台命令。
