# 终端状态感知（Terminal State Awareness）设计方案

> 状态：Final v5（经 Oracle 审查 + PiloTY 对比 + E2E 测试验证） | 日期：2026-07-14
> 实施后注（2026-09-12 核验）：文中"当前/变更后"对照以 `crates/rmux-bridge/src/terminal_state.rs` 实现为准；实现侧另新增 zsh 主题（agnoster/p10k）中线标记、vim 检测等测试用例；§6.1 个别测试期望值已被实现修正（见该测试处更正注）。
> 实施后注（2026-12-16）：clum bridge 接入 rmux 0.11 后，`detect_terminal_state_with_foreground` 在屏幕启发式之外查询 `pane.foreground_state()`，仅信任 `sources.command == Process`：前台 vim/nano/emacs 等归为 `editor`，less/more/man 等归为 `pager`，python/node/mysql 等归为 `repl`，其他非 shell 进程归为 `running`；shell 前景保留启发式结果，`password`/`confirm` 优先级最高，查询失败或仅 `RootProcess` 时回退启发式。枚举、响应字段与 exec fail-closed 门禁语义不变。
> 实施后注（2026-12-28，v6）：真实终端复现修复三处——① 密码/确认检测提到「光标不可见」分支之前（隐藏光标的密码提示不再误判 Running，避免凭据明文入审计链）；② 裸 `>`（PS2/heredoc 续行）判 Unknown，不再误判 Ready 导致命令注入成 heredoc 数据；③ 编辑器/分页器标记改在 12 行窗口内匹配，避免命令输出含标记字样误判。详见 §3.4 v6 修订说明。枚举与响应字段不变。

---

## 1. 问题

clum 当前的 `capture_pane`、`pane_info`、`wait_for_text` 等工具只返回原始文本，不告诉 AI 终端当前处于什么状态。AI 必须自己从文本中推断：

- 命令执行完了吗？还是在等输入？
- 终端在等密码输入吗？
- vim 打开了吗？
- 是 shell 提示符还是命令输出中的 `$` 符号？

这导致 AI 经常误判终端状态，发出不恰当的命令。

### 1.1 灵感来源

PiloTY（yiwenlu66/PiloTY）实现了 8 种终端状态分类 + cursor 位置辅助判断。其核心思路：**在返回文本的同时告诉 AI 终端当前在干什么**。

### 1.2 设计原则

- **不改现有架构**：在已有返回值中附加字段，不新增工具
- **零额外 RPC**：利用已获取的 `PaneSnapshot`（`capture_pane` Path A 和 `wait_stable` 已经调用了 `pane.snapshot()`）
- **纯规则引擎**：不引入 LLM，纯启发式匹配
- **向后兼容**：新字段为 optional，旧客户端不受影响

---

## 2. 终端状态定义

```rust
/// 终端当前状态分类
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalState {
    /// Shell 提示符，可以发送命令
    Ready,
    /// 命令正在执行中
    Running,
    /// 等待密码输入（Password:、[sudo]、passphrase）
    Password,
    /// 等待确认（[y/n]、Are you sure、Continue?）
    Confirm,
    /// 交互式环境（Python >>>、mysql>、node>）
    Repl,
    /// 编辑器（vim、nano、vi）
    Editor,
    /// 分页器（less、more、man）
    Pager,
    /// 无法判断
    Unknown,
}
```

---

## 3. 检测算法

### 3.1 输入

| 输入 | 来源 | 成本 |
|------|------|:----:|
| `text: &str` | `snapshot.visible_text()` — 已有 | 零 |
| `cursor_col: u16` | `snapshot.cursor.col` — 已有（实现中由规则 6 shell 提示符的 cursor_col==0 二次验证使用） | 零 |
| `cursor_visible: bool` | `snapshot.cursor.visible` — 已有 | 零 |

### 3.2 检测时机

> ⚠️ **重要**：检测必须在 `clean_text()` **之前**运行，使用 `snapshot.visible_text()` 的原始输出。
> `clean_text()` 会去除 ANSI 转义码和空行，检测需要依赖原始完整文本（包括 ANSI 状态码和终端布局信息）。
> 返回给用户的 `text` 字段仍然是 `clean_text` 处理后的文本，两者不冲突。

```rust
// 正确的调用顺序
let raw_text = snapshot.visible_text();           // 原始文本（含 prompt）
let state = detect_terminal_state(&raw_text, ...); // 在原始文本上检测
let clean = Self::clean_text(&raw_text, None);     // 清理后返回给用户
```

### 3.3 规则引擎

```rust
fn detect_terminal_state(text: &str, cursor_col: u16, cursor_visible: bool) -> TerminalState {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return TerminalState::Unknown;
    }

    // 取最后 12 行作为检测窗口（避免 scrollback 干扰）
    // 但跳过尾部空行，避免 prompt 在空行之前被漏掉
    let mut effective_end = lines.len();
    while effective_end > 0 && lines[effective_end - 1].trim().is_empty() {
        effective_end -= 1;
    }
    if effective_end == 0 {
        return TerminalState::Unknown;
    }
    let window_start = effective_end.saturating_sub(12);
    let window = &lines[window_start..effective_end];
    let tail = window.last().map(|l| l.trim()).unwrap_or("");
    let window_text = window.join("\n");

    // ── 规则 1：密码提示（最高优先级，安全相关） ──
    // 必须先于「光标不可见」与 cursor_col=0：隐藏光标（\x1b[?25l）或光标停在
    // 行首的密码提示若落到 Running，审计脱敏只认 password，凭据会明文入哈希链。
    let password_keywords = [
        "password:", "Password:", "PASSWORD:",
        "[sudo]", "passphrase", "Passphrase",
        "Enter PIN:", "token:", "Token:",
    ];
    for kw in &password_keywords {
        if tail.contains(kw) {
            return TerminalState::Password;
        }
    }

    // ── 规则 2：确认提示（高优先级，安全相关） ──
    let confirm_patterns = [
        "[y/n]", "[Y/n]", "[y/N]", "(y/n)",
        "Are you sure", "Continue?", "Proceed?",
        "Do you want to", "Overwrite?",
        "yes/no", "Yes/No",
    ];
    for pat in &confirm_patterns {
        if tail.contains(pat) {
            return TerminalState::Confirm;
        }
    }

    // ── 规则 0：光标不可见 → 先检查编辑器/分页器，否则 Running ──
    if !cursor_visible {
        if window_text.contains("-- INSERT --") || window_text.contains("-- VISUAL --")
            || window_text.contains("-- NORMAL --") || window_text.contains("-- REPLACE --") {
            return TerminalState::Editor;
        }
        if window_text.contains("(END)") || window_text.contains("(end)")
            || tail.starts_with(':') {
            return TerminalState::Pager;
        }
        return TerminalState::Running;
    }

    // ── 规则 3：编辑器（标记只在 12 行窗口内匹配，防输出含标记字样误判） ──
    let editor_markers = [
        "-- INSERT --", "-- VISUAL --", "-- NORMAL --", "-- REPLACE --",
        "-- COMMAND --", "[New File]", "[New DIRECTORY]",
        "[New]",  // vim 新文件指示器（vim 打开新文件显示 [New] 而非 [New File]）
        "GNU nano", "Pico editor",
    ];
    for marker in &editor_markers {
        if window_text.contains(marker) {
            return TerminalState::Editor;
        }
    }
    // vim 空行标记：如果窗口中有 3+ 行仅为 "~"，大概率是 vim
    let tilde_lines = window.iter().filter(|l| l.trim() == "~").count();
    if tilde_lines >= 3 {
        return TerminalState::Editor;
    }

    // ── 规则 4：分页器 ──
    if tail.starts_with(':')  // less 的命令模式
        || tail.contains("(END)")
        || tail.contains("(end)")
        || window_text.contains("Manual page") && tail.contains("(press h for help)")
    {
        return TerminalState::Pager;
    }

    // ── 规则 5：REPL 环境 ──
    let repl_prefixes = [">>>", "... ", "In [", "mysql>", "node>", "irb>", "pry>"];
    for prefix in &repl_prefixes {
        if tail.starts_with(prefix) {
            return TerminalState::Repl;
        }
    }

    // ── 规则 5b：裸 ">" 是 PS2/heredoc 续行提示符，不是 shell ready ──
    // 单独一行的 ">" 判 Unknown，防 exec 把命令注入成 heredoc 数据；
    // 带前缀的 "xxx>"（自定义 PS1、mysql> 等）不在此列，仍走规则 6。
    if tail == ">" {
        return TerminalState::Unknown;
    }

    // ── 规则 6：Shell 提示符 + cursor 二次验证 ──
    // 借鉴 PiloTY：cursor_col=0 不作为独立规则，而是 shell 提示符的二次验证。
    // PiloTY 的做法：先匹配 shell 提示符模式，匹配成功后再用 cursor 位置区分
    // "真正的提示符"（cursor 在提示符之后）和"命令输出中的提示符文本"（cursor 在 col 0）。
    // 识别两类提示符：传统 bash/sh/zsh 以 $ # > % 结尾；主题化 zsh（agnoster/p10k）以 ➜ ❯ 开头。
    if tail.ends_with('$') || tail.ends_with('#')
        || tail.ends_with('>') || tail.ends_with('%')
        || tail.starts_with('➜') || tail.starts_with('❯')
    {
        // 排除进度条：包含 [ ] 或百分比数字
        if tail.contains('[') && tail.contains(']') {
            return TerminalState::Running;
        }
        // 排除命令输出中恰好以 $ 结尾的行
        if tail.len() > 80 && !tail.contains("@") && !tail.contains(":~") {
            return TerminalState::Running;
        }
        // cursor 二次验证：光标在 col 0 = shell 还在处理上一行输出
        // 例如：`echo "$"` 输出 $ 但光标回到 col 0，不是 ready
        if cursor_col == 0 {
            return TerminalState::Running;
        }
        return TerminalState::Ready;
    }

    // ── 规则 7：自定义 shell_prompt_regex（未来扩展） ──
    // if let Some(ref regex) = custom_prompt_regex {
    //     if regex.is_match(tail) {
    //         return TerminalState::Ready;
    //     }
    // }

    TerminalState::Unknown
}
```

### 3.4 规则优先级（v6，2026-12-28 修订）

```
规则 1: 密码关键词 → Password          ← 最先，无论光标可见与否
    ↓
规则 2: 确认关键词 → Confirm
    ↓
规则 0: 光标不可见 → 编辑器/分页器/Running
    ↓
规则 3: 编辑器标记（12 行窗口内） → Editor
    ↓
规则 4: 分页器标记 → Pager
    ↓
规则 5: REPL 前缀 → Repl
    ↓
规则 5b: 裸 ">"（PS2/heredoc 续行） → Unknown
    ↓
规则 6: Shell 提示符 → cursor col=0 ? Running : Ready   ← cursor 是二次验证
    ↓
Unknown
```

> **v6 修订说明**（2026-12-28，真实终端复现后修复三处）：
>
> 1. **密码/确认提到「光标不可见」之前**。v2 只把密码提到 `cursor_col=0` 之前，
>    漏了 `cursor_visible` 这一半：程序先打 `\x1b[?25l` 隐藏光标再 `read -s` 时，
>    密码提示落到规则 0 判 Running，而审计脱敏只认 `password`，凭据会明文写入
>    不可撤销的哈希链。现密码/确认检测无论光标可见与否都最先执行。
> 2. **裸 `>` 判 Unknown**。v3 声称「heredoc `>` 不以 `$`/`#`/`%` 结尾，落到
>    Unknown」，但规则 6 的提示符列表含 `>`，实际判 Ready——exec 会把命令注入成
>    heredoc 数据（实测写入文件而非执行）。现单独一行的 `>`（trim 后恰为 `>`）
>    判 Unknown；带前缀的 `xxx>`（自定义 PS1、`mysql>` 等）不受影响。
> 3. **编辑器/分页器标记改在 12 行窗口内匹配**。原用全屏 `text.contains`，命令
>    输出恰含 `-- INSERT --`/`[New]` 等字样会误判 Editor。标记本就在屏幕底部，
>    窗口匹配不损失识别能力（现有 vim 用例全部仍通过）。

> **v3 修订说明**（对比 PiloTY 后调整）：
>
> v1 将 `cursor_col=0 → Running` 作为独立高优先级规则，导致密码/确认误判。
> v2 将密码/确认提升到 cursor_col=0 之前，但 cursor_col=0 仍是独立规则——
> 任何 col=0 的非空行都判为 Running，包括 heredoc `>` 等待输入等场景。
>
> v3 借鉴 PiloTY 的做法：**把 cursor_col=0 从独立规则改为 shell 提示符的二次验证**。
> PiloTY 的逻辑是：先匹配 shell 提示符模式（`$`/`#`/`>`/`%`），匹配成功后再用
> cursor 位置区分"真正的提示符"和"命令输出中的提示符文本"。
>
> 这样做的好处：
> - `echo "$"` 输出 → 匹配 `$` 结尾 + cursor col=0 → 正确判为 Running
> - `user@host:~$` → 匹配 `$` 结尾 + cursor col=14 → 正确判为 Ready
>
> ⚠️ **v3 的一处错误已在 v6 修正**：原文称「heredoc `>` 不以 `$`/`#`/`%` 结尾，
> 不会被 shell 提示符分支捕获」——但规则 6 的列表实际含 `>`，裸 `>` 会被判 Ready。
> v6 新增规则 5b 把裸 `>` 判 Unknown，才真正达成 v3 声称的安全性质。

---

## 4. API 变更

### 4.1 capture_pane 返回值变更

**当前（Path A）：**
```json
{"ok": true, "text": "user@host:~$ "}
```

**变更后：**
```json
{
  "ok": true,
  "text": "user@host:~$ ",
  "terminal_state": "ready",
  "cursor": {"row": 0, "col": 14, "visible": true}
}
```

**实现**：`capture_pane` Path A 已经调用 `pane.snapshot()`，只需从已获取的 snapshot 中提取 cursor 并运行检测算法。零额外 RPC。

```rust
// protocol/output.rs handle_capture_pane Path A 改动
let snapshot = pane.snapshot().await?;
let text = snapshot.visible_text();
let state = detect_terminal_state(&text, snapshot.cursor.col, snapshot.cursor.visible);

json!({
    "ok": true,
    "text": text,
    "terminal_state": state,
    "cursor": {
        "row": snapshot.cursor.row,
        "col": snapshot.cursor.col,
        "visible": snapshot.cursor.visible,
    }
})
```

### 4.2 wait_stable 返回值变更

**当前：**
```json
{"ok": true, "stable": true}
```

**变更后：**
```json
{
  "ok": true,
  "stable": true,
  "terminal_state": "ready",
  "cursor": {"row": 5, "col": 14, "visible": true}
}
```

**实现**：`wait_until_stable_for()` 返回 `Result<PaneSnapshot>`，当前代码用 `Ok(_snapshot)` 丢弃了。改为 `Ok(snapshot)` 即可。

### 4.3 wait_for_text 返回值变更

**当前：**
```json
{"ok": true, "found": true}
```

**变更后：**
```json
{
  "ok": true,
  "found": true,
  "terminal_state": "password",
  "cursor": {"row": 3, "col": 10, "visible": true}
}
```

**实现**：`wait_for_text` 成功后需额外调用 `pane.snapshot()` 获取 cursor。这是一次额外 RPC，但 `wait_for_text` 本身是低频操作，可接受。

### 4.4 exec 返回值变更

**当前：**
```json
{"ok": true, "output": "...", "exit_code": 0, "duration_ms": 1234}
```

**变更后：**
```json
{
  "ok": true,
  "output": "...",
  "exit_code": 0,
  "duration_ms": 1234,
  "terminal_state": "ready",
  "cursor": {"row": 10, "col": 14, "visible": true}
}
```

**实现依赖链**：`exec_in_session` 在 MCP 层实现（`tools/exec.rs`），通过 JSON 帧与 bridge 通信。
exec 循环中最后一次 `capture_pane` 调用走 bridge 的 `handle_capture_pane` Path A。
因此需要**先完成改动点 4.1**（bridge capture_pane 返回 terminal_state），
然后 exec 从最后一次 capture_pane 响应中提取 `terminal_state` 和 `cursor` 字段即可，零额外 RPC。

```rust
// tools/exec.rs exec_in_session 改动（伪代码）
// 在检测到 sentinel 后，从最后一次 capture_pane 响应中提取：
let terminal_state = resp.get("terminal_state");
let cursor = resp.get("cursor");
// 附加到 ExecResult 中返回
```

### 4.5 pane_info 返回值变更

**当前：**
```json
{
  "ok": true,
  "info": {
    "pane_id": "%0",
    "size_cols": 80,
    "size_rows": 24,
    ...
  }
}
```

**变更后：**
```json
{
  "ok": true,
  "info": {
    "pane_id": "%0",
    "size_cols": 80,
    "size_rows": 24,
    ...,
    "terminal_state": "ready",
    "cursor": {"row": 0, "col": 14, "visible": true}
  }
}
```

**实现**：代码审查发现 `pane.info()` 返回的内部 `LiveDetails` 结构体**已包含** `cursor_x`、`cursor_y`、`cursor_visible`、`cursor_style` 字段（`info.rs` 第 56-59 行），但这些字段未暴露到公共 `PaneInfo` 结构体。

有两种路径：
- **路径 A（零额外 RPC）**：直接使用 `info()` 内部的 cursor 字段。需要修改 rmux-sdk 的公共 `PaneInfo` 暴露这些字段，或在 bridge 层通过其他方式访问。
- **路径 B（+1 次 IPC）**：额外调用 `pane.snapshot()` 获取 cursor + 运行检测。成本是 1 次 IPC 往返（约 1-10ms），`pane_info` 是低频查询操作，可接受。

**推荐路径 B**：不依赖 SDK 内部字段变更，实现更简单。

### 4.6 exec 执行前安全检查（REFUSED_STATE）

状态感知不仅用于返回值标注，还作为 `exec` 的执行前门禁（已实现）：

1. `exec` 在发送命令前先做一次 `capture_pane` 获取 `terminal_state`（pre-check）。
2. 若状态不是 `ready`（如 `editor`、`pager`、`password`、`repl`、`unknown`），**拒绝执行**，返回：
   ```json
   {
     "ok": false,
     "refused": true,
     "error_code": "REFUSED_STATE",
     "pre_terminal_state": "editor",
     "error": "...（含具体恢复建议，如退出 vim 的按键序列）"
   }
   ```
   > `error_code` 由统一错误增强层（`enrich_error`）追加；exec 直接返回的是 `refused: true` + `pre_terminal_state`。
3. Agent 按 `error` 中的建议恢复终端状态（如 `send_keys("\x1b:q!\n")` 退出 vim）后重试。

**设计动机**：防止命令被注入到非 shell 上下文（编辑器、分页器、密码提示、REPL），避免文件损坏或凭据泄露。门禁策略：状态明确为非 ready（包括 `unknown`）时拒绝执行——"宁可误拒、不可误注"；检测不可用时（传输失败、旧版 bridge 响应缺 `terminal_state` 字段）**同样拒绝**（fail-closed，SEC-004）——无法证明终端 ready 就不放行，错误信息引导先 `capture_pane` 检查并升级过旧的 bridge。`send_keys` 不设门禁（交互式操作本身就需要向非 ready 终端发送按键）。

---

## 5. 改动范围

### 5.1 文件清单

| 文件 | 改动 | 复杂度 |
|------|------|:------:|
| `crates/rmux-bridge/src/terminal_state.rs` | **新增**：`TerminalState` 枚举 + `detect_terminal_state()` 函数 | 低 |
| `crates/rmux-bridge/src/protocol/output.rs` | **修改**：5 个 handler 的返回值添加 `terminal_state` + `cursor` | 低 |
| `crates/rmux-bridge/src/main.rs` | **修改**：`mod terminal_state;` 声明 | 极低 |
| `crates/rmux-bridge/src/terminal_state.rs` | **新增**：单元测试（10+ 测试用例） | 低 |
| `clum-docs/TOOLS.md` | **修改**：更新 5 个工具的返回值文档 | 低 |

### 5.2 需小幅改动的文件

| 文件 | 改动 | 理由 |
|------|------|------|
| `crates/clum-mcp/src/tools/exec.rs` | `exec_in_session` 从最后一次 capture_pane 响应中提取 `terminal_state` + `cursor` | exec 在 MCP 层实现，依赖 bridge capture_pane 先返回这些字段 |

### 5.3 不改动的文件

| 文件 | 理由 |
|------|------|
| `crates/clum-core/src/types.rs` | `TerminalState` 只在 bridge 侧序列化，不需要在 core 中定义 |
| `config/hosts.yaml` | 第一版不加 `shell_prompt_regex`，后续按需扩展 |

### 5.4 依赖

无新依赖。`TerminalState` 使用 `serde::Serialize`（已有）。

---

## 6. 测试计划

### 6.1 单元测试（terminal_state.rs）

```rust
#[cfg(test)]
mod tests {
    use super::*;

    // ── Ready ──
    #[test]
    fn test_bash_prompt() {
        let text = "user@host:~$ ";
        assert_eq!(detect_terminal_state(text, 14, true), TerminalState::Ready);
    }

    #[test]
    fn test_root_prompt() {
        let text = "root@server:/etc# ";
        assert_eq!(detect_terminal_state(text, 18, true), TerminalState::Ready);
    }

    // ── Running ──
    #[test]
    fn test_cursor_col_zero_with_prompt() {
        // shell 提示符匹配成功 + cursor col=0 → Running（二次验证）
        let text = "user@host:~$";
        assert_eq!(detect_terminal_state(text, 0, true), TerminalState::Running);
    }

    #[test]
    fn test_cursor_col_zero_without_prompt() {
        // cursor col=0 但 tail 不以 $/#/>/% 结尾 → 不触发二次验证
        // heredoc 等待输入 `>` 是独立一行，tail 是 ">"
        // 注意：">" 会匹配 shell 提示符，所以这个场景需要更精确
        let text = "some output line\nanother line";
        assert_eq!(detect_terminal_state(text, 0, true), TerminalState::Unknown);
    }

    #[test]
    fn test_progress_bar_not_ready() {
        let text = "[==================>     ] 75%";
        assert_eq!(detect_terminal_state(text, 30, true), TerminalState::Running);
    }

    // ── Password ──
    #[test]
    fn test_sudo_password() {
        let text = "[sudo] password for user: ";
        assert_eq!(detect_terminal_state(text, 26, true), TerminalState::Password);
    }

    #[test]
    fn test_ssh_password() {
        let text = "user@host's password: ";
        assert_eq!(detect_terminal_state(text, 22, true), TerminalState::Password);
    }

    // ── Confirm ──
    #[test]
    fn test_apt_confirm() {
        let text = "Do you want to continue? [Y/n] ";
        assert_eq!(detect_terminal_state(text, 31, true), TerminalState::Confirm);
    }

    // ── Editor ──
    #[test]
    fn test_vim_insert_mode() {
        let text = "line 1\nline 2\n~\n-- INSERT --                                        2,1";
        assert_eq!(detect_terminal_state(text, 5, false), TerminalState::Editor);
    }

    // ── Pager ──
    #[test]
    fn test_less_end() {
        let text = "some content\n(END)";
        assert_eq!(detect_terminal_state(text, 5, false), TerminalState::Pager);
    }

    // ── REPL ──
    #[test]
    fn test_python_repl() {
        let text = "Python 3.12.0\n>>> ";
        assert_eq!(detect_terminal_state(text, 4, true), TerminalState::Repl);
    }

    // ── P0 反例验证（cursor_col=0 但非 Running） ──
    #[test]
    fn test_sudo_password_cursor_col_zero() {
        // sudo 多行输出后光标停在行首等待密码
        let text = "[sudo] password for user: ";
        assert_eq!(detect_terminal_state(text, 0, true), TerminalState::Password);
    }

    #[test]
    fn test_ssh_confirm_cursor_col_zero() {
        // SSH fingerprint 确认，光标在行首
        let text = "Are you sure you want to continue connecting (yes/no)? ";
        assert_eq!(detect_terminal_state(text, 0, true), TerminalState::Confirm);
    }

    // ── Unknown ──
    #[test]
    fn test_empty() {
        assert_eq!(detect_terminal_state("", 0, true), TerminalState::Unknown);
    }

    #[test]
    fn test_cursor_invisible_no_marker() {
        let text = "some random output";
        assert_eq!(detect_terminal_state(text, 5, false), TerminalState::Running);
    }

    // ── 补充场景（Oracle 审查建议） ──
    #[test]
    fn test_zsh_prompt() {
        let text = "➜  ~ git:(main)";
        // 主题化 zsh（agnoster）以 ➜ 开头，不以 $ # > % 结尾 —— 识别为 Ready
        assert_eq!(detect_terminal_state(text, 17, true), TerminalState::Ready);
    }

    #[test]
    fn test_zsh_powerlevel10k_prompt() {
        let text = "❯ ~/code/clum";
        // powerlevel10k 单行 prompt 以 ❯ 开头 —— 识别为 Ready
        assert_eq!(detect_terminal_state(text, 14, true), TerminalState::Ready);
    }

    #[test]
    fn test_htop_tui() {
        let text = "  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM\n    1 root      20   0  168576  13248   8576 S   0.0   0.2";
        // 光标不可见，无编辑器/分页器标记 → Running
        assert_eq!(detect_terminal_state(text, 0, false), TerminalState::Running);
    }

    #[test]
    fn test_command_output_with_dollar() {
        let text = "total $100\nprice is $50";
        // 命令输出包含 $，但尾行不以 $ 结尾——以实现为准判 Unknown（v5 原判 Running 有误，实现已修正，见 terminal_state.rs 同名测试）
        assert_eq!(detect_terminal_state(text, 12, true), TerminalState::Unknown);
    }

    #[test]
    fn test_git_commit_opens_vim() {
        let text = "\n# Please enter the commit message\n~\n-- INSERT --                                        1,1";
        // git commit 打开 vim
        assert_eq!(detect_terminal_state(text, 1, false), TerminalState::Editor);
    }

    #[test]
    fn test_polkit_auth() {
        let text = "polkit-agent-helper-1: password: ";
        // polkit 认证提示
        assert_eq!(detect_terminal_state(text, 33, true), TerminalState::Password);
    }
}
```

### 6.2 集成验证

在真实终端上验证以下场景：

| 场景 | 预期状态 |
|------|---------|
| 刚登录 bash | `ready` |
| `sleep 10` 执行中 | `running` |
| `sudo apt update` 等待密码 | `password` |
| `apt install xxx` 等待确认 | `confirm` |
| `python3` 进入 REPL | `repl` |
| `vim file.txt` | `editor` |
| `man ls` | `pager` |
| `htop` | `running`（光标不可见，无编辑器标记） |

---

## 7. 后续扩展（不在第一版）

| 特性 | 描述 | 优先级 |
|------|------|:------:|
| `shell_prompt_regex` | HostConfig 中配置自定义提示符正则 | 中 |
| `wait_for_prompt` 工具 | 新 MCP 工具，阻塞等待直到终端变为 `ready` | 中 |
| `terminal_state` 事件推送 | stream_pane 中推送状态变化事件 | 低 |
| LLM sampling 兜底 | 启发式判为 `unknown` 时可选调 LLM | 低（AI client 自身有 LLM） |

---

## 8. 风险评估

| 风险 | 影响 | 缓解 |
|------|------|------|
| 误判状态（false positive） | AI 可能在不恰当时机发命令 | 状态是辅助信息，AI 仍可忽略；密码/确认优先于 cursor_col=0 规则 |
| 自定义 PS1 不匹配 | 非标准提示符（未以 `$ # > %` 结尾、未以 `➜ ❯` 开头，或带 ANSI 前缀的主题提示符）判为 `unknown` | `unknown` 是安全默认值（exec 会拒绝执行，AI 可改用 send_keys/shell_command）；后续可通过 `shell_prompt_regex` 扩展 |
| `➜`/`❯` 误判（false positive） | 命令输出的最后一行恰以 `➜`/`❯` 开头且无尾随换行（cursor col>0）时可能误判为 Ready | 概率低（U+279C/U+276F 罕见出现在命令输出）；cursor_col=0 二次验证兜住大部分流式输出；与既有 `ends_with('$')` 的同类误判风险对称，可接受 |
| 方括号主题误判 | git 分支用方括号展示的主题（如 `➜ [main]`）命中进度条排除规则 → Running | 安全方向（拒绝而非误放行），仅影响该类主题的 exec 可用性 |
| 性能影响 | capture_pane Path A / wait_stable 零额外 RPC；wait_for_text / pane_info 各 +1 次 IPC（约 1-10ms） | 检测算法本身 < 1μs；额外 IPC 仅在低频操作中发生 |
| 向后兼容 | 旧客户端收到多余字段 | JSON 新增字段不影响标准解析器；在 CHANGELOG 中记录 |
| `clean_text` 交互 | 如果检测在 clean_text 之后运行，ANSI 码和终端布局信息会丢失 | 检测必须在 `clean_text` **之前**运行（已在 §3.2 明确） |

---

## 9. 实施顺序

基于代码可行性验证，推荐的实施顺序：

| 步骤 | 改动 | 依赖 | 额外 RPC |
|:----:|------|:----:|:--------:|
| 1 | 新增 `terminal_state.rs`（枚举 + 检测算法 + 测试） | 无 | - |
| 2 | `handle_capture_pane` Path A 添加 terminal_state + cursor | 步骤 1 | 零 |
| 3 | `handle_wait_stable` 保留 snapshot，添加 terminal_state + cursor | 步骤 1 | 零 |
| 4 | `handle_wait_for_text` 成功后添加 snapshot + terminal_state | 步骤 1 | +1 IPC |
| 5 | `handle_pane_info` 添加 snapshot + terminal_state | 步骤 1 | +1 IPC |
| 6 | `exec_in_session` 从最后一次 capture_pane 响应中提取 terminal_state | 步骤 2 | 零 |
| 7 | 更新 `clum-docs/TOOLS.md` 返回值文档 | 步骤 2-6 | - |

---

## 10. 审查修订记录

| 版本 | 日期 | 修订内容 |
|------|------|---------|
| v1 | 2026-07-13 | 初稿 |
| v2 | 2026-07-13 | Oracle 审查后修订：① 密码/确认检测优先级提升到 cursor_col=0 之前（P0 安全修复）② 添加 cursor_col=0 反例说明 ③ 明确检测在 clean_text 之前运行 ④ 修正 exec 依赖链说明 ⑤ 修正 pane_info 成本评估（IPC 往返而非纯字符串操作）⑥ 发现 pane.info() 自带 cursor 字段 ⑦ 补充 6 个测试用例（zsh、htop、命令输出含 $、git commit vim、polkit、P0 反例） |
| v3 | 2026-07-13 | 对比 PiloTY 排序后修订：① cursor_col=0 从独立规则改为 shell 提示符的二次验证（借鉴 PiloTY 做法，避免 heredoc 等非 shell 场景误判）② 规则编号重排为 0-7 ③ 更新测试用例适配新逻辑 |
| v4 | 2026-07-13 | E2E 测试后修订：① 修复 vim 新文件检测（添加 `[New]` 标记 + `~` 行计数启发式）② 新增 2 个测试用例（vim_new_file、vim_tilde_lines）③ 全部 11 个 E2E 场景通过验证 |
| v5 | 2026-07-13 | MCP Server 重启后验证：exec 工具成功返回 `terminal_state` 和 `cursor` 字段，所有 12 个 E2E 场景全部通过 |
| v6 | 2026-12-28 | 真实终端复现修复三处：① 密码/确认提到「光标不可见」之前（补全 v2 漏掉的 cursor_visible 半边，防隐藏光标密码误判 Running 致凭据入审计链）② 裸 `>` 判 Unknown（修正 v3 声称却未实现的 heredoc 安全性质，防命令注入成 heredoc 数据）③ 编辑器/分页器标记改 12 行窗口内匹配（防输出含标记字样误判）。新增 7 个守护测试，真实终端复测 heredoc/隐藏光标密码/vim/less/REPL 无回归 |

---

## 11. E2E 测试结果

### 11.1 测试环境

- **测试主机**: tf001（Ubuntu 22.04, Linux x86_64）
- **部署方式**: `just release-linux` 交叉编译 + `deploy_bridge` 热更新
- **测试日期**: 2026-07-13

### 11.2 测试结果汇总

| # | 场景 | 命令/操作 | 预期状态 | 实际状态 | 结果 |
|:-:|------|----------|---------|---------|:----:|
| 1 | 部署 | `just release-linux` + `deploy_bridge` | bridge 重启成功 | `status: restart_sent` | ✅ |
| 2 | bash prompt | `capture_pane`（空闲 shell） | `ready` | `ready` | ✅ |
| 3 | exec 返回 | \`exec echo "hello"\` | 含 \`pre_terminal_state\` + \`terminal_state\` | \`pre_terminal_state: "ready"\` | ✅ |
| 4 | wait_stable | `echo "test" && sleep 1` → `wait_stable` | `ready` | `ready` | ✅ |
| 5 | wait_for_text | `echo "MARKER"` → `wait_for_text` | `ready` | `ready` | ✅ |
| 6 | pane_info | `pane_info`（空闲 shell） | `ready` | `ready` | ✅ |
| 7 | 密码提示 | `read -s -p "Password: "` | `password` | `password` | ✅ |
| 8 | vim 编辑器 | `vim /tmp/test.txt` | `editor` | `editor` | ✅ |
| 9 | less 分页器 | `echo ... \| less` | `pager` | `pager` | ✅ |
| 10 | Python REPL | `python3` | `repl` | `repl` | ✅ |
| 11 | htop TUI | `htop` | `running` | `running` | ✅ |

### 11.3 E2E 中发现并修复的问题

**问题**：vim 打开新文件时显示 `[New]` 而非 `[New File]`，且空文件有多行 `~` 标记，初版检测算法未覆盖。

**修复**：
1. 在 `editor_markers` 中添加 `"[New]"` 标记
2. 添加 `~` 行计数启发式：如果窗口中有 3+ 行仅为 `~`，判定为 vim

**验证**：修复后重新部署，vim 场景正确返回 `editor`。


