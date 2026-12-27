use rmux_sdk::{ForegroundSource, ForegroundState, Pane, PaneSnapshot};
use serde::Serialize;

/// 终端当前状态分类
#[derive(Debug, Clone, PartialEq, Serialize)]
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

/// 检测终端当前状态
///
/// 基于终端可见文本和光标位置，使用启发式规则判断终端状态。
/// 检测基于原始 `visible_text()` 输出，在 `clean_text()` 去除 ANSI 码和空行之前运行。
pub fn detect_terminal_state(text: &str, cursor_col: u16, cursor_visible: bool) -> TerminalState {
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
    // 必须先于「光标不可见」分支：隐藏光标的密码提示（如程序先打
    // `\x1b[?25l` 再 read -s）若落到 Running，审计脱敏只认 password，
    // 凭据会明文写入不可撤销的哈希链。与 v2 把密码提到 cursor_col=0
    // 之前是同一原则——这里补全 cursor_visible 的另一半。
    let password_keywords = [
        "password:",
        "Password:",
        "PASSWORD:",
        "[sudo]",
        "passphrase",
        "Passphrase",
        "Enter PIN:",
        "token:",
        "Token:",
    ];
    for kw in &password_keywords {
        if tail.contains(kw) {
            return TerminalState::Password;
        }
    }

    // ── 规则 2：确认提示（高优先级，安全相关） ──
    let confirm_patterns = [
        "[y/n]",
        "[Y/n]",
        "[y/N]",
        "(y/n)",
        "Are you sure",
        "Continue?",
        "Proceed?",
        "Do you want to",
        "Overwrite?",
        "yes/no",
        "Yes/No",
    ];
    for pat in &confirm_patterns {
        if tail.contains(pat) {
            return TerminalState::Confirm;
        }
    }

    // ── 规则 0：光标不可见 → 先检查编辑器/分页器，否则 Running ──
    if !cursor_visible {
        if window_text.contains("-- INSERT --")
            || window_text.contains("-- VISUAL --")
            || window_text.contains("-- NORMAL --")
            || window_text.contains("-- REPLACE --")
        {
            return TerminalState::Editor;
        }
        if window_text.contains("(END)") || window_text.contains("(end)") || tail.starts_with(':') {
            return TerminalState::Pager;
        }
        return TerminalState::Running;
    }

    // ── 规则 3：编辑器 ──
    // 标记只在 12 行窗口内匹配（编辑器标记本就在屏幕底部）：全屏匹配会把
    // 命令输出里恰好含 "-- INSERT --"/"[New]" 等字样的行误判成编辑器。
    let editor_markers = [
        "-- INSERT --",
        "-- VISUAL --",
        "-- NORMAL --",
        "-- REPLACE --",
        "-- COMMAND --",
        "[New File]",
        "[New DIRECTORY]",
        "[New]", // vim 新文件指示器
        "GNU nano",
        "Pico editor",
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
    if tail.starts_with(':')
        || tail.contains("(END)")
        || tail.contains("(end)")
        || (window_text.contains("Manual page") && tail.contains("(press h for help)"))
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
    // bash 的 PS2 与 heredoc 续行都是单独一行的 "> "。若判 Ready，exec 会把
    // 命令注入成 heredoc 数据（实测写入文件而非执行）。带前缀的 "xxx>"
    // （user@host>、mysql> 等）不在此列，仍走规则 5/6。判 Unknown 是安全方向。
    if tail == ">" {
        return TerminalState::Unknown;
    }

    // ── 规则 6：Shell 提示符 + cursor 二次验证 ──
    // 传统 bash/sh/zsh 提示符以 $ # > % 结尾；主题化 zsh（agnoster/p10k）以 ➜ ❯ 开头
    let shell_prompt = tail.ends_with('$')
        || tail.ends_with('#')
        || tail.ends_with('>')
        || tail.ends_with('%')
        || tail.starts_with('➜')
        || tail.starts_with('❯');
    if shell_prompt {
        // 排除进度条
        if tail.contains('[') && tail.contains(']') {
            return TerminalState::Running;
        }
        // 排除长行命令输出
        if tail.len() > 80 && !tail.contains('@') && !tail.contains(":~") {
            return TerminalState::Running;
        }
        // cursor 二次验证：光标在 col 0 = shell 还在处理
        if cursor_col == 0 {
            return TerminalState::Running;
        }
        return TerminalState::Ready;
    }

    TerminalState::Unknown
}

const EDITOR_PROCESSES: &[&str] = &[
    "vim", "vi", "nvim", "neovim", "nano", "pico", "emacs", "micro", "hx", "helix", "ed", "joe",
    "mcedit",
];
const PAGER_PROCESSES: &[&str] = &["less", "more", "most", "man", "pg"];
const REPL_PROCESSES: &[&str] = &[
    "python",
    "python2",
    "python3",
    "ipython",
    "node",
    "nodejs",
    "irb",
    "pry",
    "mysql",
    "psql",
    "sqlite3",
    "redis-cli",
    "lua",
    "ruby",
    "perl",
    "php",
    "ghci",
];
const SHELL_PROCESSES: &[&str] = &[
    "bash", "sh", "zsh", "fish", "dash", "ksh", "mksh", "tcsh", "csh", "ash", "busybox", "tmux",
    "screen", "login",
];

fn normalized_process_name(raw: &str) -> String {
    let base = raw
        .rsplit('/')
        .next()
        .unwrap_or(raw)
        .trim_start_matches('-')
        .to_ascii_lowercase();
    base.split('.').next().unwrap_or(&base).to_owned()
}

/// 将 best-effort 前台进程信息合并到启发式结果中。
///
/// 仅 `sources.command == Process` 可作为前台进程依据；shell 前景、未知来源、
/// 无命令信息都保留启发式结果。`Password`/`Confirm` 的安全判定优先级最高。
pub fn merge_terminal_state_with_foreground(
    base: TerminalState,
    foreground: Option<&ForegroundState>,
) -> TerminalState {
    if matches!(base, TerminalState::Password | TerminalState::Confirm) {
        return base;
    }
    let Some(fg) = foreground else {
        return base;
    };
    if fg.sources.command != Some(ForegroundSource::Process) {
        return base;
    }
    let names: Vec<String> = [fg.command.as_deref(), fg.exe.as_deref()]
        .into_iter()
        .flatten()
        .map(normalized_process_name)
        .collect();
    if names.is_empty() {
        return base;
    }
    let is_any = |set: &[&str]| names.iter().any(|name| set.contains(&name.as_str()));
    if is_any(EDITOR_PROCESSES) {
        TerminalState::Editor
    } else if is_any(PAGER_PROCESSES) {
        TerminalState::Pager
    } else if is_any(REPL_PROCESSES) {
        TerminalState::Repl
    } else if is_any(SHELL_PROCESSES) {
        base
    } else {
        TerminalState::Running
    }
}

/// 在启发式检测基础上按需查询 daemon 前台进程并合并结果。
///
/// 密码/确认提示不查询前台进程，保证审计脱敏优先级不变；查询失败或无
/// 可靠前台来源时回退启发式结果。
pub async fn detect_terminal_state_with_foreground(
    pane: &Pane,
    snapshot: &PaneSnapshot,
) -> TerminalState {
    let raw_text = snapshot.visible_text();
    let base = detect_terminal_state(&raw_text, snapshot.cursor.col, snapshot.cursor.visible);
    if matches!(base, TerminalState::Password | TerminalState::Confirm) {
        return base;
    }
    match pane.foreground_state().await {
        Ok(foreground) => merge_terminal_state_with_foreground(base, foreground.as_ref()),
        Err(_) => base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Ready ──
    #[test]
    fn test_bash_prompt() {
        assert_eq!(
            detect_terminal_state("user@host:~$ ", 14, true),
            TerminalState::Ready
        );
    }

    #[test]
    fn test_root_prompt() {
        assert_eq!(
            detect_terminal_state("root@server:/etc# ", 18, true),
            TerminalState::Ready
        );
    }

    // ── Running ──
    #[test]
    fn test_cursor_col_zero_with_prompt() {
        // shell 提示符匹配成功 + cursor col=0 → Running（二次验证）
        assert_eq!(
            detect_terminal_state("user@host:~$", 0, true),
            TerminalState::Running
        );
    }

    #[test]
    fn test_cursor_col_zero_without_prompt() {
        // cursor col=0 但 tail 不以 $/#/>/% 结尾 → Unknown
        assert_eq!(
            detect_terminal_state("some output line\nanother line", 0, true),
            TerminalState::Unknown
        );
    }

    #[test]
    fn test_progress_bar_not_ready() {
        assert_eq!(
            detect_terminal_state("[==================>     ] 75%", 30, true),
            TerminalState::Running
        );
    }

    // ── Password ──
    #[test]
    fn test_sudo_password() {
        assert_eq!(
            detect_terminal_state("[sudo] password for user: ", 26, true),
            TerminalState::Password
        );
    }

    #[test]
    fn test_ssh_password() {
        assert_eq!(
            detect_terminal_state("user@host's password: ", 22, true),
            TerminalState::Password
        );
    }

    #[test]
    fn test_sudo_password_cursor_col_zero() {
        // P0 反例：sudo 密码提示光标在行首，必须判为 Password 而非 Running
        assert_eq!(
            detect_terminal_state("[sudo] password for user: ", 0, true),
            TerminalState::Password
        );
    }

    #[test]
    fn test_polkit_auth() {
        assert_eq!(
            detect_terminal_state("polkit-agent-helper-1: password: ", 33, true),
            TerminalState::Password
        );
    }

    // ── Confirm ──
    #[test]
    fn test_apt_confirm() {
        assert_eq!(
            detect_terminal_state("Do you want to continue? [Y/n] ", 31, true),
            TerminalState::Confirm
        );
    }

    #[test]
    fn test_ssh_confirm_cursor_col_zero() {
        // P0 反例：SSH fingerprint 确认光标在行首
        assert_eq!(
            detect_terminal_state(
                "Are you sure you want to continue connecting (yes/no)? ",
                0,
                true
            ),
            TerminalState::Confirm
        );
    }

    // ── Editor ──
    #[test]
    fn test_vim_insert_mode() {
        let text = "line 1\nline 2\n~\n-- INSERT --                                        2,1";
        assert_eq!(detect_terminal_state(text, 5, false), TerminalState::Editor);
    }

    #[test]
    fn test_git_commit_opens_vim() {
        let text = "\n# Please enter the commit message\n~\n-- INSERT --                                        1,1";
        assert_eq!(detect_terminal_state(text, 1, false), TerminalState::Editor);
    }

    #[test]
    fn test_vim_new_file() {
        let text = "~\n~\n~\n~\n\"/tmp/test.txt\" [New]                                                                                                                    0,0-1         All";
        assert_eq!(detect_terminal_state(text, 0, true), TerminalState::Editor);
    }

    #[test]
    fn test_vim_tilde_lines() {
        let text = "some code here\n~\n~\n~\n\"file.py\"                                                                                                                       1,1           All";
        assert_eq!(detect_terminal_state(text, 0, true), TerminalState::Editor);
    }

    // ── Pager ──
    #[test]
    fn test_less_end() {
        assert_eq!(
            detect_terminal_state("some content\n(END)", 5, false),
            TerminalState::Pager
        );
    }

    // ── REPL ──
    #[test]
    fn test_python_repl() {
        assert_eq!(
            detect_terminal_state("Python 3.12.0\n>>> ", 4, true),
            TerminalState::Repl
        );
    }

    // ── Unknown ──
    #[test]
    fn test_empty() {
        assert_eq!(detect_terminal_state("", 0, true), TerminalState::Unknown);
    }

    #[test]
    fn test_cursor_invisible_no_marker() {
        assert_eq!(
            detect_terminal_state("some random output", 5, false),
            TerminalState::Running
        );
    }

    #[test]
    fn test_zsh_prompt() {
        // 主题化 zsh（agnoster 等）以 ➜ 开头，不以 $ # > % 结尾 —— 也应识别为 Ready
        assert_eq!(
            detect_terminal_state("➜  ~ git:(main)", 17, true),
            TerminalState::Ready
        );
    }

    #[test]
    fn test_zsh_powerlevel10k_prompt() {
        // powerlevel10k 单行 prompt 以 ❯ 开头
        assert_eq!(
            detect_terminal_state("❯ ~/code/clum", 14, true),
            TerminalState::Ready
        );
    }

    #[test]
    fn test_zsh_theme_marker_midline_is_not_prompt() {
        // ➜ 出现在行中部（命令输出内容）不应误判为提示符
        assert_eq!(
            detect_terminal_state("result ➜ 42", 12, true),
            TerminalState::Unknown
        );
    }

    #[test]
    fn test_zsh_theme_prompt_running_when_cursor_col_zero() {
        // cursor 二次验证对主题化 zsh 同样生效
        assert_eq!(
            detect_terminal_state("➜ ~ git:(main)", 0, true),
            TerminalState::Running
        );
    }

    // ── 隐藏光标的密码/确认提示（规则顺序修复） ──
    #[test]
    fn test_password_with_hidden_cursor() {
        // 程序先打 \x1b[?25l 再 read -s：光标不可见，但仍是密码提示。
        // 若判 Running，审计脱敏失效，凭据明文入哈希链。
        assert_eq!(
            detect_terminal_state("[sudo] password for user: ", 0, false),
            TerminalState::Password
        );
        assert_eq!(
            detect_terminal_state("Password: ", 10, false),
            TerminalState::Password
        );
        assert_eq!(
            detect_terminal_state("Enter passphrase: ", 0, false),
            TerminalState::Password
        );
    }

    #[test]
    fn test_confirm_with_hidden_cursor() {
        assert_eq!(
            detect_terminal_state(
                "Are you sure you want to continue connecting (yes/no)? ",
                0,
                false
            ),
            TerminalState::Confirm
        );
    }

    #[test]
    fn test_hidden_cursor_without_prompt_is_still_running() {
        // 无密码/确认关键词时，光标不可见仍判 Running（原语义不变）
        assert_eq!(
            detect_terminal_state("some random output", 5, false),
            TerminalState::Running
        );
    }

    // ── 裸 ">" 续行提示符（PS2 / heredoc） ──
    #[test]
    fn test_bare_gt_is_continuation_not_ready() {
        // bash PS2 与 heredoc 续行都是单独一行 "> "。判 Ready 会把 exec
        // 的命令注入成 heredoc 数据（实测写入文件而非执行）。
        assert_eq!(detect_terminal_state("> ", 2, true), TerminalState::Unknown);
        assert_eq!(detect_terminal_state(">", 1, true), TerminalState::Unknown);
        assert_eq!(
            detect_terminal_state("cat <<EOF\n> hello\n> ", 2, true),
            TerminalState::Unknown
        );
    }

    #[test]
    fn test_prefixed_gt_prompt_still_works() {
        // 带前缀的 ">" 提示符（自定义 PS1、REPL）不受裸 ">" 规则影响
        assert_eq!(
            detect_terminal_state("user@host> ", 10, true),
            TerminalState::Ready
        );
        assert_eq!(
            detect_terminal_state("mysql> ", 7, true),
            TerminalState::Repl
        );
    }

    // ── 编辑器标记只在窗口内匹配 ──
    #[test]
    fn test_editor_marker_in_output_above_window_is_not_editor() {
        // 命令输出含 "-- INSERT --" 字样但已在 12 行窗口之外：
        // 全屏匹配会误判 Editor，窗口匹配正确判 Ready。
        let mut lines: Vec<String> = vec!["-- INSERT --".to_string()];
        for i in 0..15 {
            lines.push(format!("output line {i}"));
        }
        lines.push("user@host:~$ ".to_string());
        assert_eq!(
            detect_terminal_state(&lines.join("\n"), 14, true),
            TerminalState::Ready
        );
    }

    #[test]
    fn test_editor_marker_within_window_still_detected() {
        // 标记在窗口内（编辑器状态行本就在屏幕底部）仍识别
        let text = "code line\n-- INSERT --                                        2,1";
        assert_eq!(detect_terminal_state(text, 5, true), TerminalState::Editor);
    }

    #[test]
    fn test_htop_tui() {
        let text = "  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM\n    1 root      20   0  168576  13248   8576 S   0.0   0.2";
        assert_eq!(
            detect_terminal_state(text, 0, false),
            TerminalState::Running
        );
    }

    #[test]
    fn test_command_output_with_dollar() {
        let text = "total $100\nprice is $50";
        // 最后一行 "price is $50" 不以 $ 结尾（以 "0" 结尾），所以是 Unknown
        assert_eq!(
            detect_terminal_state(text, 12, true),
            TerminalState::Unknown
        );
    }

    fn foreground(
        source: ForegroundSource,
        command: Option<&str>,
        exe: Option<&str>,
    ) -> ForegroundState {
        ForegroundState {
            pid: Some(42),
            command: command.map(str::to_owned),
            cwd: None,
            exe: exe.map(str::to_owned),
            sources: rmux_sdk::ForegroundSources {
                command: Some(source),
                ..Default::default()
            },
        }
    }

    #[test]
    fn test_foreground_editor_overrides_ready() {
        let fg = foreground(ForegroundSource::Process, Some("vim"), Some("/usr/bin/vim"));
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Ready, Some(&fg)),
            TerminalState::Editor
        );
    }

    #[test]
    fn test_foreground_pager_and_repl() {
        let pager = foreground(ForegroundSource::Process, Some("less"), None);
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Ready, Some(&pager)),
            TerminalState::Pager
        );
        let repl = foreground(ForegroundSource::Process, Some("python3.12"), None);
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Unknown, Some(&repl)),
            TerminalState::Repl
        );
    }

    #[test]
    fn test_foreground_non_shell_is_running_and_shell_keeps_base() {
        let ssh = foreground(ForegroundSource::Process, Some("ssh"), None);
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Ready, Some(&ssh)),
            TerminalState::Running
        );
        let shell = foreground(ForegroundSource::Process, Some("bash"), None);
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Ready, Some(&shell)),
            TerminalState::Ready
        );
    }

    #[test]
    fn test_foreground_root_process_and_password_are_not_overridden() {
        let root = foreground(
            ForegroundSource::RootProcess,
            Some("vim"),
            Some("/usr/bin/vim"),
        );
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Ready, Some(&root)),
            TerminalState::Ready
        );
        let fg = foreground(ForegroundSource::Process, Some("vim"), None);
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Password, Some(&fg)),
            TerminalState::Password
        );
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Confirm, Some(&fg)),
            TerminalState::Confirm
        );
    }

    #[test]
    fn test_foreground_uses_exe_basename() {
        let fg = foreground(ForegroundSource::Process, None, Some("/usr/bin/nvim"));
        assert_eq!(
            merge_terminal_state_with_foreground(TerminalState::Unknown, Some(&fg)),
            TerminalState::Editor
        );
    }
}
