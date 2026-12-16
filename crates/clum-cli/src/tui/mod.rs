mod alt_guard;
mod kitty_filter;

use alt_guard::AltScreenGuard;
use kitty_filter::KittyEnableFilter;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clum_core::backoff::FullJitterBackoff;
use clum_core::quic::CcKind;
use clum_core::HostConfig;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::protocol::{
    read_attached_response, recv_json_frame, send_json_frame, write_attach_request, write_detach,
    write_resize,
};
use crate::term::connect_to_bridge_quic;

// 鼠标捕获关闭序列（SGR 1006）；进入会话前由 TERMINAL_BASELINE_RESET 统一复位，
// 退出时再显式关闭一次。
const MOUSE_OFF: &[u8] = b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1015l\x1b[?1006l";

/// 远端 TUI 程序（vim/htop，kitty 协商型）会把本地终端切进各种增强模式；
/// 其退出恢复序列（kitty disable 等）在流断/时序异常时可能丢失，导致
/// Ghostty 这类完整实现 kitty keyboard 协议的终端按键被永久编码为 CSI u
/// ——实测症状：字符能输入、回车（CSI 13 u）bash 收不到行终结符；
/// CLI 退出后本地 shell 同样假死。进入连接前与退出时强制拉回基线
/// （tmux/mosh 的 paranoid reset 同款做法）。
///   \x1b[<100u   kitty keyboard 栈整清（FlagStack 深度 8，pop ≥ 深度即整栈重置——
///               单层 pop 清不净嵌套 push，实测假死源之一）
///   \x1b[=0u     kitty flags 归零（SET 0 兜底）
///   \x1b[?2004l  bracketed paste off
///   MOUSE_OFF    鼠标捕获全关
///   \x1b[?1049l  离开 alternate screen（已不在时无副作用）
///   \x1b[?1004l  焦点事件 off
///   \x1b[?25h    光标显示
const TERMINAL_BASELINE_RESET: &[u8] =
    b"\x1b[<100u\x1b[=0u\x1b[?2004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1015l\x1b[?1006l\x1b[?1049l\x1b[?1004l\x1b[?25h";

fn write_mouse(seq: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut out = std::io::stdout();
    out.write_all(seq)?;
    out.flush()
}

fn write_terminal_baseline_reset() {
    let _ = write_mouse(TERMINAL_BASELINE_RESET);
}

// stdout 写节奏策略（raw 与 --mux 共用）：只改「一次 write 拿多少字节」，
// 字节内容与顺序不变。原先每 4KiB 一块各自 write+flush，终端 I/O 事件被打成
// 高频小包，解析线程反复抢锁饿死 renderer → surface 停止绘制（输入仍通）；
// 同类现象见 ghostty-org/ghostty#13257。
const STDOUT_COALESCE_MAX: usize = 64 * 1024;
const STDOUT_SPLIT_THRESHOLD: usize = 32 * 1024;
const STDOUT_SPLIT_CHUNK: usize = 16 * 1024;
const STDOUT_SPLIT_GAP: Duration = Duration::from_millis(1);

/// 分片区间；按序拼接后与输入逐字节相等，未超阈值时返回单个整片。
fn stdout_split_ranges(len: usize) -> Vec<std::ops::Range<usize>> {
    let step = if len > STDOUT_SPLIT_THRESHOLD {
        STDOUT_SPLIT_CHUNK
    } else {
        len
    };
    if step == 0 {
        return Vec::new();
    }
    (0..len)
        .step_by(step)
        .map(|s| s..(s + step).min(len))
        .collect()
}

/// 超大块分片写出（片间让出），普通输出一次写出。
async fn paced_stdout_write(data: &[u8]) -> std::io::Result<()> {
    let mut stdout = tokio::io::stdout();
    for (i, r) in stdout_split_ranges(data.len()).into_iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(STDOUT_SPLIT_GAP).await;
        }
        stdout.write_all(&data[r]).await?;
        stdout.flush().await?;
    }
    Ok(())
}

/// 输入流的转义序列扫描器：序列内部的字节不做本地控制键拦截。
///
/// 必须存在：stdin 上混有终端对远端 TUI 查询的应答（如 OSC 11 查背景色
/// `ESC ] 11 ; ? BEL`），应答字节流里可能包含与本地控制键相同的字节
/// （如 0x1c detach、watch 模式下的 0x03），逐字节匹配会误触发。
/// 状态必须跨 `read` 保持：一个序列可能被拆到两次读取里。
#[derive(Default)]
struct EscScanner {
    state: EscState,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum EscState {
    #[default]
    Ground,
    /// ESC 后等下一个字节定序列类型。
    Esc,
    /// CSI：`ESC [` 起，0x40..=0x7E 终结。
    Csi,
    /// OSC/DCS/SOS/PM/APC：`ESC ]`/`P`/`X`/`^`/`_` 起，BEL 或 ST(`ESC \`) 终结。
    Str,
    /// `Str` 中收到 ESC，可能是 ST 的前半。
    StrEsc,
}

impl EscScanner {
    /// 返回 true 表示该字节属于转义序列内部（禁止本地拦截）。
    fn feed(&mut self, b: u8) -> bool {
        use EscState::*;
        self.state = match self.state {
            Ground => {
                if b == 0x1b {
                    Esc
                } else {
                    return false;
                }
            }
            Esc => match b {
                b'[' => Csi,
                b']' | b'P' | b'X' | b'^' | b'_' => Str,
                // ESC 序列的中间字节（0x20..=0x2F），如 `ESC ( B`
                0x20..=0x2f => Esc,
                _ => Ground,
            },
            Csi => match b {
                0x40..=0x7e => Ground,
                _ => Csi,
            },
            Str => match b {
                0x07 => Ground,
                0x1b => StrEsc,
                _ => Str,
            },
            StrEsc => match b {
                b'\\' => Ground,
                0x07 => Ground,
                0x1b => StrEsc,
                _ => Str,
            },
        };
        true
    }
}

/// 启动时审计本地 tty 的 termios（模拟 iTerm2 的检测修复行为，比其更彻底：
/// 不提示、直接修）——上次异常退出若把 raw termios 遗留在内核 tty 上，
/// 本地 shell 会敲键无回显（假死的内核侧成因）。ECHO 被关是 raw 遗留的标志。
#[cfg(unix)]
fn audit_and_restore_termios() {
    use std::os::fd::AsRawFd as _;
    let stdin = std::io::stdin();
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(stdin.as_raw_fd(), &mut t) != 0 {
            return;
        }
        if t.c_lflag & libc::ECHO != 0 {
            return; // 非 raw 遗留，无需修复
        }
        t.c_lflag |= libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN;
        t.c_iflag |= libc::ICRNL | libc::IXON | libc::BRKINT;
        t.c_oflag |= libc::OPOST;
        libc::tcsetattr(stdin.as_raw_fd(), libc::TCSANOW, &t);
        let _ = libc::tcflush(stdin.as_raw_fd(), libc::TCIFLUSH);
        eprintln!("term: restored stale raw-mode termios left by a previous crash");
    }
}

/// Windows: raw mode 下启用 `ENABLE_VIRTUAL_TERMINAL_INPUT`，否则 ReadFile
/// 不会返回方向键/功能键（控制台直接丢弃），vim 等无法使用。
/// crossterm 的 raw mode 不设置该标志，需手动开启（zellij/psmux 同款做法）。
#[cfg(windows)]
fn enable_vt_input() -> std::io::Result<()> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_INPUT,
        STD_INPUT_HANDLE,
    };

    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_INPUT) == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

// ── PTY Mode (Main Screen — raw passthrough) ──

/// 断线重连的退避上限（与 forward 一致）。
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);

enum SessionOutcome {
    /// 用户主动退出（detach / EOF / Ctrl+C）。
    Exit,
    /// 连接丢失，可以重连。
    Lost(quinn::ConnectionError),
    /// 0x07 输入写入超时（背压冻结的客户端侧表现：bridge 不读、server 停读、
    /// 流控塞满）。等价 Lost——backoff 重连重建输入通道。
    InputStalled,
    /// 远端 rmux 子进程退出（用户在远端 Ctrl+B D 卸载、pane 进程结束等），
    /// 不应重连；退出码可能缺失（ctrl 流被干净关闭但没收到 0x83）。
    RemoteExited(Option<i32>),
}

/// 读取 attach 之后 ctrl 流（0x06）上的控制消息：bridge 只会在 rmux 子进程
/// 退出时发送 0x83 process_exited(exit_code)。EOF 或解析失败返回 None。
async fn read_ctrl_exit(ctrl_recv: &mut quinn::RecvStream) -> Option<i32> {
    let mut type_buf = [0u8; 1];
    ctrl_recv.read_exact(&mut type_buf).await.ok()?;
    if type_buf[0] != 0x83 {
        return None;
    }
    let mut len_buf = [0u8; 2];
    ctrl_recv.read_exact(&mut len_buf).await.ok()?;
    let mut code_buf = [0u8; 4];
    ctrl_recv.read_exact(&mut code_buf).await.ok()?;
    Some(i32::from_le_bytes(code_buf))
}

#[allow(clippy::too_many_arguments)]
pub async fn run_connect(
    config: Option<&HostConfig>,
    ca_cert_path: Option<&str>,
    session_name: &str,
    pane_id: &str,
    watch: bool,
    mux: bool,
    server: Option<(String, String)>,
    api_key: Option<&str>,
    cc: CcKind,
) -> Result<()> {
    // 进程入口级终端守卫（模拟 iTerm2 的检测修复，见函数注释）
    #[cfg(unix)]
    audit_and_restore_termios();

    // panic 兜底：任何崩溃路径也必须恢复终端（raw mode + ANSI 模式），
    // 否则崩溃一次本地 shell 就假死一次
    {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            #[cfg(unix)]
            {
                use crossterm::terminal::disable_raw_mode;
                // ANSI 模式层（kitty 栈/鼠标/备用屏）的深复位
                write_terminal_baseline_reset();
                let _ = disable_raw_mode();
            }
            #[cfg(not(unix))]
            {
                write_terminal_baseline_reset();
                let _ = crossterm::terminal::disable_raw_mode();
            }
            default_hook(info);
        }));
    }

    let mut backoff = FullJitterBackoff::new(Duration::from_secs(1), MAX_RECONNECT_BACKOFF);
    let mut first_attempt = true;
    loop {
        let outcome = run_session(
            config,
            ca_cert_path,
            session_name,
            pane_id,
            watch,
            mux,
            &server,
            api_key,
            cc,
        )
        .await;

        match outcome {
            Ok(SessionOutcome::Exit) => return Ok(()),
            Ok(SessionOutcome::RemoteExited(code)) => {
                match code {
                    Some(c) => println!("term: detached (exit code {c})"),
                    None => println!("term: detached"),
                }
                return Ok(());
            }
            Ok(SessionOutcome::Lost(reason)) => {
                println!("\nterm: connection lost ({reason})");
                backoff.reset();
            }
            Ok(SessionOutcome::InputStalled) => {
                println!("\nterm: input channel stalled (daemon/relay backpressure), reconnecting");
                backoff.reset();
            }
            Err(e) => {
                // raw 模式被 bridge/daemon 拒（daemon 缺 capability）：重试无意义，
                // 直接终止并引导 --mux 回退
                let msg = e.to_string();
                if msg.contains("raw pane mode requires") || msg.contains("sdk.pane.raw_recovery") {
                    return Err(e.context(
                        "term: raw pane mode unavailable on this host — retry with --mux \
                         or upgrade the remote rmux daemon",
                    ));
                }
                if first_attempt {
                    return Err(e);
                }
                eprintln!("term: reconnect failed: {e:#}");
            }
        }

        let delay = backoff.next_delay();
        println!(
            "term: reconnecting in {:.1}s... (Ctrl+C to abort)",
            delay.as_secs_f64()
        );
        tokio::time::sleep(delay).await;
        first_attempt = false;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    config: Option<&HostConfig>,
    ca_cert_path: Option<&str>,
    session_name: &str,
    pane_id: &str,
    watch: bool,
    mux: bool,
    server: &Option<(String, String)>,
    api_key: Option<&str>,
    cc: CcKind,
) -> Result<SessionOutcome> {
    // raw（默认）透传 pane 字节流；--mux 走 legacy `rmux attach-session` UI
    let attach_mode = if mux {
        crate::protocol::ATTACH_MODE_MUX
    } else {
        crate::protocol::ATTACH_MODE_RAW
    };

    let conn = if let Some((server_addr, host)) = server {
        crate::term::connect_via_server(server_addr, ca_cert_path, host, api_key, "term", cc)
            .await?
    } else {
        let config = config.context("either config or server must be provided")?;
        let addr = config
            .bridge_addr
            .as_deref()
            .context("bridge_addr not configured")?;
        let token = config
            .bridge_token
            .as_deref()
            .context("bridge_token not configured")?;
        connect_to_bridge_quic(addr, token, ca_cert_path, cc).await?
    };

    // JSON channel
    let (mut json_send_raw, json_recv_raw) = conn.open_bi().await?;
    json_send_raw.write_all(&[0x01]).await?;
    let json_send = Arc::new(Mutex::new(json_send_raw));
    let json_recv = Arc::new(Mutex::new(json_recv_raw));

    // PTY attach (ctrl stream)
    // client_id 用于在 bridge 侧（enrolled 模式共享 connection）隔离不同客户端的
    // interactive 状态，避免跨 session/跨客户端的 session_state 串扰。
    let client_id = conn.stable_id().to_string();
    let (cols, rows) = crossterm::terminal::size()?;
    // attach 请求与响应必须在同一个 bi-stream 上（write_attach_request 的 0x01
    // 头与 read_attached_response 的 0x81/0x82 响应成对）
    let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await?;
    ctrl_send.write_all(&[0x06]).await?;
    write_attach_request(
        &mut ctrl_send,
        &client_id,
        session_name,
        pane_id,
        cols,
        rows,
        attach_mode,
    )
    .await?;
    // session 不存在时自动创建后重试一次 attach（attach 错误通过 0x82 返回）
    let scrollback = match read_attached_response(&mut ctrl_recv).await {
        Ok(s) => s,
        Err(e) if e.to_string().contains("session not found") => {
            // 用 JSON channel 创建同名 session（与 MCP session_create 一致）
            send_json_frame(
                &mut *json_send.lock().await,
                &serde_json::json!({ "type": "new_session", "name": session_name, "detached": true }),
            )
            .await?;
            let _resp = recv_json_frame(&mut *json_recv.lock().await).await?;
            let (s, r) = conn.open_bi().await?;
            ctrl_send = s;
            ctrl_recv = r;
            ctrl_send.write_all(&[0x06]).await?;
            write_attach_request(
                &mut ctrl_send,
                &client_id,
                session_name,
                pane_id,
                cols,
                rows,
                attach_mode,
            )
            .await?;
            read_attached_response(&mut ctrl_recv).await?
        }
        Err(e) => return Err(e),
    };
    let ctrl_send = Arc::new(Mutex::new(ctrl_send));

    // 恢复当前屏幕内容（首次进入与断线重连都适用）
    if !scrollback.is_empty() {
        paced_stdout_write(&scrollback).await?;
    }

    // 拉回终端基线（kitty keyboard / 括号粘贴 / 鼠标 / 备用屏等）——
    // 防上一连接里远端 TUI 程序残留的增强模式污染本次输入编码
    write_terminal_baseline_reset();

    enable_raw_mode()?;
    #[cfg(windows)]
    enable_vt_input()?;

    // PTY data stream（0x07 + client_id 前缀，bridge 据此匹配自己的 interactive 状态）
    let (mut pty_send_raw, mut pty_recv_raw) = conn.open_bi().await?;
    pty_send_raw.write_all(&[0x07]).await?;
    pty_send_raw.write_all(&[client_id.len() as u8]).await?;
    pty_send_raw.write_all(client_id.as_bytes()).await?;
    let pty_send = Arc::new(Mutex::new(pty_send_raw));

    // ─── stdout 泵解耦 ───
    // reader 只读+分发，独立 writer 负责写出（含合并/分片，见上）；通道满时
    // reader 阻塞在 send 上，把反压传回网络与远端——与 ssh 行为一致，不丢
    // 字节、不主动断连。
    const STDOUT_CHANNEL_CAP: usize = 64; // 64 × 4KiB ≈ 256KiB 挂载上限

    let (vis_tx, mut vis_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(STDOUT_CHANNEL_CAP);

    // 独立 stdout writer（kitty filter 视觉路径在此，默认关闭）
    let stdout_writer = {
        let mut kitty_filter = KittyEnableFilter::new(KittyEnableFilter::opt_in_requested());
        let mut alt_guard = AltScreenGuard::new(attach_mode == crate::protocol::ATTACH_MODE_RAW);
        tokio::spawn(async move {
            let mut acc: Vec<u8> = Vec::with_capacity(STDOUT_COALESCE_MAX);
            let mut filtered: Vec<u8> = Vec::with_capacity(8 * 1024);
            let mut guarded: Vec<u8> = Vec::with_capacity(8 * 1024);
            loop {
                let Some(first) = vis_rx.recv().await else {
                    break;
                };
                acc.clear();
                filtered.clear();
                guarded.clear();
                kitty_filter.feed(&first, &mut filtered);
                alt_guard.feed(&filtered, &mut guarded);
                acc.extend_from_slice(&guarded);
                while acc.len() < STDOUT_COALESCE_MAX {
                    let Ok(chunk) = vis_rx.try_recv() else {
                        break;
                    };
                    filtered.clear();
                    guarded.clear();
                    kitty_filter.feed(&chunk, &mut filtered);
                    alt_guard.feed(&filtered, &mut guarded);
                    acc.extend_from_slice(&guarded);
                }
                if acc.is_empty() {
                    continue;
                }
                if paced_stdout_write(&acc).await.is_err() {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
    };

    // PTY reader：读远端输出 → 视觉块分发
    let pty_reader = {
        let vis_tx_reader = vis_tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(Some(n)) = pty_recv_raw.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if vis_tx_reader.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
    };

    // PTY 模式：原始字节透传。
    // 不用 crossterm 解析 stdin——"解析成事件再重新编码"会吞掉远端等待的终端
    // 应答序列（如 \x1b[?997;2n），且 crossterm 解析器遇到 Ghostty 特有
    // 序列会停摆。这里直接转发原始字节，只拦截本地控制键；resize 走 SIGWINCH。
    #[cfg(unix)]
    let mut sigwinch =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let mut stdin = tokio::io::stdin();
    let mut inbuf = [0u8; 1024];
    let mut esc = EscScanner::default();

    enum Input {
        Bytes(usize),
        Resize,
        Eof,
        ConnLost(quinn::ConnectionError),
        CtrlEnded(Option<i32>),
        /// 轮询 tick 未检测到尺寸变化时忽略（Windows 专用）。
        #[cfg_attr(unix, allow(dead_code))]
        Noop,
    }

    let outcome = loop {
        let input = {
            #[cfg(unix)]
            {
                tokio::select! {
                    r = stdin.read(&mut inbuf) => match r {
                        Ok(0) => Input::Eof,
                        Ok(n) => Input::Bytes(n),
                        Err(_) => Input::Eof,
                    },
                    _ = sigwinch.recv() => Input::Resize,
                    reason = conn.closed() => Input::ConnLost(reason),
                    code = read_ctrl_exit(&mut ctrl_recv) => Input::CtrlEnded(code),
                }
            }
            #[cfg(not(unix))]
            {
                // Windows 无 SIGWINCH，且 crossterm event 系统与 raw stdin read
                // 竞争同一 console input buffer 不能共存，故轮询屏幕缓冲尺寸
                // （zellij AsyncSignalListener 同款做法）。
                let mut last_size = crossterm::terminal::size().ok();
                let mut resize_tick = tokio::time::interval(Duration::from_millis(100));
                resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tokio::select! {
                    r = stdin.read(&mut inbuf) => match r {
                        Ok(0) => Input::Eof,
                        Ok(n) => Input::Bytes(n),
                        Err(_) => Input::Eof,
                    },
                    reason = conn.closed() => Input::ConnLost(reason),
                    code = read_ctrl_exit(&mut ctrl_recv) => Input::CtrlEnded(code),
                    _ = resize_tick.tick() => {
                        let size = crossterm::terminal::size().ok();
                        let changed = size != last_size;
                        last_size = size;
                        if changed {
                            Input::Resize
                        } else {
                            Input::Noop
                        }
                    }
                }
            }
        };

        match input {
            Input::Eof => break SessionOutcome::Exit,
            Input::ConnLost(reason) => break SessionOutcome::Lost(reason),
            Input::CtrlEnded(code) => {
                if code.is_some() {
                    break SessionOutcome::RemoteExited(code);
                }
                // ctrl 流结束但没有退出消息：连接已死按断线处理，否则算远端正常退出
                if let Some(reason) = conn.close_reason() {
                    break SessionOutcome::Lost(reason);
                }
                break SessionOutcome::RemoteExited(None);
            }
            Input::Noop => {}
            Input::Resize => {
                if let Ok((cols, rows)) = crossterm::terminal::size() {
                    let mut cs = ctrl_send.lock().await;
                    write_resize(&mut cs, cols, rows).await.ok();
                }
            }
            Input::Bytes(n) => {
                // 拦截本地控制字节，其余原样转发给远端 PTY。
                let mut forward: Vec<u8> = Vec::with_capacity(n);
                let mut detach = false;
                for &b in &inbuf[..n] {
                    // 序列内字节（如终端对 OSC 查询的应答）不是本地按键，整体透传。
                    if esc.feed(b) {
                        forward.push(b);
                        continue;
                    }
                    match b {
                        0x1c => {
                            // Ctrl+\ → detach
                            detach = true;
                        }
                        0x03 => {
                            // Ctrl+C → detach in watch mode, forward otherwise
                            if watch {
                                detach = true;
                            } else {
                                forward.push(b);
                            }
                        }
                        _ => {
                            if !watch {
                                forward.push(b);
                            }
                        }
                    }
                }
                if !forward.is_empty() {
                    let mut s = pty_send.lock().await;
                    match tokio::time::timeout(Duration::from_secs(3), s.write_all(&forward)).await
                    {
                        Ok(Ok(())) => {}
                        // 写失败几乎必然是连接已死：拿到关闭原因再退出
                        Ok(Err(_)) => break SessionOutcome::Lost(conn.closed().await),
                        // 3 秒写不进去 = 下游（bridge/server 背压）不再消费——
                        // 主循环此刻已冻结，必须逃生重连
                        Err(_elapsed) => break SessionOutcome::InputStalled,
                    }
                }
                if detach {
                    break SessionOutcome::Exit;
                }
            }
        }
    };

    // Cleanup：MOUSE_OFF 之后拉全量基线（kitty/括号粘贴/备用屏等），
    // 否则远端程序残留的终端状态会把本地 shell 一并假死
    let _ = write_mouse(MOUSE_OFF);
    write_terminal_baseline_reset();
    disable_raw_mode()?;
    pty_reader.abort();
    stdout_writer.abort();
    if matches!(outcome, SessionOutcome::Exit) {
        write_detach(&mut *ctrl_send.lock().await).await.ok();
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reassemble(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for r in stdout_split_ranges(data.len()) {
            out.extend_from_slice(&data[r]);
        }
        out
    }

    #[test]
    fn esc_scanner_ignores_detach_inside_osc_response() {
        let mut s = EscScanner::default();
        for &b in b"\x1b]11;rgb:1e1e/1e1e/1e1e\x1c" {
            assert!(s.feed(b), "OSC 应答内字节不得被拦截: {b:#04x}");
        }
    }

    #[test]
    fn esc_scanner_still_catches_bare_detach() {
        let mut s = EscScanner::default();
        assert!(!s.feed(0x1c));
    }

    #[test]
    fn esc_scanner_keeps_state_across_reads() {
        let mut s = EscScanner::default();
        for &b in b"\x1b]11;?" {
            assert!(s.feed(b));
        }
        assert!(s.feed(0x07), "跨 read 的 OSC 终结 BEL 不得被拦截");
        assert!(!s.feed(0x1c), "序列结束后应回到 Ground");
    }

    #[test]
    fn esc_scanner_skips_csi_sequence() {
        let mut s = EscScanner::default();
        for &b in b"\x1b[?997;1n" {
            assert!(s.feed(b));
        }
        assert!(!s.feed(b'a'));
    }

    #[test]
    fn esc_scanner_handles_st_terminated_string() {
        let mut s = EscScanner::default();
        for &b in b"\x1b]0;title\x1b\\" {
            assert!(s.feed(b));
        }
        assert!(!s.feed(0x1c));
    }

    #[test]
    fn esc_scanner_only_blocks_local_control_outside_sequences() {
        let mut s = EscScanner::default();
        let mut blocked = 0;
        for &b in b"ls\x1b]10;rgb:ffff/ffff/ffff\x07\x1cls" {
            if !s.feed(b) && b == 0x1c {
                blocked += 1;
            }
        }
        assert_eq!(blocked, 1, "只应拦截序列外的那个 0x1c");
    }

    #[test]
    fn split_preserves_byte_stream() {
        for len in [
            0usize,
            1,
            4096,
            STDOUT_SPLIT_THRESHOLD - 1,
            STDOUT_SPLIT_THRESHOLD,
            STDOUT_SPLIT_THRESHOLD + 1,
            STDOUT_SPLIT_THRESHOLD * 3 + 7,
            300 * 1024,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(reassemble(&data), data, "len={len}");
        }
    }

    #[test]
    fn normal_output_is_written_in_one_piece() {
        assert!(stdout_split_ranges(0).is_empty());
        let one = stdout_split_ranges(1);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0], 0..1);
        let full = stdout_split_ranges(STDOUT_SPLIT_THRESHOLD);
        assert_eq!(full.len(), 1);
        assert_eq!(full[0], 0..STDOUT_SPLIT_THRESHOLD);
    }

    #[test]
    fn oversized_block_is_split_and_bounded() {
        let ranges = stdout_split_ranges(200 * 1024);
        assert!(ranges.len() > 1);
        assert!(ranges.iter().all(|r| r.len() <= STDOUT_SPLIT_CHUNK));
        assert_eq!(ranges.last().unwrap().end, 200 * 1024);
    }
}
