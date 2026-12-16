use super::ProtocolProxy;
use crate::terminal_state::detect_terminal_state_with_foreground;
use anyhow::Result;
use regex::Regex;
use rmux_sdk::{
    capture::{CapturedRegion, Rect},
    events::recovery::PaneRecoveryEvent,
    PaneCloseOutcome, PaneProcessState, SessionName, SplitDirection, TerminalSizeSpec,
};
use serde_json::json;
use std::path::PathBuf;
use std::sync::LazyLock;
use tokio::sync::mpsc;

static STREAM_ANSI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1B(?:\[[0-?]*[ -/]*[@-~]|\](?:[^\x07\x1B]|\x1B\\)*(?:\x07|\x1B\\)|[@-Z\\-_])")
        .expect("invalid stream ANSI regex")
});

/// 将任意字节流增量解码为 UTF-8：保留跨 chunk 的未完成多字节序列，
/// 对确认非法的字节使用 U+FFFD（保持 from_utf8_lossy 语义）。
struct StreamUtf8Decoder {
    pending: Vec<u8>,
}

impl StreamUtf8Decoder {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.pending.clear();
    }

    fn push(&mut self, chunk: &[u8]) -> String {
        self.pending.extend_from_slice(chunk);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(s) => {
                    out.push_str(s);
                    self.pending.clear();
                    break;
                }
                Err(e) => {
                    let valid_up_to = e.valid_up_to();
                    if valid_up_to > 0 {
                        out.push_str(
                            std::str::from_utf8(&self.pending[..valid_up_to]).unwrap_or_default(),
                        );
                    }
                    match e.error_len() {
                        Some(bad) => {
                            let end = valid_up_to + bad;
                            out.push_str(&String::from_utf8_lossy(&self.pending[valid_up_to..end]));
                            self.pending.drain(..end);
                        }
                        None => {
                            if valid_up_to > 0 {
                                self.pending.drain(..valid_up_to);
                            }
                            break;
                        }
                    }
                }
            }
        }
        out
    }
}

impl ProtocolProxy {
    pub async fn handle_attach_session(&self, name: &str) -> serde_json::Value {
        let session_name = match SessionName::new(name) {
            Ok(n) => n,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.has_session(session_name).await {
            Ok(true) => json!({"ok": true, "session_name": name, "attached": true}),
            Ok(false) => json!({"ok": false, "error": format!("session not found: {}", name)}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_detach_session(&self, name: &str) -> serde_json::Value {
        let session_name = match SessionName::new(name) {
            Ok(n) => n,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.has_session(session_name).await {
            Ok(true) => json!({"ok": true, "session_name": name, "detached": true}),
            Ok(false) => json!({"ok": false, "error": format!("session not found: {}", name)}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn subscribe_pane_output(
        &self,
        session_name: &str,
        pane_id_str: &str,
    ) -> Result<super::PaneOutputStream> {
        let pane_id = Self::parse_pane_id(pane_id_str)
            .ok_or_else(|| anyhow::anyhow!("invalid pane_id: {}", pane_id_str))?;
        let sn = SessionName::new(session_name).map_err(|e| anyhow::anyhow!("{}", e))?;
        let pane = self.rmux.get_pane_by_id(&sn, pane_id).await?;
        // 0.10：recover_output 首个 item 即完整 ANSI rebase 关键帧（替代旧 snapshot + output_stream 两步），
        // lag/resize/清屏后自动 in-band rebase 重新对齐，不再丢输出。
        let mut stream = pane.recover_output().await?;
        let (tx, rx) = mpsc::channel(256);
        // Rebase 关键帧是 ANSI 字节，剥离后转发以保持旧实现"首条纯文本快照"语义（不能去掉空行/命令回显，
        // 否则破坏流式增量语义，故不用 clean_text）。Bytes 增量与旧实现一致（含 ANSI）。
        tokio::spawn(async move {
            let mut decoder = StreamUtf8Decoder::new();
            loop {
                match stream.next().await {
                    // 权威关键帧：重置消费端状态后喂入（剥离 ANSI 后为纯文本快照，等价旧首条 visible_text）
                    Ok(Some(PaneRecoveryEvent::Rebase(rebase))) => {
                        decoder.reset();
                        let raw = String::from_utf8_lossy(&rebase.keyframe);
                        let text = STREAM_ANSI_RE.replace_all(&raw, "").to_string();
                        if tx.send(text).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(PaneRecoveryEvent::Bytes { bytes, .. })) => {
                        let text = decoder.push(&bytes);
                        if !text.is_empty() && tx.send(text).await.is_err() {
                            break;
                        }
                    }
                    // 生命周期事件与流结束：不转发文本
                    Ok(Some(PaneRecoveryEvent::Lifecycle(_) | PaneRecoveryEvent::End(_))) => {
                        continue
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, "subscribe_pane_output stream failed");
                        break;
                    }
                }
            }
        });
        Ok(super::PaneOutputStream { rx })
    }

    pub async fn handle_split_pane(
        &self,
        session_name: &str,
        pane_id_str: &str,
        direction: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        let dir = match direction {
            "horizontal" | "h" => SplitDirection::Down,
            "vertical" | "v" => SplitDirection::Right,
            _ => {
                return json!({"ok": false, "error": format!("invalid direction: {}. Use horizontal or vertical", direction)})
            }
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.split(dir).await {
                Ok(new_pane) => match new_pane.id().await {
                    Ok(Some(id)) => json!({"ok": true, "pane_id": format!("{}", id)}),
                    Ok(None) => json!({"ok": false, "error": "split pane has no id"}),
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                },
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_resize_pane(
        &self,
        session_name: &str,
        pane_id_str: &str,
        cols: u16,
        rows: u16,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.resize(TerminalSizeSpec::new(cols, rows)).await {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_set_pane_title(
        &self,
        session_name: &str,
        pane_id_str: &str,
        title: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.set_title(title).await {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_get_pane_title(
        &self,
        session_name: &str,
        pane_id_str: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.title().await {
                Ok(title) => {
                    json!({"ok": true, "pane_id": pane_id_str, "title": title})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_close_pane(
        &self,
        session_name: &str,
        pane_id_str: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.close().await {
                Ok(outcome) => {
                    let closed = matches!(outcome, PaneCloseOutcome::Closed { .. });
                    json!({"ok": true, "closed": closed})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_pane_info(
        &self,
        session_name: &str,
        pane_id_str: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.info().await {
                Ok(info) => {
                    let pane_info = info.panes.iter().find(|p| p.id == pane_id);
                    let (terminal_state, cursor_info) = match pane.snapshot().await {
                        Ok(snapshot) => {
                            let state =
                                detect_terminal_state_with_foreground(&pane, &snapshot).await;
                            (
                                serde_json::to_value(state).unwrap_or(serde_json::Value::Null),
                                ProtocolProxy::cursor_json(&snapshot),
                            )
                        }
                        Err(_) => (serde_json::Value::Null, serde_json::Value::Null),
                    };
                    match pane_info {
                        Some(p) => json!({
                            "ok": true,
                            "info": {
                                "pane_id": format!("{}", p.id),
                                "window_id": format!("{}", p.window_id),
                                "session_id": format!("{}", p.session_id),
                                "index": p.index,
                                "size_cols": p.size.cols,
                                "size_rows": p.size.rows,
                                "command": p.command,
                                "working_directory": p.working_directory,
                                "tags": p.tags,
                            },
                            "terminal_state": terminal_state,
                            "cursor": cursor_info,
                        }),
                        None => json!({"ok": false, "error": "pane not found in info snapshot"}),
                    }
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_pane_exists(
        &self,
        session_name: &str,
        pane_id_str: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.exists().await {
                Ok(exists) => json!({"ok": true, "exists": exists}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_find_panes(&self, args: &serde_json::Value) -> serde_json::Value {
        let mut finder = self.rmux.find_panes();

        if let Some(s) = args["session_name"].as_str() {
            finder = finder.session(s);
        }
        if let Some(t) = args["title"].as_str() {
            finder = finder.title(t);
        }
        if let Some(p) = args["title_prefix"].as_str() {
            finder = finder.title_prefix(p);
        }
        if let Some(c) = args["command_contains"].as_str() {
            finder = finder.command_contains(c);
        }
        if let Some(d) = args["cwd_contains"].as_str() {
            finder = finder.cwd_contains(d);
        }
        if let Some(idx) = args["window_index"].as_u64() {
            finder = finder.window_index(idx as u32);
        }
        let running = args["running"].as_bool().unwrap_or(false);
        let exited = args["exited"].as_bool().unwrap_or(false);

        if running && exited {
            return json!({"ok": false, "error": "running and exited are mutually exclusive"});
        }
        if running {
            finder = finder.running();
        }
        if exited {
            finder = finder.exited();
        }

        match finder.all().await {
            Ok(panes) => {
                let list: Vec<serde_json::Value> = panes
                    .iter()
                    .map(|d| {
                        let (process_str, pid): (String, Option<u32>) = match &d.process {
                            PaneProcessState::Unknown => ("unknown".to_string(), None),
                            PaneProcessState::Running { pid } => ("running".to_string(), *pid),
                            PaneProcessState::Exited => ("exited".to_string(), None),
                            _ => ("unknown".to_string(), None),
                        };
                        let mut obj = json!({
                            "pane_id": format!("{}", d.pane_id),
                            "session_name": d.session_name.to_string(),
                            "session_id": format!("{}", d.session_id),
                            "window_id": format!("{}", d.window_id),
                            "window_index": d.window_index,
                            "pane_index": d.pane_index,
                            "title": d.title,
                            "command": d.command,
                            "working_directory": d.working_directory,
                            "process": process_str,
                            "tags": d.tags,
                        });
                        if let Some(p) = pid {
                            obj["pid"] = json!(p);
                        }
                        obj
                    })
                    .collect();
                json!({"ok": true, "panes": list, "count": list.len()})
            }
            Err(e) => {
                tracing::warn!("find_panes SDK failed, falling back to CLI: {e}");
                self.find_panes_cli_fallback(args).await
            }
        }
    }

    /// 0.10 daemon 在 `pane_start_command` 含 `%` 时返回未转义字段，SDK 解析会报
    /// `invalid percent escape digit`，导致该 session 内所有 `pane.info()` 失败。
    /// SDK discovery 失败时退回 `rmux list-panes` 原始文本解析，保留全部过滤条件。
    async fn find_panes_cli_fallback(&self, args: &serde_json::Value) -> serde_json::Value {
        let socket = self.socket_path();
        let format = "#{session_name}\x1f#{session_id}\x1f#{window_id}\x1f#{window_index}\x1f#{pane_index}\x1f#{pane_id}\x1f#{pane_title}\x1f#{pane_dead}\x1f#{pane_pid}\x1f#{pane_current_path}\x1f#{pane_current_command}\x1f#{pane_start_command}";
        let output = match tokio::process::Command::new("rmux")
            .args(["-S", socket, "list-panes", "-a", "-F", format])
            .output()
            .await
        {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
            Ok(o) => {
                return json!({"ok": false, "error": format!("rmux CLI failed: {}", String::from_utf8_lossy(&o.stderr))})
            }
            Err(e) => return json!({"ok": false, "error": format!("rmux CLI spawn failed: {e}")}),
        };

        let session_filter = args["session_name"].as_str();
        let title_filter = args["title"].as_str();
        let title_prefix = args["title_prefix"].as_str();
        let command_contains = args["command_contains"].as_str();
        let cwd_contains = args["cwd_contains"].as_str();
        let window_filter = args["window_index"].as_u64().map(|v| v as u32);
        let running = args["running"].as_bool().unwrap_or(false);
        let exited = args["exited"].as_bool().unwrap_or(false);

        let mut panes: Vec<serde_json::Value> = Vec::new();
        for line in output.lines() {
            let parts: Vec<&str> = line.splitn(12, '\x1f').collect();
            if parts.len() < 12 {
                continue;
            }
            let session_name = parts[0];
            let title = parts[6];
            let window_index: u32 = parts[3].parse().unwrap_or(0);
            let pane_index: u32 = parts[4].parse().unwrap_or(0);
            let dead = parts[7] == "1";
            let pid: Option<u32> = parts[8].parse().ok().filter(|p| *p > 0);
            let cwd = parts[9];
            let current_command = parts[10];
            let start_command_raw = parts[11].trim();
            let start_command = start_command_raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(start_command_raw);

            if let Some(f) = session_filter {
                if session_name != f {
                    continue;
                }
            }
            if let Some(f) = title_filter {
                if title != f {
                    continue;
                }
            }
            if let Some(f) = title_prefix {
                if !title.starts_with(f) {
                    continue;
                }
            }
            if let Some(f) = command_contains {
                if !current_command.contains(f) && !start_command.contains(f) {
                    continue;
                }
            }
            if let Some(f) = cwd_contains {
                if !cwd.contains(f) {
                    continue;
                }
            }
            if let Some(idx) = window_filter {
                if window_index != idx {
                    continue;
                }
            }
            if running && dead {
                continue;
            }
            if exited && !dead {
                continue;
            }

            let process = if dead {
                "exited"
            } else if pid.is_some() {
                "running"
            } else {
                "unknown"
            };
            let command = if start_command.is_empty() {
                None
            } else {
                Some(vec![start_command.to_string()])
            };
            let mut obj = json!({
                "pane_id": parts[5],
                "session_name": session_name,
                "session_id": parts[1],
                "window_id": parts[2],
                "window_index": window_index,
                "pane_index": pane_index,
                "title": title,
                "command": command,
                "working_directory": cwd,
                "process": process,
                "tags": [],
            });
            if let Some(p) = pid {
                obj["pid"] = json!(p);
            }
            panes.push(obj);
        }
        json!({"ok": true, "panes": panes, "count": panes.len(), "fallback": true})
    }

    pub async fn handle_find_pane_text(
        &self,
        session_name: &str,
        pane_id_str: &str,
        pattern: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => match pane.find_text(pattern).await {
                Ok(Some(m)) => json!({
                    "ok": true,
                    "found": true,
                    "match": {
                        "start_row": m.start_row, "start_col": m.start_col,
                        "end_row": m.end_row, "end_col": m.end_col,
                        "text": m.text,
                    }
                }),
                Ok(None) => json!({"ok": true, "found": false}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_clear_history(
        &self,
        _session_name: &str,
        pane_id_str: &str,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        match self
            .rmux
            .cmd(&["clear-history", "-t", &pane_id.to_string()])
            .await
        {
            Ok(result) => {
                if result.exit == Some(0) {
                    json!({"ok": true})
                } else {
                    let code = result
                        .exit
                        .map_or_else(|| "none".to_string(), |c| c.to_string());
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    json!({"ok": false, "error": format!("CLI command 'clear-history' exited with code {}: {}", code, stderr)})
                }
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_split_pane_with(
        &self,
        session_name: &str,
        pane_id_str: &str,
        direction: &str,
        command: &str,
        args: &[String],
        shell: bool,
        cwd: Option<String>,
        env: Option<serde_json::Value>,
        title: Option<String>,
        keep_alive_on_exit: Option<bool>,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        let dir = match direction {
            "horizontal" | "h" => SplitDirection::Down,
            "vertical" | "v" => SplitDirection::Right,
            _ => {
                return json!({"ok": false, "error": format!("invalid direction: {}. Use horizontal or vertical", direction)})
            }
        };
        match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(pane) => {
                let builder = pane.split_with(dir);
                let mut cmd_builder = if shell {
                    builder.shell(command)
                } else {
                    let argv: Vec<String> = std::iter::once(command.to_string())
                        .chain(args.iter().cloned())
                        .collect();
                    builder.spawn(argv)
                };
                if let Some(ref cwd_path) = cwd {
                    cmd_builder = cmd_builder.cwd(PathBuf::from(cwd_path));
                }
                if let Some(ref env_map) = env {
                    if let Some(obj) = env_map.as_object() {
                        for (k, v) in obj {
                            if let Some(val_str) = v.as_str() {
                                cmd_builder = cmd_builder.env(k, val_str);
                            }
                        }
                    }
                }
                if let Some(ref t) = title {
                    cmd_builder = cmd_builder.title(t);
                }
                if let Some(keep) = keep_alive_on_exit {
                    cmd_builder = cmd_builder.keep_alive_on_exit(keep);
                }
                match cmd_builder.await {
                    Ok(new_pane) => match new_pane.id().await {
                        Ok(Some(id)) => json!({"ok": true, "new_pane_id": format!("{}", id)}),
                        Ok(None) => json!({"ok": false, "error": "split pane has no id"}),
                        Err(e) => json!({"ok": false, "found": true, "error": e.to_string()}),
                    },
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                }
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_get_pane_by_title(&self, title: &str) -> serde_json::Value {
        match self.rmux.find_panes().title(title).all().await {
            Ok(mut panes) if panes.len() == 1 => {
                let d = panes.remove(0);
                let (process_str, pid): (String, Option<u32>) = match d.process {
                    PaneProcessState::Unknown => ("unknown".to_string(), None),
                    PaneProcessState::Running { pid } => ("running".to_string(), pid),
                    PaneProcessState::Exited => ("exited".to_string(), None),
                    _ => ("unknown".to_string(), None),
                };
                let mut obj = json!({
                    "pane_id": format!("{}", d.pane_id),
                    "session_id": format!("{}", d.session_id),
                    "window_id": format!("{}", d.window_id),
                    "pane_index": d.pane_index,
                    "title": d.title.unwrap_or_default(),
                    "command": d.command,
                    "working_directory": d.working_directory,
                    "process": process_str,
                    "tags": d.tags,
                });
                if let Some(p) = pid {
                    obj["pid"] = json!(p);
                }
                json!({"ok": true, "found": true, "pane": obj})
            }
            Ok(panes) if panes.is_empty() => {
                json!({"ok": false, "found": false, "error": format!("no pane found with title: {}", title)})
            }
            Ok(panes) => json!({
                "ok": false,
                "found": false,
                "error": format!(
                    "strict discovery violation: expected 1 match for title {:?}, found {}",
                    title,
                    panes.len()
                )
            }),
            Err(e) => {
                tracing::warn!("get_pane_by_title SDK failed, falling back to CLI: {e}");
                let result = self.find_panes_cli_fallback(&json!({"title": title})).await;
                if !result["ok"].as_bool().unwrap_or(false) {
                    return result;
                }
                match result["panes"].as_array().map(|a| a.as_slice()) {
                    Some([pane]) => {
                        json!({"ok": true, "found": true, "pane": pane, "fallback": true})
                    }
                    Some([]) | None => json!({
                        "ok": false,
                        "found": false,
                        "error": format!("no pane found with title: {}", title)
                    }),
                    Some(panes) => json!({
                        "ok": false,
                        "found": false,
                        "error": format!(
                            "strict discovery violation: expected 1 match for title {:?}, found {}",
                            title,
                            panes.len()
                        )
                    }),
                }
            }
        }
    }

    pub async fn handle_break_pane(
        &self,
        _session_name: &str,
        pane_id_str: &str,
        destination_window: Option<u32>,
        detached: bool,
    ) -> serde_json::Value {
        if !pane_id_str.is_empty() && Self::parse_pane_id(pane_id_str).is_none() {
            return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)});
        }
        let win_str = destination_window.map(|dw| format!(":{}", dw));
        let mut args: Vec<String> = vec!["break-pane".to_string()];
        if !pane_id_str.is_empty() {
            args.push("-s".to_string());
            args.push(pane_id_str.to_string());
        }
        if let Some(ref win) = win_str {
            args.push("-t".to_string());
            args.push(win.clone());
        }
        if detached {
            args.push("-d".to_string());
        }
        let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match self.rmux.cmd(&args_refs).await {
            Ok(result) => {
                if result.exit == Some(0) {
                    let re = super::PANE_ID_RE.get_or_init(|| Regex::new(r"%(\d+)").unwrap());
                    let stdout = String::from_utf8_lossy(&result.stdout);
                    let pid_opt = re
                        .find(&stdout)
                        .map(|m| format!("%{}", m.as_str().trim_start_matches('%')));
                    json!({"ok": true, "pane_id": pid_opt.unwrap_or_default(), "window_index": destination_window})
                } else {
                    let code = result
                        .exit
                        .map_or_else(|| "none".to_string(), |c| c.to_string());
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    json!({"ok": false, "error": format!("CLI command 'break-pane' exited with code {}: {}", code, stderr)})
                }
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_join_pane(
        &self,
        _session_name: &str,
        source_pane_id: &str,
        target_pane_id: &str,
        direction: Option<&str>,
        size: Option<u32>,
    ) -> serde_json::Value {
        if Self::parse_pane_id(source_pane_id).is_none() {
            return json!({"ok": false, "error": format!("invalid source_pane_id: {}", source_pane_id)});
        }
        if Self::parse_pane_id(target_pane_id).is_none() {
            return json!({"ok": false, "error": format!("invalid target_pane_id: {}", target_pane_id)});
        }
        let size_str = size.map(|s| s.to_string());
        let mut args: Vec<String> = vec![
            "join-pane".to_string(),
            "-s".to_string(),
            source_pane_id.to_string(),
            "-t".to_string(),
            target_pane_id.to_string(),
        ];
        // 故意与 rmux flag 反向：clum 词表 horizontal=上下、vertical=左右
        // （见 split_pane / TOOLS.md），而 rmux 的 -v=上下、-h=左右。
        match direction {
            None | Some("vertical") | Some("v") => args.push("-h".to_string()),
            Some("horizontal") | Some("h") => args.push("-v".to_string()),
            Some(invalid) => {
                return json!({"ok": false, "error": format!("invalid direction: {}. Expected 'horizontal'/'h' or 'vertical'/'v'", invalid)})
            }
        }
        if let Some(ref s) = size_str {
            args.push("-l".to_string());
            args.push(s.clone());
        }
        let args_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match self.rmux.cmd(&args_refs).await {
            Ok(result) => {
                if result.exit == Some(0) {
                    json!({"ok": true, "source_pane_id": source_pane_id, "target_pane_id": target_pane_id})
                } else {
                    let code = result
                        .exit
                        .map_or_else(|| "none".to_string(), |c| c.to_string());
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    json!({"ok": false, "error": format!("CLI command 'join-pane' exited with code {}: {}", code, stderr)})
                }
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_swap_pane(
        &self,
        _session_name: &str,
        source_pane_id: &str,
        target_pane_id: &str,
        detached: bool,
    ) -> serde_json::Value {
        if Self::parse_pane_id(source_pane_id).is_none() {
            return json!({"ok": false, "error": format!("invalid source_pane_id: {}", source_pane_id)});
        }
        if Self::parse_pane_id(target_pane_id).is_none() {
            return json!({"ok": false, "error": format!("invalid target_pane_id: {}", target_pane_id)});
        }
        let mut args = vec!["swap-pane", "-s", source_pane_id, "-t", target_pane_id];
        if detached {
            args.push("-d");
        }
        match self.rmux.cmd(&args).await {
            Ok(result) => {
                if result.exit == Some(0) {
                    json!({"ok": true, "source_pane_id": source_pane_id, "target_pane_id": target_pane_id})
                } else {
                    let code = result
                        .exit
                        .map_or_else(|| "none".to_string(), |c| c.to_string());
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    json!({"ok": false, "error": format!("CLI command 'swap-pane' exited with code {}: {}", code, stderr)})
                }
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub async fn handle_capabilities(&self, check: Option<&str>) -> serde_json::Value {
        match self.rmux.capabilities().await {
            Ok(capabilities) => {
                let mut resp = json!({
                    "ok": true,
                    "capabilities": capabilities,
                    "count": capabilities.len(),
                });
                if let Some(c) = check {
                    match self.rmux.has_capability(c).await {
                        Ok(has) => {
                            resp["has_capability"] = json!(has);
                        }
                        Err(e) => return json!({"ok": false, "error": e.to_string()}),
                    }
                }
                resp
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_capture_region(
        &self,
        session_name: &str,
        pane_id_str: &str,
        row: Option<u16>,
        col: Option<u16>,
        rows: Option<u16>,
        cols: Option<u16>,
        styled: bool,
    ) -> serde_json::Value {
        let pane_id = match Self::parse_pane_id(pane_id_str) {
            Some(id) => id,
            None => {
                return json!({"ok": false, "error": format!("invalid pane_id: {}", pane_id_str)})
            }
        };
        let sn = match SessionName::new(session_name) {
            Ok(s) => s,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        let pane = match self.rmux.get_pane_by_id(&sn, pane_id).await {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };

        let result = match (row, col, rows, cols) {
            (Some(r), Some(c), Some(rs), Some(cs)) => {
                if rs == 0 || cs == 0 {
                    return json!({"ok": false, "error": "rows and cols must be non-zero"});
                }
                let rect = Rect {
                    row: r,
                    col: c,
                    rows: rs,
                    cols: cs,
                };
                pane.capture_region(rect).preserve_style(styled).await
            }
            (None, None, None, None) => pane.screenshot().preserve_style(styled).await,
            _ => {
                return json!({
                    "ok": false,
                    "error": "all 4 coordinates required (row, col, rows, cols), or omit all for full screenshot"
                });
            }
        };

        match result {
            Ok(CapturedRegion { text, .. }) => {
                json!({"ok": true, "text": text, "styled": styled})
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    /// 获取 rmux pane 对象（供 interactive 模块使用）
    pub async fn get_pane(
        &self,
        session_name: &str,
        pane_id_str: &str,
    ) -> anyhow::Result<rmux_sdk::Pane> {
        let pane_id = Self::parse_pane_id(pane_id_str)
            .ok_or_else(|| anyhow::anyhow!("invalid pane_id: {}", pane_id_str))?;
        let sn = SessionName::new(session_name).map_err(|e| anyhow::anyhow!("{}", e))?;
        self.rmux
            .get_pane_by_id(&sn, pane_id)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))
    }

    /// raw pane 直通模式（term 透明字节流）要求的 daemon 能力
    /// （P0 实测 2026-09-14：现网 daemon 全支持；缺capability时 interactive 层拒绝并引导 `--mux`）
    pub async fn supports_raw_recovery(&self) -> bool {
        self.rmux
            .has_capability("sdk.pane.raw_recovery")
            .await
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::StreamUtf8Decoder;

    #[test]
    fn decoder_preserves_multibyte_sequence_across_chunks() {
        let mut decoder = StreamUtf8Decoder::new();
        let emoji = "😀".as_bytes();
        assert_eq!(decoder.push(&emoji[..2]), "");
        assert_eq!(decoder.push(&emoji[2..]), "😀");
    }

    #[test]
    fn decoder_replaces_invalid_bytes_and_resets_pending() {
        let mut decoder = StreamUtf8Decoder::new();
        assert_eq!(decoder.push(&[0xff]), "\u{FFFD}");
        let emoji = "😀".as_bytes();
        assert_eq!(decoder.push(&emoji[..2]), "");
        decoder.reset();
        assert_eq!(decoder.push(b"ok"), "ok");
    }
}
