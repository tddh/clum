use super::ProtocolProxy;
use crate::terminal_state::detect_terminal_state_with_foreground;
use base64::{engine::general_purpose, Engine as _};
use rmux_sdk::{
    PaneOutputChunk, PaneOutputStart, PaneStateEvent, PaneStateEventsOptions, SessionName,
};
use serde_json::json;

impl ProtocolProxy {
    pub(super) fn cursor_json(snapshot: &rmux_sdk::PaneSnapshot) -> serde_json::Value {
        json!({
            "row": snapshot.cursor.row,
            "col": snapshot.cursor.col,
            "visible": snapshot.cursor.visible,
        })
    }

    async fn fill_partial_fields_from_snapshot(
        pane: &rmux_sdk::Pane,
        snapshot: &rmux_sdk::PaneSnapshot,
        resp: &mut serde_json::Value,
    ) {
        let raw_text = snapshot.visible_text();
        resp["partial_output"] = json!(raw_text);
        resp["terminal_state"] = json!(detect_terminal_state_with_foreground(pane, snapshot).await);
        resp["cursor"] = Self::cursor_json(snapshot);
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_capture_pane(
        &self,
        session_name: &str,
        pane_id_str: &str,
        max_lines: Option<usize>,
        ansi: Option<bool>,
        start_line: Option<i64>,
        end_line: Option<i64>,
        join_wrapped: Option<bool>,
        preserve_spaces: Option<bool>,
        alternate: Option<bool>,
        buffer_name: Option<String>,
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

        // Path B: any advanced parameter specified → use PaneCaptureBuilder
        let use_path_b = ansi.is_some()
            || alternate.is_some()
            || start_line.is_some()
            || end_line.is_some()
            || buffer_name.is_some()
            || join_wrapped.is_some()
            || preserve_spaces.is_some();

        if use_path_b {
            let pane = match self.rmux.get_pane_by_id(&sn, pane_id).await {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e.to_string()}),
            };
            let mut builder = pane.capture_pane();
            if let Some(ansi) = ansi {
                builder = builder.escape_ansi(ansi);
            }
            if let Some(sl) = start_line {
                builder = builder.start(sl);
            } else if let Some(ml) = max_lines.filter(|&n| n > 0) {
                // max_lines in Path B maps to start_line = -(max_lines) if start_line not set
                builder = builder.start(-(ml as i64));
            }
            if let Some(el) = end_line {
                builder = builder.end(el);
            }
            if let Some(jw) = join_wrapped {
                builder = builder.join_wrapped(jw);
            }
            if let Some(ps) = preserve_spaces {
                builder = builder.preserve_trailing_spaces(ps);
            }
            if let Some(alt) = alternate {
                builder = builder.alternate(alt);
            }
            if let Some(buf_name) = buffer_name {
                builder = builder.buffer(buf_name);
            }
            match builder.await {
                Ok(capture) => {
                    let text = if ansi.unwrap_or(false) {
                        // ANSI output: base64 encode
                        general_purpose::STANDARD.encode(&capture.stdout)
                    } else {
                        String::from_utf8_lossy(&capture.stdout).to_string()
                    };
                    let mut resp = json!({
                        "ok": true,
                        "text": text,
                        "buffer_written": capture.buffer_name,
                    });
                    if ansi.unwrap_or(false) {
                        resp["encoding"] = json!("base64");
                    } else {
                        resp["encoding"] = json!(null);
                    }
                    // Path B 与 Path A 一致附带终端状态（一次本地 snapshot IPC）
                    if let Ok(snapshot) = pane.snapshot().await {
                        resp["terminal_state"] =
                            json!(detect_terminal_state_with_foreground(&pane, &snapshot).await);
                        resp["cursor"] = Self::cursor_json(&snapshot);
                    }
                    resp
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        } else {
            // Path A: existing behavior (snapshot + clean_text + max_lines truncation)
            match self.rmux.get_pane_by_id(&sn, pane_id).await {
                Ok(pane) => match pane.snapshot().await {
                    Ok(snapshot) => {
                        let raw_text = snapshot.visible_text();
                        let state = detect_terminal_state_with_foreground(&pane, &snapshot).await;
                        let full_text = Self::clean_text(&raw_text, None);
                        let text = if max_lines.is_some_and(|n| n > 0) {
                            let n = max_lines.unwrap();
                            let lines: Vec<&str> = full_text.lines().collect();
                            if lines.len() > n {
                                lines[lines.len() - n..].join("\n")
                            } else {
                                full_text
                            }
                        } else {
                            full_text
                        };
                        json!({
                            "ok": true,
                            "text": text,
                            "terminal_state": state,
                            "cursor": Self::cursor_json(&snapshot),
                        })
                    }
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                },
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
    }

    pub async fn handle_wait_for_text(
        &self,
        session_name: &str,
        pane_id_str: &str,
        text: &str,
        timeout_ms: u64,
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
        // 用 per-operation timeout 的 visible-wait，避免 SDK 默认 5s 超时
        // （V1_DEFAULT_TIMEOUT）先于请求 timeout_ms 触发导致假超时。
        let timeout = std::time::Duration::from_millis(timeout_ms);
        match pane
            .expect_visible_text()
            .to_contain(text)
            .timeout(timeout)
            .await
        {
            Ok(snapshot) => {
                let state = detect_terminal_state_with_foreground(&pane, &snapshot).await;
                json!({
                    "ok": true,
                    "found": true,
                    "terminal_state": state,
                    "cursor": Self::cursor_json(&snapshot),
                })
            }
            Err(rmux_sdk::RmuxError::WaitTimeout { source, .. }) => {
                let mut resp = json!({"ok": false, "found": false, "error": format!("timeout waiting for: {}", text)});
                Self::fill_partial_fields_from_snapshot(&pane, source.last_snapshot(), &mut resp)
                    .await;
                resp
            }
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    /// 超时/错误响应的协议契约回填（partial_output + terminal_state + cursor）：
    /// schema 承诺失败时返回当前屏幕现场，调用方可据此恢复。
    async fn fill_partial_fields(pane: &rmux_sdk::Pane, resp: &mut serde_json::Value) {
        if let Ok(snapshot) = pane.snapshot().await {
            Self::fill_partial_fields_from_snapshot(pane, &snapshot, resp).await;
        }
    }

    pub async fn handle_wait_for_bytes(
        &self,
        session_name: &str,
        pane_id_str: &str,
        bytes_b64: &str,
        only_new: bool,
        timeout_ms: u64,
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
        let pane = match self.rmux_long.get_pane_by_id(&sn, pane_id).await {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        let decoded = match general_purpose::STANDARD.decode(bytes_b64) {
            Ok(v) => v,
            Err(e) => return json!({"ok": false, "error": format!("invalid base64: {}", e)}),
        };

        let wait = async {
            if only_new {
                if self
                    .rmux
                    .has_capability("sdk.waits.armed")
                    .await
                    .unwrap_or(false)
                {
                    match pane.wait_for_next(&decoded).await {
                        Ok(armed) => armed.await,
                        Err(e) => Err(e),
                    }
                } else {
                    pane.wait_for(&decoded).await
                }
            } else {
                pane.wait_for(&decoded).await
            }
        };

        // 超时 → future drop → SDK 向 daemon 发 best-effort 等待取消（waits.rs 契约），daemon 侧无残留。
        let result =
            match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), wait).await {
                Ok(r) => r,
                Err(_elapsed) => {
                    let mut resp = json!({
                        "ok": false,
                        "found": false,
                        "error": format!("timeout waiting for bytes after {timeout_ms}ms"),
                    });
                    Self::fill_partial_fields(&pane, &mut resp).await;
                    return resp;
                }
            };

        match result {
            Ok(()) => json!({"ok": true, "found": true}),
            Err(e) => {
                let mut resp = json!({"ok": false, "found": false, "error": e.to_string()});
                Self::fill_partial_fields(&pane, &mut resp).await;
                resp
            }
        }
    }

    fn wait_exit_from_info(info: &rmux_sdk::InfoSnapshot) -> Option<serde_json::Value> {
        match info.panes.first() {
            None => Some(json!({"ok": true, "exited": false})),
            Some(p) => {
                if let Some(state) = p.exit_state.as_ref() {
                    Some(
                        json!({"ok": true, "exited": true, "exit_code": state.code, "signal": state.signal}),
                    )
                } else if matches!(p.process, rmux_sdk::PaneProcessState::Exited) {
                    Some(json!({"ok": true, "exited": false}))
                } else {
                    None
                }
            }
        }
    }

    fn wait_exit_event_response(
        exit_status: Option<i32>,
        exit_signal: Option<i32>,
    ) -> Option<serde_json::Value> {
        if exit_status.is_some() || exit_signal.is_some() {
            Some(json!({
                "ok": true,
                "exited": true,
                "exit_code": exit_status,
                "signal": exit_signal,
            }))
        } else {
            None
        }
    }

    async fn wait_exit_timeout_response(pane: &rmux_sdk::Pane) -> serde_json::Value {
        let mut resp = json!({"ok": false, "error": "timeout waiting for exit"});
        Self::fill_partial_fields(pane, &mut resp).await;
        resp
    }

    async fn wait_exit_poll(
        pane: &rmux_sdk::Pane,
        deadline: std::time::Instant,
    ) -> serde_json::Value {
        loop {
            let info = match pane.info().await {
                Ok(i) => i,
                Err(e) => return json!({"ok": false, "error": e.to_string()}),
            };
            if let Some(resp) = Self::wait_exit_from_info(&info) {
                return resp;
            }
            if std::time::Instant::now() >= deadline {
                return Self::wait_exit_timeout_response(pane).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    pub async fn handle_wait_exit(
        &self,
        session_name: &str,
        pane_id_str: &str,
        timeout_ms: u64,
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
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        let info = match pane.info().await {
            Ok(i) => i,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };
        if let Some(resp) = Self::wait_exit_from_info(&info) {
            return resp;
        }
        if std::time::Instant::now() >= deadline {
            return Self::wait_exit_timeout_response(&pane).await;
        }

        // 长等待使用 rmux_long 句柄，避免 SDK 默认 30s 超时截断事件订阅。
        let event_pane = match self.rmux_long.get_pane_by_id(&sn, pane_id).await {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(pane = %pane_id_str, error = %e, "wait_exit state_events pane lookup failed; fallback polling");
                return Self::wait_exit_poll(&pane, deadline).await;
            }
        };
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let mut stream = match tokio::time::timeout(
            remaining,
            event_pane.state_events(PaneStateEventsOptions {
                include_title: false,
                include_options: false,
                include_foreground: false,
            }),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                tracing::debug!(pane = %pane_id_str, error = %e, "wait_exit state_events unavailable; fallback polling");
                return Self::wait_exit_poll(&pane, deadline).await;
            }
            Err(_) => return Self::wait_exit_timeout_response(&pane).await,
        };

        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Self::wait_exit_timeout_response(&pane).await;
            }
            match tokio::time::timeout(remaining, stream.next()).await {
                Err(_) => return Self::wait_exit_timeout_response(&pane).await,
                Ok(Ok(Some(PaneStateEvent::Exited {
                    exit_status,
                    exit_signal,
                    ..
                }))) => {
                    if let Some(resp) = Self::wait_exit_event_response(exit_status, exit_signal) {
                        return resp;
                    }
                    break;
                }
                Ok(Ok(Some(PaneStateEvent::Closed { .. }))) => break,
                Ok(Ok(Some(PaneStateEvent::Lagged { .. }))) => match pane.info().await {
                    Ok(info) => {
                        if let Some(resp) = Self::wait_exit_from_info(&info) {
                            return resp;
                        }
                    }
                    Err(e) => return json!({"ok": false, "error": e.to_string()}),
                },
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) => {
                    match pane.info().await {
                        Ok(info) => {
                            if let Some(resp) = Self::wait_exit_from_info(&info) {
                                return resp;
                            }
                        }
                        Err(e) => return json!({"ok": false, "error": e.to_string()}),
                    }
                    return Self::wait_exit_poll(&pane, deadline).await;
                }
                Ok(Err(e)) => {
                    tracing::debug!(pane = %pane_id_str, error = %e, "wait_exit state_events failed; checking info");
                    match pane.info().await {
                        Ok(info) => {
                            if let Some(resp) = Self::wait_exit_from_info(&info) {
                                return resp;
                            }
                        }
                        Err(ie) => return json!({"ok": false, "error": ie.to_string()}),
                    }
                    return Self::wait_exit_poll(&pane, deadline).await;
                }
            }
        }

        match pane.info().await {
            Ok(info) => {
                if let Some(resp) = Self::wait_exit_from_info(&info) {
                    return resp;
                }
            }
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        }
        Self::wait_exit_poll(&pane, deadline).await
    }

    pub async fn handle_wait_stable(
        &self,
        session_name: &str,
        pane_id_str: &str,
        stable_ms: u64,
        timeout_ms: u64,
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

        if stable_ms == 0 {
            return json!({"ok": false, "error": "stable_ms must be positive (0 is meaningless for stability check)"});
        }

        match pane
            .wait_until_stable_for(std::time::Duration::from_millis(stable_ms))
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .await
        {
            Ok(snapshot) => {
                let state = detect_terminal_state_with_foreground(&pane, &snapshot).await;
                json!({
                    "ok": true,
                    "stable": true,
                    "terminal_state": state,
                    "cursor": Self::cursor_json(&snapshot),
                })
            }
            Err(e) => {
                let mut resp = json!({
                    "ok": false,
                    "stable": false,
                    "error": format!("timeout: pane did not stabilize within {}ms: {}", timeout_ms, e)
                });
                match e {
                    rmux_sdk::RmuxError::WaitTimeout { source, .. } => {
                        Self::fill_partial_fields_from_snapshot(
                            &pane,
                            source.last_snapshot(),
                            &mut resp,
                        )
                        .await;
                    }
                    _ => {
                        if let Ok(snapshot) = pane.snapshot().await {
                            Self::fill_partial_fields_from_snapshot(&pane, &snapshot, &mut resp)
                                .await;
                        }
                    }
                }
                resp
            }
        }
    }

    fn extend_capped(target: &mut Vec<u8>, bytes: &[u8], max_bytes: usize) -> bool {
        let remaining = max_bytes.saturating_sub(target.len());
        if remaining >= bytes.len() {
            target.extend_from_slice(bytes);
            false
        } else {
            target.extend_from_slice(&bytes[..remaining]);
            true
        }
    }

    async fn collect_output_event_driven(
        pane: &rmux_sdk::Pane,
        start: PaneOutputStart,
        max_bytes: usize,
    ) -> rmux_sdk::Result<rmux_sdk::CollectedPaneOutput> {
        let mut events = pane
            .state_events(PaneStateEventsOptions {
                include_title: false,
                include_options: false,
                include_foreground: false,
            })
            .await?;
        let mut output = pane.output_stream_starting_at(start).await?;
        let mut collected = rmux_sdk::CollectedPaneOutput::default();
        let mut output_done = false;
        let mut terminal_seen = false;
        loop {
            if output_done && terminal_seen {
                break;
            }
            tokio::select! {
                biased;
                chunk = output.next(), if !output_done => {
                    match chunk {
                        Ok(Some(PaneOutputChunk::Bytes { bytes, .. })) => {
                            if Self::extend_capped(&mut collected.bytes, &bytes, max_bytes) {
                                collected.truncated = true;
                            }
                        }
                        Ok(Some(PaneOutputChunk::Lag(notice))) => {
                            collected.lagged = true;
                            collected.missed_events = collected
                                .missed_events
                                .saturating_add(notice.missed_events);
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => output_done = true,
                        Err(e) => return Err(e),
                    }
                }
                event = events.next(), if !terminal_seen => {
                    match event {
                        Ok(Some(PaneStateEvent::Exited {
                            exit_status,
                            exit_signal,
                            ..
                        })) => {
                            if exit_status.is_some() || exit_signal.is_some() {
                                collected.exit_state = Some(rmux_sdk::PaneExitState {
                                    code: exit_status,
                                    signal: exit_signal,
                                    message: None,
                                });
                            }
                            terminal_seen = true;
                        }
                        Ok(Some(PaneStateEvent::Closed { .. })) => terminal_seen = true,
                        Ok(Some(PaneStateEvent::Lagged { .. })) => {}
                        Ok(Some(_)) => {}
                        Ok(None) => terminal_seen = true,
                        Err(e) => {
                            tracing::warn!(error = %e, "collect_until_exit state_events failed; continuing output drain");
                            terminal_seen = true;
                        }
                    }
                }
            }
        }
        if collected.exit_state.is_none() {
            if let Ok(info) = pane.info().await {
                collected.exit_state = info.panes.first().and_then(|p| p.exit_state.clone());
            }
        }
        Ok(collected)
    }

    fn collect_output_response(output: &rmux_sdk::CollectedPaneOutput) -> serde_json::Value {
        let base64_output = general_purpose::STANDARD.encode(&output.bytes);
        let collected_bytes = output.bytes.len();
        let (exit_code, signal, message) = match output.exit_state.as_ref() {
            Some(state) => (state.code, state.signal, state.message.clone()),
            None => (None, None, None),
        };
        let mut resp = json!({
            "ok": true,
            "output": base64_output,
            "collected_bytes": collected_bytes,
            "exit_code": exit_code,
            "signal": signal,
            "truncated": output.truncated,
            "lagged": output.lagged,
            "missed_events": output.missed_events,
        });
        if let Some(msg) = message {
            resp["message"] = json!(msg);
        }
        resp
    }

    pub async fn handle_collect_until_exit(
        &self,
        session_name: &str,
        pane_id_str: &str,
        max_bytes: usize,
        timeout_ms: u64,
        starting_at: &str,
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
        let pane = match self.rmux_long.get_pane_by_id(&sn, pane_id).await {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": e.to_string()}),
        };

        // Dead-pane fast path: process already exited, no exit event will
        // fire. Grab scrollback + exit state immediately.
        if let Ok(info) = pane.info().await {
            if let Some(p) = info.panes.first() {
                let is_dead = matches!(p.process, rmux_sdk::PaneProcessState::Exited)
                    || p.exit_state.is_some();
                if is_dead {
                    let snapshot = pane.snapshot().await;
                    let text = snapshot
                        .map(|s| s.visible_text().to_string())
                        .unwrap_or_default();
                    let (exit_code, signal, message) = match p.exit_state.as_ref() {
                        Some(state) => (state.code, state.signal, state.message.clone()),
                        None => (None, None, None),
                    };
                    let mut resp = json!({
                        "ok": true,
                        "output": general_purpose::STANDARD.encode(text.as_bytes()),
                        "collected_bytes": text.len(),
                        "exit_code": exit_code,
                        "signal": signal,
                        "truncated": false,
                        "lagged": false,
                        "missed_events": 0,
                    });
                    if let Some(msg) = message {
                        resp["message"] = json!(msg);
                    }
                    return resp;
                }
            }
        }

        let start_kind = if starting_at == "oldest" {
            PaneOutputStart::Oldest
        } else {
            PaneOutputStart::Now
        };
        let state_events_supported = self
            .rmux_long
            .has_capability("sdk.pane.state_events")
            .await
            .unwrap_or(false);
        // Clone before spawn: timeout handler needs pane for snapshot
        let pane_for_timeout = pane.clone();
        let handle = tokio::spawn(async move {
            if state_events_supported {
                Self::collect_output_event_driven(&pane, start_kind, max_bytes).await
            } else if matches!(start_kind, PaneOutputStart::Oldest) {
                pane.collect_output_until_exit_starting_at(PaneOutputStart::Oldest, max_bytes)
                    .await
            } else {
                pane.collect_output_until_exit(max_bytes).await
            }
        });
        let abort = handle.abort_handle();
        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), handle).await {
            Ok(Ok(Ok(output))) => Self::collect_output_response(&output),
            Ok(Ok(Err(e))) => json!({"ok": false, "error": e.to_string()}),
            Ok(Err(join_err)) => {
                json!({"ok": false, "error": format!("join error: {}", join_err)})
            }
            Err(_) => {
                abort.abort();
                let mut resp =
                    json!({"ok": false, "error": format!("timeout after {}ms", timeout_ms)});
                Self::fill_partial_fields(&pane_for_timeout, &mut resp).await;
                resp
            }
        }
    }

    pub async fn handle_find_text_all(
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
            Ok(pane) => match pane.find_text_all(pattern).await {
                Ok(matches) => {
                    let list: Vec<serde_json::Value> = matches
                        .iter()
                        .map(|m| {
                            json!({
                                "start_row": m.start_row,
                                "start_col": m.start_col,
                                "end_row": m.end_row,
                                "end_col": m.end_col,
                                "text": m.text,
                            })
                        })
                        .collect();
                    json!({"ok": true, "matches": list, "count": list.len()})
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProtocolProxy;
    use rmux_sdk::{
        InfoSnapshot, PaneExitState, PaneId, PaneInfo, PaneProcessState, SessionId, WindowId,
    };
    use serde_json::json;

    fn pane_info(process: PaneProcessState, exit_state: Option<PaneExitState>) -> PaneInfo {
        let mut info = PaneInfo::new(PaneId::new(1), WindowId::new(1), SessionId::new(1));
        info.process = process;
        info.exit_state = exit_state;
        info
    }

    #[test]
    fn wait_exit_from_info_maps_missing_and_exit_states() {
        let missing = InfoSnapshot::default();
        assert_eq!(
            ProtocolProxy::wait_exit_from_info(&missing),
            Some(json!({"ok": true, "exited": false}))
        );

        let exited = InfoSnapshot::new(
            vec![],
            vec![],
            vec![pane_info(
                PaneProcessState::Exited,
                Some(PaneExitState::from_code(7)),
            )],
        );
        assert_eq!(
            ProtocolProxy::wait_exit_from_info(&exited),
            Some(json!({"ok": true, "exited": true, "exit_code": 7, "signal": null}))
        );

        let exited_without_state = InfoSnapshot::new(
            vec![],
            vec![],
            vec![pane_info(PaneProcessState::Exited, None)],
        );
        assert_eq!(
            ProtocolProxy::wait_exit_from_info(&exited_without_state),
            Some(json!({"ok": true, "exited": false}))
        );

        let running = InfoSnapshot::new(
            vec![],
            vec![],
            vec![pane_info(PaneProcessState::Running { pid: Some(42) }, None)],
        );
        assert_eq!(ProtocolProxy::wait_exit_from_info(&running), None);
    }

    #[test]
    fn wait_exit_event_response_maps_exit_details() {
        assert_eq!(
            ProtocolProxy::wait_exit_event_response(Some(7), None),
            Some(json!({"ok": true, "exited": true, "exit_code": 7, "signal": null}))
        );
        assert_eq!(
            ProtocolProxy::wait_exit_event_response(None, Some(15)),
            Some(json!({"ok": true, "exited": true, "exit_code": null, "signal": 15}))
        );
        assert_eq!(ProtocolProxy::wait_exit_event_response(None, None), None);
    }

    #[test]
    fn extend_capped_marks_truncation_only_when_bytes_are_dropped() {
        let mut buf = Vec::new();
        assert!(!ProtocolProxy::extend_capped(&mut buf, b"abcd", 4));
        assert_eq!(buf, b"abcd");
        assert!(!ProtocolProxy::extend_capped(&mut buf, b"", 4));
        assert!(ProtocolProxy::extend_capped(&mut buf, b"ef", 4));
        assert_eq!(buf, b"abcd");
    }
}
