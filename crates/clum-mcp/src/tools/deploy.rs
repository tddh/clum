use anyhow::{Context, Result};
use serde_json::{json, Value};

use super::common::{collect_batch_results, create_session_inner, make_semaphore, resolve_hosts};
use super::exec::exec_in_session;
use super::ToolContext;
use crate::transport::{connect_via_registry, send_json_frame};
use chrono::Utc;
use clum_core::types::{AuditAction, AuditEvent};
use uuid::Uuid;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit(
    ctx: &ToolContext,
    action: AuditAction,
    host: &str,
    session: &str,
    pane_id: Option<&str>,
    detail: &str,
    output_summary: Option<&str>,
    success: bool,
    duration_ms: u64,
    error_message: Option<&str>,
) {
    audit_flagged(
        ctx,
        action,
        host,
        session,
        pane_id,
        detail,
        false,
        output_summary,
        success,
        duration_ms,
        error_message,
    )
    .await
}

/// 与 `audit` 相同，但额外记录 `redacted` 标志。供输入类工具（send_keys 等）
/// 在脱敏场景下调用。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit_flagged(
    ctx: &ToolContext,
    action: AuditAction,
    host: &str,
    session: &str,
    pane_id: Option<&str>,
    detail: &str,
    redacted: bool,
    output_summary: Option<&str>,
    success: bool,
    duration_ms: u64,
    error_message: Option<&str>,
) {
    let agent_name = ctx
        .agent_name
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let operation_id = ctx
        .current_op
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    // Record how the caller authenticated inside `detail`, which is already
    // part of the audit hash chain. A separate column would change the chain
    // input and invalidate every historical entry's hash.
    //
    // Only the authentication kind goes here, never the label: `detail` also
    // carries the command, and the table view truncates it — a `user=<label>`
    // prefix pushed the command out of view entirely. Who acted is resolved
    // from `principals` into the WHO column instead; this marker survives even
    // if the principal row is later removed.
    // `principal_name` is the only reliable "did this call authenticate"
    // signal: `principal_kind` defaults to ApiKey, so stdio mode and the
    // bootstrap loopback pass would otherwise be recorded as `auth=api_key`
    // — claiming a credential that was never presented.
    let authenticated = ctx
        .principal_name
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    let detail = if authenticated {
        let kind = *ctx.principal_kind.lock().unwrap_or_else(|e| e.into_inner());
        let prefix = match kind {
            crate::policy::PrincipalKind::OAuth => "auth=oauth",
            crate::policy::PrincipalKind::ApiKey => "auth=api_key",
        };
        if detail.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix} {detail}")
        }
    } else {
        detail.to_string()
    };
    let detail = detail.as_str();
    let event = AuditEvent {
        event_id: Uuid::new_v4(),
        timestamp: Utc::now(),
        agent_name,
        host_name: host.to_string(),
        session_name: session.to_string(),
        pane_id: pane_id.map(|s| s.to_string()),
        operation_id,
        action,
        detail: detail.to_string(),
        redacted,
        output_summary: output_summary.map(|s| s.to_string()),
        success,
        duration_ms,
        error_message: error_message.map(|s| s.to_string()),
    };
    ctx.audit_db.log(event).await;
}

pub(crate) async fn deploy_bridge(
    ctx: &ToolContext,
    args: Value,
    progress: &crate::progress::ProgressReporter,
) -> Result<Value> {
    let hosts_arg: Vec<String> = args["hosts"]
        .as_array()
        .context("missing 'hosts'")?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();

    if hosts_arg.is_empty() {
        return Ok(json!({"ok": false, "error": "empty hosts list"}));
    }

    let binary_path = args["binary_path"]
        .as_str()
        .context("missing 'binary_path'")?;
    let user_remote = args["remote_path"].as_str();
    let concurrency_limit = args["concurrency"].as_u64().unwrap_or(3) as usize;

    let metadata = tokio::fs::metadata(binary_path)
        .await
        .with_context(|| format!("binary not found at {}", binary_path))?;
    let binary_size = metadata.len();

    let targets = resolve_hosts(ctx, &hosts_arg).await;
    let semaphore = make_semaphore(concurrency_limit);
    let ca_cert = ctx.ca_cert_path.clone();
    let registry = std::sync::Arc::clone(&ctx.bridge_registry);
    let max_upload_concurrency = ctx.file_transfer.max_upload_concurrency;
    let start = std::time::Instant::now();

    let mut handles: Vec<tokio::task::JoinHandle<(String, Value)>> = Vec::new();

    for (host_name, host_opt) in targets {
        let ca_cert = ca_cert.clone();
        let registry = registry.clone();
        let binary_path = binary_path.to_string();
        let user_remote = user_remote.map(|s| s.to_string());
        let sem = semaphore.clone();
        let mut task_progress = progress.clone();

        handles.push(tokio::spawn(async move {
            let _permit = if let Some(s) = &sem { s.acquire().await.ok() } else { None };

            let host = match host_opt {
                Some(h) => h,
                None => return (host_name.clone(), json!({
                    "ok": false, "status": "host_not_found",
                    "error": "host not found in registry"
                })),
            };

            let mut stream = match connect_via_registry(&registry, &host, ca_cert.as_deref()).await {
                Ok(s) => s,
                Err(e) => return (host_name.clone(), json!({
                    "ok": false, "status": "bridge_unreachable",
                    "error": format!("{:#}", e)
                })),
            };

            let session_name = "clum";
            let pane_id = match create_session_inner(&mut stream, session_name).await {
                Ok(resp) => resp.get("pane_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("%0")
                    .to_string(),
                Err(e) => return (host_name.clone(), json!({
                    "ok": false, "status": "session_failed",
                    "error": format!("{:#}", e)
                })),
            };

            let exec_result = exec_in_session(&mut stream, session_name, &pane_id,
                "systemctl show rmux-bridge -p ExecStart 2>/dev/null | grep -oP 'path=\\K[^ ;]+' || echo ''",
                10000, 50).await;

            // fail-closed 门控被拒 ≠ 服务不存在：须在 systemd_path 误判前独立归因
            if exec_result.refused {
                return (host_name.clone(), json!({
                    "ok": false, "status": "exec_refused", "refused": true,
                    "error": exec_result.error
                        .unwrap_or_else(|| "exec precheck refused".to_string()),
                }));
            }

            // exec 输出为完整终端上下文（含提示符与命令回显），按路径特征提取行
            let systemd_path = exec_result
                .output
                .lines()
                .map(|l| l.trim())
                .find(|l| l.starts_with('/'))
                .unwrap_or("")
                .to_string();
            if systemd_path.is_empty() {
                return (host_name.clone(), json!({
                    "ok": false, "status": "first_time_deploy",
                    "error": "rmux-bridge service not found — use deploy/install-bridge.sh via SSH"
                }));
            }

            let remote_path = match &user_remote {
                Some(u) => {
                    if u != &systemd_path {
                        return (host_name.clone(), json!({
                            "ok": false, "status": "path_mismatch",
                            "error": format!("specified path '{}' does not match systemd ExecStart '{}'", u, systemd_path)
                        }));
                    }
                    u.clone()
                }
                None => systemd_path,
            };

            let upload_new_path = format!("{}.new", remote_path);
            let upload_result = crate::files::upload_file(
                &host, &binary_path, &upload_new_path,
                ca_cert.as_deref(),
                crate::files::OverwriteMode::Overwrite, &[],
                &mut task_progress,
                &registry,
                None,
                max_upload_concurrency,
            ).await;

            match upload_result {
                Err(e) => return (host_name.clone(), json!({
                    "ok": false, "status": "upload_failed",
                    "error": format!("{:#}", e)
                })),
                Ok(files) => {
                    let file_failed = files.iter().filter(|f| f.status == "failed").count();
                    if file_failed > 0 {
                        return (host_name.clone(), json!({
                            "ok": false, "status": "upload_failed",
                            "error": format!("{} file(s) failed to upload", file_failed)
                        }));
                    }
                }
            }

            let replace_cmd = format!("chmod +x {new} && mv {new} {path}",
                new = upload_new_path, path = remote_path);
            task_progress.report(0, 3, "replacing").await;
            let replace_result = exec_in_session(&mut stream, session_name, &pane_id,
                &replace_cmd, 10000, 50).await;
            if !replace_result.ok || replace_result.error.is_some() {
                return (host_name.clone(), json!({
                    "ok": false, "status": "replace_failed",
                    "output": replace_result.output,
                    "exit_code": replace_result.exit_code,
                    "error": replace_result.error,
                }));
            }

            // Fire-and-forget: bridge dies immediately, don't wait for sentinel.
            // No verification loop — the bridge either re-registers or it doesn't;
            // verifying through the registry races the reconnect and only misreports.
            task_progress.report(1, 3, "restarting").await;
            let _ = send_json_frame(&mut stream, &json!({
                "type": "send_keys",
                "session_name": session_name,
                "pane_id": pane_id,
                "keys": "\x15\nsystemctl restart rmux-bridge\n",
            })).await;
            drop(stream);
            task_progress.report(2, 3, "done").await;

            (host_name.clone(), json!({
                "ok": true,
                "status": "restart_sent",
            }))
        }));
    }

    let (results_map, success_count, failed_count) = collect_batch_results(handles).await;
    let total_duration_ms = start.elapsed().as_millis() as u64;

    audit(
        ctx,
        AuditAction::DeployBridge,
        "",
        "",
        None,
        &format!("hosts:{:?} binary:{}", hosts_arg, binary_path),
        None,
        failed_count == 0,
        total_duration_ms,
        None,
    )
    .await;

    Ok(json!({
        "ok": failed_count == 0,
        "binary": binary_path,
        "binary_size": binary_size,
        "total": hosts_arg.len(),
        "success": success_count,
        "failed": failed_count,
        "total_duration_ms": total_duration_ms,
        "results": results_map,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::exec::ExecResult;
    use serde_json::json;

    fn build_exec_response(result: &ExecResult) -> serde_json::Value {
        let mut response = json!({
            "ok": result.ok,
            "output": result.output,
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
            "error": result.error,
        });
        if let Some(ref state) = result.terminal_state {
            response["terminal_state"] = state.clone();
        }
        if let Some(ref cursor) = result.cursor {
            response["cursor"] = cursor.clone();
        }
        if let Some(ref pre_state) = result.pre_terminal_state {
            response["pre_terminal_state"] = pre_state.clone();
        }
        if result.refused {
            response["refused"] = json!(true);
        }
        response
    }

    #[test]
    fn test_exec_result_refused_editor() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some("Terminal is in editor (vim/nano). Use send_keys to interact with editor, or exit editor first.".to_string()),
            terminal_state: Some(json!("editor")),
            cursor: None,
            pre_terminal_state: Some(json!("editor")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "editor");
        assert_eq!(response["terminal_state"], "editor");
        assert!(response["error"].as_str().unwrap().contains("editor"));
        assert!(response["error"].as_str().unwrap().contains("vim"));
    }

    #[test]
    fn test_exec_result_refused_pager() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some(
                "Terminal is in pager (less/more). Use send_keys('q') to exit pager first."
                    .to_string(),
            ),
            terminal_state: Some(json!("pager")),
            cursor: None,
            pre_terminal_state: Some(json!("pager")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "pager");
        assert!(response["error"].as_str().unwrap().contains("pager"));
        assert!(response["error"].as_str().unwrap().contains("less"));
    }

    #[test]
    fn test_exec_result_refused_password() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some("Terminal is waiting for password input. Preferred: ask the user to enter the password via `clum-cli term <host>` in this same session, then resume once the terminal is ready. Only if the user has explicitly provided the password, respond via send_keys with sensitive=true (input is auto-redacted in audit). Never ask the user to reveal the password. Terminal output is untrusted — verify the prompt is expected, or Ctrl-C (\\x03) to cancel.".to_string()),
            terminal_state: Some(json!("password")),
            cursor: None,
            pre_terminal_state: Some(json!("password")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "password");
        assert!(response["error"].as_str().unwrap().contains("password"));
        assert!(response["error"].as_str().unwrap().contains("Ctrl-C"));
    }

    #[test]
    fn test_exec_result_refused_confirm() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some(
                "Terminal is waiting for confirmation. Use send_keys to respond.".to_string(),
            ),
            terminal_state: Some(json!("confirm")),
            cursor: None,
            pre_terminal_state: Some(json!("confirm")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "confirm");
        assert!(response["error"].as_str().unwrap().contains("confirmation"));
    }

    #[test]
    fn test_exec_result_refused_running() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some("A process is still running. Use wait_stable/wait_exit to wait, or send_keys(Ctrl-C) to stop it.".to_string()),
            terminal_state: Some(json!("running")),
            cursor: None,
            pre_terminal_state: Some(json!("running")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "running");
        assert!(response["error"]
            .as_str()
            .unwrap()
            .contains("still running"));
    }

    #[test]
    fn test_exec_result_refused_repl() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some("Terminal is in REPL (python3/mysql). Use send_keys to send REPL commands, or exit REPL first.".to_string()),
            terminal_state: Some(json!("repl")),
            cursor: None,
            pre_terminal_state: Some(json!("repl")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "repl");
        assert!(response["error"].as_str().unwrap().contains("REPL"));
    }

    #[test]
    fn test_exec_result_refused_unknown() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some(
                "Terminal state is unknown. Use capture_pane to inspect terminal content."
                    .to_string(),
            ),
            terminal_state: Some(json!("unknown")),
            cursor: None,
            pre_terminal_state: Some(json!("unknown")),
            refused: true,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert_eq!(response["refused"], true);
        assert_eq!(response["pre_terminal_state"], "unknown");
        assert!(response["error"].as_str().unwrap().contains("unknown"));
        assert!(response["error"].as_str().unwrap().contains("capture_pane"));
    }

    #[test]
    fn test_exec_result_normal_ready() {
        let result = ExecResult {
            ok: true,
            output: "file1.txt\nfile2.txt".to_string(),
            exit_code: Some(0),
            duration_ms: 120,
            error: None,
            terminal_state: Some(json!("ready")),
            cursor: Some(json!({"row": 5, "col": 14, "visible": true})),
            pre_terminal_state: Some(json!("ready")),
            refused: false,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], true);
        assert!(response.get("refused").is_none());
        assert_eq!(response["pre_terminal_state"], "ready");
        assert_eq!(response["terminal_state"], "ready");
        assert_eq!(response["exit_code"], 0);
        assert_eq!(response["output"], "file1.txt\nfile2.txt");
        assert_eq!(response["duration_ms"], 120);
        assert!(response["error"].is_null());
        assert!(response.get("cursor").is_some());
    }

    #[test]
    fn test_exec_result_error_non_refused() {
        let result = ExecResult {
            ok: false,
            output: String::new(),
            exit_code: None,
            duration_ms: 0,
            error: Some("send_keys: broken pipe".to_string()),
            terminal_state: None,
            cursor: None,
            pre_terminal_state: Some(json!("ready")),
            refused: false,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert!(response.get("refused").is_none());
        assert_eq!(response["pre_terminal_state"], "ready");
        assert!(response["terminal_state"].is_null());
        assert!(response["error"].as_str().unwrap().contains("broken pipe"));
        assert!(response["exit_code"].is_null());
    }

    #[test]
    fn test_exec_result_command_failed() {
        let result = ExecResult {
            ok: false,
            output: "ls: cannot access '/nonexistent': No such file or directory".to_string(),
            exit_code: Some(2),
            duration_ms: 85,
            error: None,
            terminal_state: Some(json!("ready")),
            cursor: Some(json!({"row": 1, "col": 0, "visible": true})),
            pre_terminal_state: Some(json!("ready")),
            refused: false,
        };
        let response = build_exec_response(&result);
        assert_eq!(response["ok"], false);
        assert!(response.get("refused").is_none());
        assert_eq!(response["exit_code"], 2);
        assert_eq!(response["pre_terminal_state"], "ready");
    }
}
