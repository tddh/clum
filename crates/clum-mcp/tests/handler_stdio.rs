//! stdio 模式协议契约：真实二进制 + 管道，不动产品代码。
//!
//! 背景：2026-12-01 之前 stdio 循环把无 `id` 的 JSON-RPC Notification 落到未知方法
//! 分支，回出 `id:null` 的 `-32601`——协议违规（严格客户端视作未知响应），也让
//! `notifications/cancelled` 静默失效。本测试锁住四条契约：
//! 1. Notification 零输出；
//! 2. 带 id 的未知方法仍回 `-32601`；
//! 3. 非法 JSON 回 `-32700`（id:null），且不终止循环；
//! 4. initialize → initialized → tools/list 的正常序列，工具面 68。

use std::io::Write;
use std::process::{Command, Stdio};

/// 起一个 stdio 模式的 clum-mcp，所有落盘路径指向临时目录。
///
/// 默认值会写 `~/.clum/`（审计库、录制、录制密钥）；`recording_keys_dir` 没有 CLI
/// 参数，只能经 `--config` 文件隔离，所以这里用配置文件而不是逐个 CLI 参数。
fn spawn_stdio(dir: &std::path::Path) -> std::process::Child {
    std::fs::write(dir.join("hosts.yaml"), "hosts: []\n").unwrap();
    // listen / server_addr 是 ServerConfig 的必填字段；stdio 模式不监听，填占位即可。
    let config = dir.join("server-config.yaml");
    let config_text = format!(
        "listen: \"127.0.0.1:0\"\n\
         server_addr: \"127.0.0.1:0\"\n\
         hosts_file: {d}/hosts.yaml\n\
         audit_db: {d}/audit.db\n\
         recordings_dir: {d}/recordings\n\
         recording_keys_dir: {d}/keys\n\
         command_rules_file: {d}/command-rules.toml\n\
         command_kb_file: {d}/command-kb.toml\n",
        d = dir.display()
    );
    std::fs::write(&config, config_text).unwrap();

    Command::new(env!("CARGO_BIN_EXE_clum-mcp"))
        .arg("--mode")
        .arg("stdio")
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn clum-mcp")
}

/// 喂完全部输入后关闭 stdin，收集 stdout 直到子进程退出。
fn exchange(dir: &std::path::Path, input: &[&str]) -> Vec<serde_json::Value> {
    let mut child = spawn_stdio(dir);
    let mut stdin = child.stdin.take().expect("stdin");
    for line in input {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);

    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "clum-mcp exited {}:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("stdout utf8")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("each stdout line is one JSON-RPC message"))
        .collect()
}

#[test]
fn notifications_produce_no_output_but_unknown_method_still_errors() {
    let dir = tempfile::tempdir().unwrap();
    let responses = exchange(
        dir.path(),
        &[
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":42}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"no/such_method"}"#,
        ],
    );
    assert_eq!(
        responses.len(),
        1,
        "two notifications must be silent: {responses:?}"
    );
    assert_eq!(responses[0]["id"], 7);
    assert_eq!(responses[0]["error"]["code"], -32601);
}

#[test]
fn notification_only_session_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    let responses = exchange(
        dir.path(),
        &[r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#],
    );
    assert!(
        responses.is_empty(),
        "notification must not be answered: {responses:?}"
    );
}

#[test]
fn invalid_json_answers_parse_error_and_loop_survives() {
    let dir = tempfile::tempdir().unwrap();
    let responses = exchange(
        dir.path(),
        &[
            "{not json",
            r#"{"jsonrpc":"2.0","id":1,"method":"no/such_method"}"#,
        ],
    );
    assert_eq!(
        responses.len(),
        2,
        "parse error + method not found: {responses:?}"
    );
    assert_eq!(responses[0]["error"]["code"], -32700);
    assert_eq!(responses[1]["id"], 1);
    assert_eq!(responses[1]["error"]["code"], -32601);
}

#[test]
fn initialize_then_tools_list() {
    let dir = tempfile::tempdir().unwrap();
    let responses = exchange(
        dir.path(),
        &[
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ],
    );
    assert_eq!(
        responses.len(),
        2,
        "notification must be silent: {responses:?}"
    );
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "clum-mcp");
    assert_eq!(responses[1]["id"], 2);
    let tools = responses[1]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(
        tools.len(),
        68,
        "tool surface is frozen at 68 (INVARIANTS §13)"
    );
}
