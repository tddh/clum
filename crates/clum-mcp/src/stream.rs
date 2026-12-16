use anyhow::Context;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;

use crate::transport::{connect_to_host_stream, recv_json_frame, send_json_frame};
use clum_core::types::HostConfig;

const STREAM_FRAME_MAGIC: u8 = 0x02;
const MAX_BUFFER_SIZE: usize = 10000;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
const DEFAULT_KEEPALIVE_SECS: u64 = 30;

pub struct StreamManager {
    streams: Arc<Mutex<HashMap<String, Arc<StreamConnection>>>>,
}

struct StreamConnection {
    buffer: Arc<Mutex<VecDeque<String>>>,
    notify: Arc<Notify>,
    reader_task: JoinHandle<()>,
}

async fn wait_for_stream_text(conn: &StreamConnection, timeout_ms: u64) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        // 先注册通知槽，再检查缓冲区，避免 push/notify 与检查之间的丢唤醒。
        let notified = conn.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(text) = conn.buffer.lock().await.pop_front() {
            return json!({"text": text});
        }
        let now = Instant::now();
        if now >= deadline {
            return json!({
                "ok": false,
                "text": "",
                "error": format!("timeout after {}ms — stream_pane again to continue", timeout_ms)
            });
        }
        let remaining = deadline.saturating_duration_since(now);
        if tokio::time::timeout(remaining, notified).await.is_err() {
            return json!({
                "ok": false,
                "text": "",
                "error": format!("timeout after {}ms — stream_pane again to continue", timeout_ms)
            });
        }
    }
}

impl Drop for StreamConnection {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

/// 解析 bridge 端推送的二进制 stream 数据帧：
/// `0x02` + pane_id_len(u32 LE) + pane_id + text_len(u32 LE) + text
///
/// 返回 text 内容（忽略 pane_id，subscribe 时已绑定 pane）。
async fn read_stream_frame(stream: &mut (impl AsyncReadExt + Unpin)) -> anyhow::Result<String> {
    let mut magic = [0u8; 1];
    stream.read_exact(&mut magic).await?;
    if magic[0] != STREAM_FRAME_MAGIC {
        anyhow::bail!("unexpected stream frame magic: 0x{:02x}", magic[0]);
    }

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let pid_len = u32::from_le_bytes(len_buf) as usize;
    if pid_len > 1024 {
        anyhow::bail!("pane_id too long: {} bytes", pid_len);
    }
    let mut pid = vec![0u8; pid_len];
    stream.read_exact(&mut pid).await?;

    stream.read_exact(&mut len_buf).await?;
    let text_len = u32::from_le_bytes(len_buf) as usize;
    if text_len > 1024 * 1024 {
        anyhow::bail!("stream text too large: {} bytes", text_len);
    }
    let mut text_buf = vec![0u8; text_len];
    stream.read_exact(&mut text_buf).await?;
    Ok(String::from_utf8_lossy(&text_buf).into_owned())
}

impl StreamManager {
    pub fn new() -> Self {
        Self {
            streams: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn stream_pane(
        &self,
        ctx: &crate::tools::ToolContext,
        host: &HostConfig,
        session_name: &str,
        pane_id: &str,
        timeout_ms: u64,
    ) -> anyhow::Result<serde_json::Value> {
        let key = format!("{}:{}:{}", host.name, session_name, pane_id);

        let conn = {
            let streams = self.streams.lock().await;
            streams.get(&key).cloned()
        };

        let conn = if let Some(c) = conn {
            tracing::info!("stream_pane: reusing existing connection for key={}", key);
            c
        } else {
            tracing::info!("stream_pane: creating new connection for key={}", key);
            let mut tls = connect_to_host_stream(
                ctx,
                host,
                DEFAULT_IDLE_TIMEOUT_SECS,
                DEFAULT_KEEPALIVE_SECS,
            )
            .await
            .with_context(|| format!("failed to connect to bridge for stream: {}", host.name))?;

            tracing::info!(
                "stream_pane: connected, sending stream_subscribe for session={} pane={}",
                session_name,
                pane_id
            );
            send_json_frame(
                &mut tls,
                &json!({
                    "type": "stream_subscribe",
                    "session_name": session_name,
                    "pane_id": pane_id,
                }),
            )
            .await
            .with_context(|| "failed to send stream_subscribe")?;

            tracing::info!("stream_pane: waiting for ack");
            let ack = recv_json_frame(&mut tls)
                .await
                .with_context(|| "failed to receive stream_subscribe ack")?;
            tracing::info!("stream_pane: received ack: {:?}", ack);
            if !ack.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                let err = ack
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error");
                anyhow::bail!("stream_subscribe failed: {}", err);
            }

            let tls = Arc::new(Mutex::new(tls));
            let buffer = Arc::new(Mutex::new(VecDeque::<String>::new()));
            let notify = Arc::new(Notify::new());

            let tls_clone = Arc::clone(&tls);
            let buffer_clone = Arc::clone(&buffer);
            let notify_clone = Arc::clone(&notify);
            let key_clone = key.clone();
            let streams_clone = Arc::clone(&self.streams);

            let reader_task = tokio::spawn(async move {
                loop {
                    let text = {
                        let mut guard = tls_clone.lock().await;
                        read_stream_frame(&mut *guard).await
                    };
                    match text {
                        Ok(t) => {
                            {
                                let mut buf = buffer_clone.lock().await;
                                if buf.len() < MAX_BUFFER_SIZE {
                                    buf.push_back(t);
                                } else {
                                    tracing::warn!(
                                        "stream buffer full ({MAX_BUFFER_SIZE}), dropping data for {key_clone}"
                                    );
                                }
                            }
                            notify_clone.notify_waiters();
                        }
                        Err(e) => {
                            tracing::debug!("stream reader for {key_clone} disconnected: {e}");
                            streams_clone.lock().await.remove(&key_clone);
                            break;
                        }
                    }
                }
            });

            let conn = Arc::new(StreamConnection {
                buffer,
                notify,
                reader_task,
            });

            self.streams
                .lock()
                .await
                .insert(key.clone(), Arc::clone(&conn));
            conn
        };

        Ok(wait_for_stream_text(&conn, timeout_ms).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(magic: u8, pane: &[u8], text: &[u8]) -> Vec<u8> {
        let mut v = vec![magic];
        v.extend_from_slice(&(pane.len() as u32).to_le_bytes());
        v.extend_from_slice(pane);
        v.extend_from_slice(&(text.len() as u32).to_le_bytes());
        v.extend_from_slice(text);
        v
    }

    #[tokio::test]
    async fn reads_valid_frame() {
        let mut buf = std::io::Cursor::new(frame(0x02, b"%0", b"hello"));
        assert_eq!(read_stream_frame(&mut buf).await.unwrap(), "hello");
    }

    #[tokio::test]
    async fn rejects_bad_magic() {
        let mut buf = std::io::Cursor::new(frame(0x09, b"%0", b"x"));
        let err = read_stream_frame(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("magic"), "got: {err}");
    }

    #[tokio::test]
    async fn rejects_oversized_pane_id() {
        // 只给长度前缀，不提供正文：长度校验必须先于分配/读取。
        let mut v = vec![0x02];
        v.extend_from_slice(&(1025u32).to_le_bytes());
        let mut buf = std::io::Cursor::new(v);
        let err = read_stream_frame(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("pane_id too long"), "got: {err}");
    }

    #[tokio::test]
    async fn rejects_oversized_text() {
        let mut v = vec![0x02];
        v.extend_from_slice(&1u32.to_le_bytes());
        v.push(b'%');
        v.extend_from_slice(&(1024u32 * 1024 + 1).to_le_bytes());
        let mut buf = std::io::Cursor::new(v);
        let err = read_stream_frame(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("text too large"), "got: {err}");
    }

    #[tokio::test]
    async fn eof_is_an_error_not_panic() {
        let mut buf = std::io::Cursor::new(Vec::new());
        assert!(read_stream_frame(&mut buf).await.is_err());
    }

    #[tokio::test]
    async fn manager_starts_empty() {
        let mgr = StreamManager::new();
        assert_eq!(mgr.streams.lock().await.len(), 0);
    }

    #[tokio::test]
    async fn wait_for_stream_text_wakes_on_notify() {
        let buffer = Arc::new(Mutex::new(VecDeque::new()));
        let notify = Arc::new(Notify::new());
        let conn = StreamConnection {
            buffer: Arc::clone(&buffer),
            notify: Arc::clone(&notify),
            reader_task: tokio::spawn(std::future::pending::<()>()),
        };
        let buffer_clone = Arc::clone(&buffer);
        let notify_clone = Arc::clone(&notify);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            buffer_clone.lock().await.push_back("hello".to_string());
            notify_clone.notify_waiters();
        });
        let started = Instant::now();
        let resp = wait_for_stream_text(&conn, 1_000).await;
        assert_eq!(resp["text"], "hello");
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
