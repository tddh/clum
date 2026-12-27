use crate::audit::chain::{self, ChainRow, GENESIS_PREV};
use crate::audit::AuditDb;
use clum_core::types::AuditEvent;
use rusqlite::params;

impl AuditDb {
    /// Async wrapper: logs an audit event via spawn_blocking.
    ///
    /// Returns whether the event was stored. A failure never blocks or undo the
    /// operation — authorization is decided before this point — but it must not
    /// be silent: the command already ran, and without a trace it cannot be
    /// attributed afterwards. `audit verify` still passes when an event is
    /// missing (a gap is not a broken chain), so the caller surfaces a warning
    /// and the failure is counted for `audit stats`.
    pub async fn log(&self, event: AuditEvent) -> bool {
        let db = self.conn_ref().clone();
        let result = tokio::task::spawn_blocking(move || {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());

            // 链前值：库中最新一条哈希行的 entry_hash；无则创世。
            // 单连接 + Mutex 串行化保证 SELECT 与 INSERT 之间无并发写者。
            let prev_hash: Option<String> = conn
                .query_row(
                    "SELECT entry_hash FROM audit_events
                     WHERE entry_hash IS NOT NULL
                     ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .ok(); // 无哈希行 → 创世
            let prev_input = prev_hash
                .clone()
                .unwrap_or_else(|| GENESIS_PREV.to_string());

            let row = ChainRow::from_event(&event);
            let entry = chain::entry_hash(&prev_input, &row);

            conn.execute(
                "INSERT INTO audit_events
                    (event_id, timestamp, agent_name, host_name, session_name,
                     pane_id, operation_id, action, detail, redacted, output_summary,
                     success, duration_ms, error_message, prev_hash, entry_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    row.event_id,
                    row.timestamp,
                    row.agent_name,
                    row.host_name,
                    row.session_name,
                    row.pane_id,
                    row.operation_id,
                    row.action,
                    row.detail,
                    row.redacted as i32,
                    row.output_summary,
                    row.success as i32,
                    row.duration_ms,
                    row.error_message,
                    prev_hash, // 创世行存 NULL，verify 据此识别合法锚
                    entry,
                ],
            )
        })
        .await;

        let failure = match result {
            Ok(Ok(_)) => return true,
            Ok(Err(e)) => format!("audit write failed: {e}"),
            Err(join_err) => format!("audit spawn_blocking panic: {join_err}"),
        };
        self.write_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *self
            .last_write_error
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(failure.clone());
        tracing::error!(
            total_failures = self.write_failures(),
            "{failure} — the operation was NOT recorded in the audit chain"
        );
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use clum_core::types::{AuditAction, AuditEvent};
    use uuid::Uuid;

    fn ev(detail: &str) -> AuditEvent {
        AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            agent_name: "t".into(),
            host_name: "tf01".into(),
            session_name: "clum".into(),
            pane_id: Some("%0".into()),
            operation_id: None,
            action: AuditAction::Exec,
            detail: detail.into(),
            redacted: false,
            output_summary: None,
            success: true,
            duration_ms: 1,
            error_message: None,
        }
    }

    fn last_rows(db: &AuditDb) -> Vec<(i64, Option<String>, Option<String>)> {
        let conn = db.conn_ref().lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT id, prev_hash, entry_hash FROM audit_events ORDER BY id ASC")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[tokio::test]
    async fn test_chain_links_consecutive_events() {
        let db = crate::audit::AuditDb::open_in_memory().unwrap();
        db.log(ev("first")).await;
        db.log(ev("second")).await;
        db.log(ev("third")).await;

        let rows = last_rows(&db);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].1, None, "首条哈希行 prev_hash 必须为 NULL（创世）");
        assert!(rows[0].2.is_some());
        for i in 1..rows.len() {
            assert_eq!(
                rows[i].1.as_deref(),
                rows[i - 1].2.as_deref(),
                "行 {} 的 prev_hash 必须等于上一行 entry_hash",
                i
            );
        }
    }

    #[tokio::test]
    async fn test_concurrent_logs_keep_chain_unbroken() {
        let db = std::sync::Arc::new(crate::audit::AuditDb::open_in_memory().unwrap());
        let mut handles = Vec::new();
        for _ in 0..10 {
            let d = db.clone();
            handles.push(tokio::spawn(async move {
                d.log(ev("concurrent")).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let rows = last_rows(&db);
        assert_eq!(rows.len(), 10);
        for i in 1..rows.len() {
            assert_eq!(rows[i].1.as_deref(), rows[i - 1].2.as_deref());
        }
    }

    #[tokio::test]
    async fn successful_write_reports_true_and_leaves_no_failure() {
        let db = crate::audit::AuditDb::open_in_memory().unwrap();
        assert!(db.log(ev("ok")).await);
        assert_eq!(db.write_failures(), 0);
        assert_eq!(db.last_write_error(), None);
    }

    #[tokio::test]
    async fn failed_write_is_counted_and_reported_not_silent() {
        // Drop the table so the INSERT fails: the operation would already have
        // run, so the loss must be visible to the caller and to `audit stats`.
        let db = crate::audit::AuditDb::open_in_memory().unwrap();
        {
            let conn = db.conn_ref().lock().unwrap();
            conn.execute_batch("DROP TABLE audit_events;").unwrap();
        }
        assert!(
            !db.log(ev("lost")).await,
            "a failed write must report false"
        );
        assert_eq!(db.write_failures(), 1);
        assert!(db.last_write_error().is_some());
        assert!(!db.log(ev("lost again")).await);
        assert_eq!(db.write_failures(), 2, "each loss must be counted");
    }
}
