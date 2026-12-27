use super::AuditDb;
use anyhow::{Context, Result};
use serde::Serialize;

// ── Query parameter types ──────────────────────────────────────────────────

pub struct QueryParams {
    pub host: Option<String>,
    pub action: Option<String>,
    pub agent: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub success: Option<bool>,
    pub limit: Option<u32>,
    pub host_names: Option<Vec<String>>,
}

pub enum OutputFormat {
    Table,
    Json,
    Jsonl,
}

#[derive(Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub timestamp: String,
    pub agent_name: String,
    pub host_name: String,
    pub session_name: String,
    pub pane_id: Option<String>,
    pub operation_id: Option<String>,
    pub action: String,
    pub detail: String,
    pub redacted: bool,
    pub output_summary: Option<String>,
    pub success: bool,
    pub duration_ms: i64,
    pub error_message: Option<String>,
}

// ── query() ────────────────────────────────────────────────────────────────

impl AuditDb {
    pub async fn query(&self, params: QueryParams, format: OutputFormat) -> Result<String> {
        let db = self.conn_ref().clone();
        tokio::task::spawn_blocking(move || -> Result<String> {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());

            let mut sql = String::from(
                "SELECT id, timestamp, agent_name, host_name, session_name,
                        pane_id, operation_id, action, detail, redacted, output_summary,
                        success, duration_ms, error_message
                 FROM audit_events WHERE 1=1",
            );
            let mut bind_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

            if let Some(ref h) = params.host {
                sql.push_str(" AND host_name = ?");
                bind_values.push(Box::new(h.clone()));
            }
            if let Some(ref a) = params.action {
                sql.push_str(" AND action = ?");
                bind_values.push(Box::new(a.clone()));
            }
            if let Some(ref a) = params.agent {
                sql.push_str(" AND agent_name = ?");
                bind_values.push(Box::new(a.clone()));
            }
            if let Some(ref s) = params.since {
                sql.push_str(" AND timestamp >= ?");
                bind_values.push(Box::new(s.clone()));
            }
            if let Some(ref u) = params.until {
                sql.push_str(" AND timestamp <= ?");
                bind_values.push(Box::new(u.clone()));
            }
            if let Some(s) = params.success {
                sql.push_str(" AND success = ?");
                bind_values.push(Box::new(s as i32));
            }
            if let Some(ref names) = params.host_names {
                if !names.is_empty() {
                    let placeholders: Vec<&str> = names.iter().map(|_| "?").collect();
                    sql.push_str(&format!(" AND host_name IN ({})", placeholders.join(",")));
                    for n in names {
                        bind_values.push(Box::new(n.clone()));
                    }
                }
            }

            sql.push_str(" ORDER BY timestamp DESC");

            if let Some(l) = params.limit {
                sql.push_str(&format!(" LIMIT {}", l));
            }

            let param_refs: Vec<&dyn rusqlite::types::ToSql> =
                bind_values.iter().map(|b| b.as_ref()).collect();

            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(param_refs.as_slice(), |row| {
                Ok(AuditRow {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    agent_name: row.get(2)?,
                    host_name: row.get(3)?,
                    session_name: row.get(4)?,
                    pane_id: row.get(5)?,
                    operation_id: row.get(6)?,
                    action: row.get(7)?,
                    detail: row.get(8)?,
                    redacted: row.get::<_, i32>(9)? != 0,
                    output_summary: row.get(10)?,
                    success: row.get::<_, i32>(11)? != 0,
                    duration_ms: row.get(12)?,
                    error_message: row.get(13)?,
                })
            })?;

            let results: Vec<AuditRow> = rows.filter_map(|r| r.ok()).collect();

            match format {
                OutputFormat::Table => Ok(format_table(&results, &display_labels(&conn))),
                OutputFormat::Json => Ok(serde_json::to_string_pretty(&results)?),
                OutputFormat::Jsonl => {
                    let lines: Vec<String> = results
                        .iter()
                        .map(|r| serde_json::to_string(r).unwrap_or_default())
                        .collect();
                    Ok(lines.join("\n"))
                }
            }
        })
        .await?
        .context("audit query failed")
    }

    // ── stats() ────────────────────────────────────────────────────────────

    pub async fn stats(&self, since: Option<String>) -> Result<String> {
        let db = self.conn_ref().clone();
        // Read outside the blocking closure: a lost write leaves no row, so the
        // counters below cannot reveal it. This is the only place it shows up.
        let write_failures = self.write_failures();
        let last_write_error = self.last_write_error();
        tokio::task::spawn_blocking(move || -> Result<String> {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());

            let (total, succeeded): (i64, i64) = if let Some(ref s) = since {
                (
                    conn.query_row("SELECT COUNT(*) FROM audit_events WHERE timestamp >= ?1", [s.as_str()], |r| r.get(0))?,
                    conn.query_row("SELECT COUNT(*) FROM audit_events WHERE success = 1 AND timestamp >= ?1", [s.as_str()], |r| r.get(0))?,
                )
            } else {
                (
                    conn.query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))?,
                    conn.query_row("SELECT COUNT(*) FROM audit_events WHERE success = 1", [], |r| r.get(0))?,
                )
            };

            let success_rate = if total > 0 {
                format!("{:.1}%", succeeded as f64 / total as f64 * 100.0)
            } else {
                "N/A".to_string()
            };

            let avg_duration: f64 = conn.query_row(
                "SELECT COALESCE(AVG(duration_ms), 0) FROM audit_events",
                [],
                |row| row.get(0),
            )?;

            let mut output = String::new();
            output.push_str(&format!("Total events:     {}\n", total));
            output.push_str(&format!("Success rate:     {}\n", success_rate));

            // Top hosts
            let mut stmt = conn.prepare(
                "SELECT host_name, COUNT(*) AS cnt FROM audit_events
                 GROUP BY host_name ORDER BY cnt DESC LIMIT 3",
            )?;
            let top_hosts: Vec<(String, i64)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect();
            if !top_hosts.is_empty() {
                output.push_str(&format!(
                    "Top hosts:        {}\n",
                    top_hosts
                        .iter()
                        .map(|(h, c)| format!("{h} ({c})"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            // Top actions
            let mut stmt = conn.prepare(
                "SELECT action, COUNT(*) AS cnt FROM audit_events
                 GROUP BY action ORDER BY cnt DESC LIMIT 5",
            )?;
            let top_actions: Vec<(String, i64)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect();
            if !top_actions.is_empty() {
                output.push_str(&format!(
                    "Top actions:      {}\n",
                    top_actions
                        .iter()
                        .map(|(a, c)| format!("{a} ({c})"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            // Top agents
            let mut stmt = conn.prepare(
                "SELECT agent_name, COUNT(*) AS cnt FROM audit_events
                 GROUP BY agent_name ORDER BY cnt DESC LIMIT 3",
            )?;
            let top_agents: Vec<(String, i64)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect();
            if !top_agents.is_empty() {
                output.push_str(&format!(
                    "Top agents:       {}\n",
                    top_agents
                        .iter()
                        .map(|(a, c)| format!("{a} ({c})"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            output.push_str(&format!("Avg duration:     {:.0}ms\n", avg_duration));

            let failed: i64 = total - succeeded;
            output.push_str(&format!("Failed events:    {}\n", failed));
            if failed > 0 {
                let latest_failure: String = conn
                    .query_row(
                        "SELECT COALESCE(action || ' on ' || host_name || '/' || COALESCE(pane_id, 'N/A')
                         || ' — ' || timestamp || ' — ' || COALESCE(error_message, 'unknown error'), 'none')
                         FROM audit_events WHERE success = 0
                         ORDER BY timestamp DESC LIMIT 1",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap_or_else(|_| "none".to_string());
                output.push_str(&format!("  Latest failure: {}\n", latest_failure));
            }

            if write_failures > 0 {
                output.push_str(&format!(
                    "\nAUDIT WRITE FAILURES: {write_failures} (since startup)\n                       Operations that ran without being recorded. The chain still \
                     verifies — a missing event is a gap, not a break.\n                       Last error: {}\n",
                    last_write_error.as_deref().unwrap_or("unknown")
                ));
            }

            Ok(output)
        })
        .await?
        .context("audit stats failed")
    }
}

// ── format_table() ─────────────────────────────────────────────────────────

/// Truncate by characters, not bytes: a label or command containing CJK would
/// otherwise panic when the byte cut lands inside a multi-byte character.
fn ellipsis(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let kept: String = value.chars().take(max_chars - 1).collect();
    format!("{kept}…")
}

/// Principal name → display label, for the WHO column. Best-effort: the policy
/// tables may not exist yet (a fresh audit-only database), and a missing label
/// must never stop an operator from reading the log.
fn display_labels(conn: &rusqlite::Connection) -> std::collections::HashMap<String, String> {
    let mut labels = std::collections::HashMap::new();
    let Ok(mut stmt) =
        conn.prepare("SELECT name, display_name FROM principals WHERE display_name IS NOT NULL")
    else {
        return labels;
    };
    if let Ok(rows) = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    }) {
        for (name, label) in rows.flatten() {
            labels.insert(name, label);
        }
    }
    labels
}

fn format_table(rows: &[AuditRow], labels: &std::collections::HashMap<String, String>) -> String {
    if rows.is_empty() {
        return "No events found.".to_string();
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<6} {:<26} {:<6} {:<10} {:<22} {:<15} {:<28} {:<6} {}\n",
        "ID", "TIME", "HOST", "AGENT", "WHO", "ACTION", "DETAIL", "DUR", "OK"
    ));
    out.push_str(&"-".repeat(134));
    out.push('\n');

    for row in rows {
        let time_short = ellipsis(&row.timestamp, 26);
        let dur = if row.duration_ms > 0 {
            format!("{}ms", row.duration_ms)
        } else {
            "-".to_string()
        };
        let ok = if row.success { "✅" } else { "❌" };
        // Identity lives in its own column so it cannot crowd the command out
        // of DETAIL. `agent_name` stays the stable key (the audit chain input).
        let who = labels
            .get(&row.agent_name)
            .map(String::as_str)
            .unwrap_or("-");
        // The `auth=` marker is chain evidence, not reading material: WHO and
        // AGENT already say who acted, so show the operation itself here. The
        // marker stays in the stored detail and in --format json.
        let shown_detail = row
            .detail
            .strip_prefix("auth=oauth ")
            .or_else(|| row.detail.strip_prefix("auth=api_key "))
            .unwrap_or(&row.detail);
        out.push_str(&format!(
            "{:<6} {:<26} {:<6} {:<10} {:<22} {:<15} {:<28} {:<6} {}\n",
            row.id,
            time_short,
            ellipsis(&row.host_name, 6),
            ellipsis(&row.agent_name, 10),
            ellipsis(who, 22),
            row.action,
            ellipsis(shown_detail, 28),
            dur,
            ok
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ellipsis, format_table, AuditRow};
    use std::collections::HashMap;

    fn row(agent: &str, detail: &str) -> AuditRow {
        AuditRow {
            id: 1,
            timestamp: "2026-12-27T02:30:11+00:00".into(),
            agent_name: agent.into(),
            host_name: "tf001".into(),
            session_name: "clum".into(),
            pane_id: None,
            operation_id: None,
            action: "Exec".into(),
            detail: detail.into(),
            redacted: false,
            output_summary: None,
            success: true,
            duration_ms: 920,
            error_message: None,
        }
    }

    #[test]
    fn truncation_counts_characters_not_bytes() {
        // The old byte slice `&detail[..17]` panicked when the cut landed
        // inside a multi-byte character — reachable as soon as a label or a
        // command contained CJK.
        assert_eq!(ellipsis("密码密码密码密码", 5), "密码密码…");
        assert_eq!(ellipsis("密码", 5), "密码");
        for width in 1..40 {
            let _ = ellipsis("auth=api_key 张三（运维） systemctl restart nginx", width);
        }
    }

    #[test]
    fn command_survives_the_auth_marker_in_detail() {
        let out = format_table(
            &[row("root", "auth=api_key systemctl restart nginx")],
            &HashMap::new(),
        );
        assert!(out.contains("systemctl restart nginx"), "{out}");
    }

    #[test]
    fn who_column_shows_the_label_and_agent_stays_the_key() {
        let mut labels = HashMap::new();
        labels.insert(
            "wj3sVOBcuINLvG2VMekVQUhf".to_string(),
            "clumuser@localhost".to_string(),
        );
        let out = format_table(
            &[row(
                "wj3sVOBcuINLvG2VMekVQUhf",
                "auth=oauth systemctl restart nginx",
            )],
            &labels,
        );
        assert!(out.contains("WHO"), "{out}");
        assert!(out.contains("clumuser@localhost"), "{out}");
        assert!(out.contains("systemctl restart nginx"), "{out}");
    }

    #[tokio::test]
    async fn marker_is_kept_in_storage_and_json_but_not_in_the_table() {
        // The marker is chain evidence: it must survive in the row and in the
        // machine-readable output even though the table hides it for readability.
        let db = super::super::AuditDb::open_in_memory().unwrap();
        db.log(clum_core::types::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            agent_name: "root".into(),
            host_name: "tf001".into(),
            session_name: "clum".into(),
            pane_id: None,
            operation_id: None,
            action: clum_core::types::AuditAction::Exec,
            detail: "auth=api_key df -h".into(),
            redacted: false,
            output_summary: None,
            success: true,
            duration_ms: 10,
            error_message: None,
        })
        .await;
        let params = super::QueryParams {
            host: None,
            action: None,
            agent: None,
            since: None,
            until: None,
            success: None,
            limit: None,
            host_names: None,
        };
        let table = db
            .query(
                super::QueryParams {
                    host: None,
                    action: None,
                    agent: None,
                    since: None,
                    until: None,
                    success: None,
                    limit: None,
                    host_names: None,
                },
                super::OutputFormat::Table,
            )
            .await
            .unwrap();
        assert!(table.contains("df -h"), "{table}");
        assert!(!table.contains("auth=api_key"), "{table}");
        let json = db.query(params, super::OutputFormat::Json).await.unwrap();
        assert!(json.contains("auth=api_key df -h"), "{json}");
    }

    #[tokio::test]
    async fn who_column_is_joined_from_the_principals_table() {
        // End-to-end through the real query path: the label must come from
        // `principals`, not from anything written into the audit row.
        let db = super::super::AuditDb::open_in_memory().unwrap();
        {
            let conn = db.conn_ref().lock().unwrap();
            conn.execute_batch(
                "CREATE TABLE principals (id TEXT PRIMARY KEY, kind TEXT, name TEXT UNIQUE,
                     status TEXT, created_at TEXT, display_name TEXT);
                 INSERT INTO principals VALUES ('p1','api_key','ci','active','2026-01-01','发布机器人');",
            )
            .unwrap();
        }
        db.log(clum_core::types::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            agent_name: "ci".into(),
            host_name: "tf001".into(),
            session_name: "clum".into(),
            pane_id: None,
            operation_id: None,
            action: clum_core::types::AuditAction::Exec,
            detail: "auth=api_key systemctl restart nginx".into(),
            redacted: false,
            output_summary: None,
            success: true,
            duration_ms: 920,
            error_message: None,
        })
        .await;
        let table = db
            .query(
                super::QueryParams {
                    host: None,
                    action: None,
                    agent: None,
                    since: None,
                    until: None,
                    success: None,
                    limit: None,
                    host_names: None,
                },
                super::OutputFormat::Table,
            )
            .await
            .unwrap();
        assert!(table.contains("发布机器人"), "{table}");
        assert!(table.contains("systemctl restart nginx"), "{table}");
        assert!(!table.contains("auth=api_key"), "{table}");
        // The chain must still verify: nothing about the display path may
        // alter what was stored.
        assert!(db.verify_chain().await.unwrap().ok);
    }

    #[test]
    fn unlabelled_principal_renders_a_dash_not_a_panic() {
        let out = format_table(&[row("root", "auth=api_key df -h")], &HashMap::new());
        assert!(out.contains("df -h"), "{out}");
        assert!(out.contains('-'), "{out}");
    }
}
