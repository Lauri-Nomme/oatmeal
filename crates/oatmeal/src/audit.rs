use serde_json::Value;
use sqlx::Postgres;

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub request_id: Option<String>,
    pub actor: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub outcome: String,
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
    pub details: Value,
}

/// Inserts an audit row using the supplied executor (pool or transaction) so mutations can keep
/// audit and state changes in one database transaction. Details are bounded to configured bytes.
pub async fn write_audit<'e, E>(
    executor: E,
    max_detail_bytes: usize,
    entry: AuditEntry,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let mut details = entry.details;
    let mut serialized = serde_json::to_string(&details).unwrap_or_else(|_| "{}".into());
    if serialized.len() > max_detail_bytes {
        details = serde_json::json!({"truncated": true, "preview": serialized.chars().take(max_detail_bytes.saturating_sub(64)).collect::<String>()});
        serialized = serde_json::to_string(&details).unwrap_or_else(|_| "{}".into());
        let _ = serialized;
    }
    let ip = entry
        .source_ip
        .as_deref()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .map(|a| a.to_string());
    sqlx::query(
        "INSERT INTO audit_log (request_id, actor, action, resource_type, resource_id, outcome,
                                source_ip, user_agent, details)
         VALUES ($1,$2,$3,$4,$5,$6,$7::text::inet,$8,$9)",
    )
    .bind(entry.request_id)
    .bind(entry.actor)
    .bind(entry.action)
    .bind(entry.resource_type)
    .bind(entry.resource_id)
    .bind(entry.outcome)
    .bind(ip)
    .bind(entry.user_agent)
    .bind(details)
    .execute(executor)
    .await?;
    Ok(())
}

fn month_start(year: i32, month: u32, offset: i32) -> chrono::DateTime<chrono::Utc> {
    let total = year * 12 + (month as i32 - 1) + offset;
    let y = total.div_euclid(12);
    let m = (total.rem_euclid(12) + 1) as u32;
    chrono::Utc
        .with_ymd_and_hms(y, m, 1, 0, 0, 0)
        .single()
        .expect("valid month start")
}

use chrono::{Datelike, TimeZone};

/// Creates monthly audit_log partitions for the current month and configured months ahead, and
/// drops partitions entirely older than the configured retention. Errors are non-fatal if the
/// service role lacks DDL privileges (warned, writes still land in the default partition).
pub async fn ensure_partitions(pool: &sqlx::PgPool, cfg: &oatmeal_core::config::Config) {
    let now = chrono::Utc::now();
    let ahead = cfg.audit_partitions_ahead as i32;
    for offset in 0..=ahead {
        let start = month_start(now.year(), now.month(), offset);
        let end = month_start(now.year(), now.month(), offset + 1);
        let name = format!("audit_log_{:04}{:02}", start.year(), start.month());
        let sql = format!(
            "CREATE TABLE IF NOT EXISTS \"{name}\" PARTITION OF audit_log FOR VALUES FROM ('{}') TO ('{}')",
            start.format("%Y-%m-%d %H:%M:%S%:z"),
            end.format("%Y-%m-%d %H:%M:%S%:z")
        );
        if let Err(e) = sqlx::query(&sql).execute(pool).await {
            tracing::warn!(error = %e, partition = %name, "could not create audit partition");
        }
    }
    let cutoff = now - chrono::Duration::days(cfg.audit_retention_days as i64);
    let names: Result<Vec<(String,)>, _> = sqlx::query_as(
        "SELECT c.relname FROM pg_inherits i
         JOIN pg_class c ON c.oid = i.inhrelid
         JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relname = 'audit_log'",
    )
    .fetch_all(pool)
    .await;
    if let Ok(rows) = names {
        for (name,) in rows {
            let Some(rest) = name.strip_prefix("audit_log_") else {
                continue;
            };
            if rest.len() != 6 || !rest.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let year: i32 = rest[..4].parse().unwrap_or(0);
            let month: u32 = rest[4..].parse().unwrap_or(0);
            if !(1..=12).contains(&month) {
                continue;
            }
            let start = month_start(year, month, 0);
            let end = month_start(year, month, 1);
            if end <= cutoff && year > 0 {
                let sql = format!("DROP TABLE IF EXISTS \"{name}\"");
                if let Err(e) = sqlx::query(&sql).execute(pool).await {
                    tracing::warn!(error = %e, partition = %name, "could not drop expired audit partition");
                } else {
                    tracing::info!(partition = %name, "dropped expired audit partition");
                }
            }
            let _ = start;
        }
    }
}
