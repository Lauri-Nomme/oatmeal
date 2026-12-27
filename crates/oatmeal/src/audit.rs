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
    let ip = entry.source_ip.as_deref().and_then(|s| s.parse::<std::net::IpAddr>().ok()).map(|a| a.to_string());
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
