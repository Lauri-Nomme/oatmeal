use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use oatmeal_core::config::Config;
use sqlx::PgPool;

use crate::audit::{ensure_partitions, write_audit, AuditEntry};
use crate::cas::Cas;
use crate::metrics::Metrics;

#[derive(Debug, Default)]
pub struct GcStats {
    pub staging_removed: u64,
    pub artifacts_deleted: u64,
    pub blobs_deleted: u64,
    pub bytes_freed: u64,
}

async fn clean_staging(cfg: &Config, cas: &Cas, dry_run: bool) -> u64 {
    let max_age = Duration::from_secs(
        cfg.gc_interval_seconds
            .max(cfg.http_write_timeout_seconds)
            .max(1),
    );
    let mut removed = 0u64;
    let Ok(mut rd) = tokio::fs::read_dir(&cfg.cas_staging_root).await else {
        return 0;
    };
    while let Ok(Some(entry)) = rd.next_entry().await {
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().ok();
        if let Some(mtime) = modified {
            if mtime.elapsed().map(|age| age > max_age).unwrap_or(false) {
                if !dry_run {
                    let _ = tokio::fs::remove_file(entry.path()).await;
                }
                removed += 1;
            }
        }
    }
    let _ = cas;
    removed
}

async fn delete_expired_artifacts(
    pool: &PgPool,
    cfg: &Config,
    cas: &Cas,
    stats: &mut GcStats,
) -> anyhow::Result<()> {
    let days = cfg.artifact_retention_days as i64;
    let rows: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT a.cache_key, a.bundle_size, a.bundle_sha256
         FROM artifacts a
         WHERE a.state = 'committed'
           AND COALESCE(a.last_access_at, a.created_at) < clock_timestamp() - ($1::bigint * interval '1 day')
           AND NOT EXISTS (SELECT 1 FROM compile_jobs j WHERE j.result_artifact_key = a.cache_key
                           AND j.state IN ('queued','leased','running'))
         ORDER BY COALESCE(a.last_access_at, a.created_at) ASC
         LIMIT 1000",
    )
    .bind(days)
    .fetch_all(pool)
    .await?;
    for (key, size, bundle_sha) in rows {
        if cfg.gc_dry_run {
            tracing::info!(cache_key = %key, size, "gc dry-run: would delete expired artifact");
            stats.artifacts_deleted += 1;
            stats.bytes_freed += size.max(0) as u64;
            continue;
        }
        sqlx::query(
            "UPDATE artifacts SET state='deleting' WHERE cache_key=$1 AND state='committed'",
        )
        .bind(&key)
        .execute(pool)
        .await?;
        if let Err(e) = cas.ensure_artifact_removed(&key).await {
            tracing::warn!(error = %e, cache_key = %key, "artifact file removal failed; will retry");
            continue;
        }
        let mut tx = pool.begin().await?;
        let deleted = sqlx::query("DELETE FROM artifacts WHERE cache_key=$1 AND state='deleting'")
            .bind(&key)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if deleted > 0 {
            let audit = AuditEntry {
                request_id: None,
                actor: "system:gc".into(),
                action: "gc.artifact_delete".into(),
                resource_type: "artifact".into(),
                resource_id: Some(key.clone()),
                outcome: "ok".into(),
                source_ip: None,
                user_agent: None,
                details: serde_json::json!({"bundle_sha256": bundle_sha, "size": size, "reason": "retention"}),
            };
            if let Err(e) = write_audit(&mut *tx, cfg.audit_max_detail_bytes, audit).await {
                tracing::error!(error = %e, "audit write failed for gc.artifact_delete");
                if cfg.audit_required {
                    return Err(e.into());
                }
            }
            tx.commit().await?;
            stats.artifacts_deleted += 1;
            stats.bytes_freed += size.max(0) as u64;
        } else {
            tx.commit().await?;
        }
    }
    Ok(())
}

async fn delete_expired_blobs(
    pool: &PgPool,
    cfg: &Config,
    cas: &Cas,
    stats: &mut GcStats,
) -> anyhow::Result<()> {
    let days = cfg.blob_retention_days as i64;
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT b.sha256, b.size
         FROM blobs b
         WHERE b.state = 'committed'
           AND COALESCE(b.last_access_at, b.committed_at) < clock_timestamp() - ($1::bigint * interval '1 day')
           AND NOT EXISTS (SELECT 1 FROM compile_jobs j
                           WHERE j.state IN ('queued','leased','running')
                             AND (j.apk_sha256 = b.sha256 OR j.profile_sha256 = b.sha256))
           AND NOT EXISTS (SELECT 1 FROM compile_jobs j
                           WHERE j.apk_sha256 = b.sha256 OR j.profile_sha256 = b.sha256)
           AND NOT EXISTS (
               SELECT 1 FROM artifacts a
               WHERE a.state IN ('committed','deleting')
                 AND (a.manifest->'app'->>'apk_sha256' = b.sha256
                      OR a.manifest->'profile'->>'sha256' = b.sha256))
         ORDER BY COALESCE(b.last_access_at, b.committed_at) ASC
         LIMIT 1000",
    )
    .bind(days)
    .fetch_all(pool)
    .await?;
    for (sha, size) in rows {
        if cfg.gc_dry_run {
            tracing::info!(sha256 = %sha, size, "gc dry-run: would delete expired blob");
            stats.blobs_deleted += 1;
            stats.bytes_freed += size.max(0) as u64;
            continue;
        }
        sqlx::query("UPDATE blobs SET state='deleting' WHERE sha256=$1 AND state='committed'")
            .bind(&sha)
            .execute(pool)
            .await?;
        if let Err(e) = cas.ensure_blob_removed(&sha).await {
            tracing::warn!(error = %e, sha256 = %sha, "blob file removal failed; will retry");
            continue;
        }
        let mut tx = pool.begin().await?;
        let deleted = match sqlx::query("DELETE FROM blobs WHERE sha256=$1 AND state='deleting'")
            .bind(&sha)
            .execute(&mut *tx)
            .await
        {
            Ok(r) => r.rows_affected(),
            Err(e) => {
                tracing::warn!(error = %e, sha256 = %sha, "blob row still referenced; reverting");
                let _ = tx.rollback().await;
                let _ = sqlx::query(
                    "UPDATE blobs SET state='committed' WHERE sha256=$1 AND state='deleting'",
                )
                .bind(&sha)
                .execute(pool)
                .await;
                continue;
            }
        };
        if deleted > 0 {
            let audit = AuditEntry {
                request_id: None,
                actor: "system:gc".into(),
                action: "gc.blob_delete".into(),
                resource_type: "blob".into(),
                resource_id: Some(sha.clone()),
                outcome: "ok".into(),
                source_ip: None,
                user_agent: None,
                details: serde_json::json!({"size": size, "reason": "retention"}),
            };
            if let Err(e) = write_audit(&mut *tx, cfg.audit_max_detail_bytes, audit).await {
                tracing::error!(error = %e, "audit write failed for gc.blob_delete");
                if cfg.audit_required {
                    return Err(e.into());
                }
            }
            tx.commit().await?;
            stats.blobs_deleted += 1;
            stats.bytes_freed += size.max(0) as u64;
        } else {
            tx.commit().await?;
        }
    }
    Ok(())
}

async fn update_inventory_gauges(pool: &PgPool, metrics: &Metrics) {
    if !metrics.enabled() {
        return;
    }
    let res: Result<(i64, i64, i64, i64), sqlx::Error> = sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM blobs WHERE state='committed')::bigint,
            (SELECT count(*) FROM artifacts WHERE state='committed')::bigint,
            (SELECT COALESCE(sum(size),0) FROM blobs WHERE state='committed')::bigint,
            (SELECT COALESCE(sum(bundle_size),0) FROM artifacts WHERE state='committed')::bigint",
    )
    .fetch_one(pool)
    .await;
    match res {
        Ok((blobs, artifacts, blob_bytes, artifact_bytes)) => {
            metrics.set_gauge("cas.blobs", blobs as f64);
            metrics.set_gauge("cas.artifacts", artifacts as f64);
            metrics.set_gauge("cas.bytes_used", (blob_bytes + artifact_bytes) as f64);
        }
        Err(e) => {
            metrics.inc("db.errors");
            tracing::warn!(error = %e, "cas inventory gauge query failed");
        }
    }
}

pub async fn run_once(
    pool: &PgPool,
    cfg: &Config,
    cas: &Cas,
    metrics: &Metrics,
) -> anyhow::Result<GcStats> {
    let mut stats = GcStats::default();
    stats.staging_removed = clean_staging(cfg, cas, cfg.gc_dry_run).await;
    // Return deleting rows first if their CAS file is already gone.
    let deleting_artifacts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT cache_key, bundle_size FROM artifacts WHERE state='deleting' LIMIT 1000",
    )
    .fetch_all(pool)
    .await?;
    for (key, size) in deleting_artifacts {
        if cas.ensure_artifact_removed(&key).await.is_ok() && !cfg.gc_dry_run {
            let res = sqlx::query("DELETE FROM artifacts WHERE cache_key=$1 AND state='deleting'")
                .bind(&key)
                .execute(pool)
                .await?;
            stats.artifacts_deleted += res.rows_affected();
            if res.rows_affected() > 0 {
                stats.bytes_freed += size.max(0) as u64;
            }
        }
    }
    let deleting_blobs: Vec<(String, i64)> =
        sqlx::query_as("SELECT sha256, size FROM blobs WHERE state='deleting' LIMIT 1000")
            .fetch_all(pool)
            .await?;
    for (sha, size) in deleting_blobs {
        if cas.ensure_blob_removed(&sha).await.is_ok() && !cfg.gc_dry_run {
            let res = sqlx::query("DELETE FROM blobs WHERE sha256=$1 AND state='deleting'")
                .bind(&sha)
                .execute(pool)
                .await?;
            stats.blobs_deleted += res.rows_affected();
            if res.rows_affected() > 0 {
                stats.bytes_freed += size.max(0) as u64;
            }
        }
    }
    delete_expired_artifacts(pool, cfg, cas, &mut stats)
        .await
        .context("gc artifacts")?;
    delete_expired_blobs(pool, cfg, cas, &mut stats)
        .await
        .context("gc blobs")?;
    if stats.bytes_freed > 0 && !cfg.gc_dry_run {
        metrics.add("cas.gc_deleted_bytes", stats.bytes_freed);
    }
    update_inventory_gauges(pool, metrics).await;
    if stats.staging_removed > 0 || stats.artifacts_deleted > 0 || stats.blobs_deleted > 0 {
        let details = serde_json::json!({
            "dry_run": cfg.gc_dry_run,
            "staging_removed": stats.staging_removed,
            "artifacts_deleted": stats.artifacts_deleted,
            "blobs_deleted": stats.blobs_deleted,
            "bytes_freed": stats.bytes_freed,
        });
        let audit = AuditEntry {
            request_id: None,
            actor: "system:gc".into(),
            action: "gc.run".into(),
            resource_type: "gc".into(),
            resource_id: None,
            outcome: "ok".into(),
            source_ip: None,
            user_agent: None,
            details,
        };
        if let Err(e) = write_audit(pool, cfg.audit_max_detail_bytes, audit).await {
            if cfg.audit_required {
                tracing::error!(error = %e, "audit write failed for gc.run");
            }
        }
        tracing::info!(
            staging_removed = stats.staging_removed,
            artifacts_deleted = stats.artifacts_deleted,
            blobs_deleted = stats.blobs_deleted,
            bytes_freed = stats.bytes_freed,
            dry_run = cfg.gc_dry_run,
            "gc pass completed"
        );
    }
    Ok(stats)
}

pub async fn loop_task(
    pool: PgPool,
    cfg: Arc<Config>,
    cas: Arc<Cas>,
    metrics: Arc<Metrics>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            break;
        }
        ensure_partitions(&pool, &cfg).await;
        if let Err(e) = run_once(&pool, &cfg, &cas, &metrics).await {
            tracing::error!(error = %e, "gc pass failed");
        }
        let wait = Duration::from_secs(cfg.gc_interval_seconds.max(1));
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
        }
    }
}
