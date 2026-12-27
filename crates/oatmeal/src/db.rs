use std::time::Duration;

use anyhow::{anyhow, Context};
use oatmeal_core::config::Config;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;

pub async fn connect_with_retry(cfg: &Config) -> anyhow::Result<PgPool> {
    let opts: PgConnectOptions = cfg
        .database_url
        .parse::<PgConnectOptions>()
        .context("invalid OATMEAL_DATABASE_URL")?
        .application_name(&cfg.db_app_name);
    let pool_opts = PgPoolOptions::new()
        .min_connections(cfg.db_pool_min_size.max(1))
        .max_connections(cfg.db_pool_max_size)
        .acquire_timeout(Duration::from_secs(cfg.db_acquire_timeout_seconds));
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(cfg.db_startup_timeout_seconds);
    let mut delay = cfg.db_retry_base_ms;
    loop {
        let attempt = tokio::time::timeout(
            Duration::from_secs(cfg.db_connect_timeout_seconds),
            pool_opts.clone().connect_with(opts.clone()),
        )
        .await;
        match attempt {
            Ok(Ok(pool)) => {
                if let Err(e) = sqlx::query("SELECT 1").execute(&pool).await {
                    tracing::warn!(error = %e, "database ping failed");
                } else {
                    return Ok(pool);
                }
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "database connect failed, retrying"),
            Err(_) => tracing::warn!("database connect timed out, retrying"),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(anyhow!(
                "could not connect to PostgreSQL within OATMEAL_DB_STARTUP_TIMEOUT_SECONDS"
            ));
        }
        tokio::time::sleep(Duration::from_millis(delay)).await;
        delay = (delay * 2).min(cfg.db_retry_max_ms).max(1);
    }
}

pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::migrate!("../../migrations")
        .run(pool)
        .await
        .context("database migration failed")?;
    Ok(())
}

pub async fn schema_version(pool: &PgPool) -> anyhow::Result<i64> {
    let row: (i64,) =
        sqlx::query_as("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success")
            .fetch_one(pool)
            .await?;
    Ok(row.0)
}

pub async fn check_ready(pool: &PgPool, cfg: &Config) -> Result<(), String> {
    tokio::time::timeout(
        Duration::from_secs(cfg.db_statement_timeout_seconds.max(1)),
        async {
            sqlx::query("SELECT 1")
                .execute(pool)
                .await
                .map_err(|e| format!("db ping: {e}"))?;
            let version = schema_version(pool)
                .await
                .map_err(|e| format!("schema version: {e}"))?;
            if version != cfg.db_schema_version {
                return Err(format!(
                    "schema version {version} does not match expected {}",
                    cfg.db_schema_version
                ));
            }
            Ok(())
        },
    )
    .await
    .map_err(|_| "database readiness timeout".to_string())?
}
