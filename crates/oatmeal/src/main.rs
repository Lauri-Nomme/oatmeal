mod audit;
mod cas;
mod db;
mod error;
mod logging;
mod runtime;
mod state;

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use oatmeal_core::config::Config;
use serde_json::json;

use crate::error::ApiError;
use crate::state::AppState;

async fn health_live() -> impl IntoResponse {
    Json(json!({"status": "ok"}))
}

async fn health_ready(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut checks = serde_json::Map::new();
    let mut ok = true;

    match db::check_ready(&state.pool, &state.cfg).await {
        Ok(()) => {
            checks.insert("database".into(), json!({"ok": true}));
        }
        Err(e) => {
            ok = false;
            checks.insert("database".into(), json!({"ok": false, "error": e}));
        }
    }
    match state.cas.probe().await {
        Ok(()) => {
            checks.insert("cas".into(), json!({"ok": true}));
        }
        Err(e) => {
            ok = false;
            checks.insert("cas".into(), json!({"ok": false, "error": e}));
        }
    }
    match sqlx::query_scalar::<_, i64>("SELECT count(*) FROM runtimes WHERE status='active'")
        .fetch_one(&state.pool)
        .await
    {
        Ok(n) if n > 0 => {
            checks.insert("runtimes".into(), json!({"ok": true, "active": n}));
        }
        Ok(n) => {
            ok = false;
            checks.insert("runtimes".into(), json!({"ok": false, "error": format!("no active runtimes ({n})")}));
        }
        Err(e) => {
            ok = false;
            checks.insert("runtimes".into(), json!({"ok": false, "error": e.to_string()}));
        }
    }

    let status = if ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    let body = Json(json!({"status": if ok { "ready" } else { "not_ready" }, "checks": checks}));
    (status, body)
}

async fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health/live", get(health_live))
        .route("/health/ready", get(health_ready))
        .with_state(state)
}

async fn serve(cfg: Config) -> anyhow::Result<()> {
    let _log_guard = logging::init_logging_single(&cfg)?;
    tracing::info!(
        service = "oatmeal",
        env = %cfg.env,
        api = cfg.roles.api,
        worker = cfg.roles.worker,
        "starting oatmeal"
    );

    let pool = db::connect_with_retry(&cfg).await?;
    let version = db::schema_version(&pool).await?;
    if version != cfg.db_schema_version {
        return Err(anyhow::anyhow!(
            "database schema version {version} does not match OATMEAL_DB_SCHEMA_VERSION={}",
            cfg.db_schema_version
        ));
    }
    let cas = cas::Cas::new(&cfg).await?;
    let state = AppState::new(cfg.clone(), pool, cas).await?;

    let api_handle = if cfg.roles.api {
        let listener = tokio::net::TcpListener::bind((cfg.bind_addr, cfg.bind_port)).await?;
        tracing::info!(addr = %cfg.bind_addr, port = cfg.bind_port, "http listening");
        let router = build_router(state.clone()).await;
        Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await;
        }))
    } else {
        None
    };

    if let Some(h) = api_handle {
        let _ = h.await;
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
    Ok(())
}

async fn migrate(cfg: Config) -> anyhow::Result<()> {
    let _log_guard = logging::init_logging_single(&cfg)?;
    let pool = db::connect_with_retry(&cfg).await?;
    db::migrate(&pool).await?;
    let version = db::schema_version(&pool).await?;
    tracing::info!(schema_version = version, "migrations applied");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    let cfg = Config::from_env()?;
    match cmd.as_str() {
        "serve" => serve(cfg).await,
        "migrate" => migrate(cfg).await,
        other => Err(anyhow::anyhow!("unknown command {other:?}; expected serve|migrate")),
    }
}

// silence unused import warning until API handlers land
#[allow(dead_code)]
fn _err_ty() -> ApiError {
    ApiError::internal("unused")
}
