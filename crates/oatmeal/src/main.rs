mod api;
mod apk;
mod audit;
mod cas;
mod db;
mod error;
mod gc;
mod logging;
mod metrics;
mod runtime;
mod runtime_install;
mod signing;
mod state;
mod worker;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use oatmeal_core::config::Config;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;

use crate::state::AppState;

pub const VERSION: &str = env!("OATMEAL_GIT_VERSION");

async fn serve(cfg: Config) -> anyhow::Result<()> {
    let _log_guard = logging::init_logging_single(&cfg)?;
    tracing::info!(
        service = "oatmeal",
        version = VERSION,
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
    let metrics = metrics::Metrics::new(&cfg);
    let _exporter = metrics::spawn_exporter(Arc::new(cfg.clone()), pool.clone(), metrics.clone());
    audit::ensure_partitions(&pool, &cfg).await;
    let signing_info = if cfg.artifact_signing_enabled {
        Some(signing::SigningInfo {
            key_id: cfg.artifact_signing_key_id.clone(),
            public_key: cfg.artifact_signing_public_key.to_ascii_lowercase(),
        })
    } else {
        None
    };
    // Only the worker role loads the private signing key; the API role only needs the public key.
    let signer = if cfg.artifact_signing_enabled && cfg.roles.worker {
        let s = signing::ArtifactSigner::load(
            &cfg.artifact_signing_key_file,
            &cfg.artifact_signing_key_id,
        )
        .map_err(|e| anyhow::anyhow!("artifact signing configuration: {e}"))?;
        if s.public_key_hex() != cfg.artifact_signing_public_key.to_ascii_lowercase() {
            return Err(anyhow::anyhow!(
                "artifact signing key file does not match OATMEAL_ARTIFACT_SIGNING_PUBLIC_KEY"
            ));
        }
        Some(Arc::new(s))
    } else {
        None
    };
    if let Some(info) = &signing_info {
        tracing::info!(
            key_id = info.key_id,
            public_key = %info.public_key,
            private_key_loaded = signer.is_some(),
            "artifact signing enabled"
        );
    }
    let state = AppState::new(
        cfg.clone(),
        pool.clone(),
        cas,
        metrics.clone(),
        signing_info,
    )
    .await?;

    let cfg_arc = Arc::new(cfg.clone());
    let discovery = runtime::spawn_discovery(cfg_arc.clone(), pool.clone());
    let workers = worker::spawn(pool.clone(), cfg_arc, state.cas.clone(), metrics, signer);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    // Health endpoints are served by every role (API and worker) for probes; the API routes
    // are only exposed publicly via the API service selector.
    let listener = tokio::net::TcpListener::bind((cfg.bind_addr, cfg.bind_port)).await?;
    tracing::info!(addr = %cfg.bind_addr, port = cfg.bind_port, "http listening");
    let app: Router = api::router(state.clone());
    let mut stop_api = shutdown_rx.clone();
    let api_handle = tokio::spawn(async move {
        let res = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stop_api.changed().await;
        })
        .await;
        if let Err(e) = res {
            tracing::error!(error = %e, "http server error");
        }
    });

    wait_for_shutdown().await;
    tracing::info!("shutdown requested");
    discovery.abort();
    let _ = shutdown_tx.send(true);
    let _ = workers.shutdown.send(true);

    let _ = tokio::time::timeout(Duration::from_secs(cfg.shutdown_grace_seconds), api_handle).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.shutdown_grace_seconds);
    for h in workers.handles {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            h.abort();
            continue;
        }
        if tokio::time::timeout(remaining, h).await.is_err() {
            break;
        }
    }
    // Drain in-flight requests handled by axum graceful shutdown above.
    let _ = shutdown_rx.changed().await;
    Ok(())
}

async fn wait_for_shutdown() {
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("install SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

async fn migrate(cfg: Config) -> anyhow::Result<()> {
    let _log_guard = logging::init_logging_single(&cfg)?;
    let pool = db::connect_with_retry(&cfg).await?;
    db::migrate(&pool).await?;
    let version = db::schema_version(&pool).await?;
    tracing::info!(
        version = VERSION,
        schema_version = version,
        "migrations applied"
    );
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    let cfg = Config::from_env()?;
    match cmd.as_str() {
        "serve" => serve(cfg).await,
        "migrate" => migrate(cfg).await,
        other => Err(anyhow::anyhow!(
            "unknown command {other:?}; expected serve|migrate"
        )),
    }
}
