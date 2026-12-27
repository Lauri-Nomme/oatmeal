mod logging;

use axum::routing::get;
use axum::Router;
use oatmeal_core::config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::from_env()?;
    let _log_guard = logging::init_logging_single(&cfg)?;

    tracing::info!(
        service = "oatmeal",
        env = %cfg.env,
        api = cfg.roles.api,
        worker = cfg.roles.worker,
        "starting oatmeal (stage 1 scaffold)"
    );

    let app = Router::new().route("/health/live", get(|| async { axum::Json(serde_json::json!({"status": "ok"})) }));

    if cfg.roles.api {
        let listener = tokio::net::TcpListener::bind((cfg.bind_addr, cfg.bind_port)).await?;
        tracing::info!(addr = %cfg.bind_addr, port = cfg.bind_port, "http listening");
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
    } else {
        // Worker-only role: scaffold waits for shutdown until worker is implemented.
        let _ = tokio::signal::ctrl_c().await;
    }
    Ok(())
}
