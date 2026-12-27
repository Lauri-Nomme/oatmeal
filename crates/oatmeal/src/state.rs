use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Context};
use oatmeal_core::auth::{parse_token_file, Actor};
use oatmeal_core::config::{AuthMode, Config};
use sqlx::PgPool;
use tokio::sync::Semaphore;

use crate::cas::Cas;
use crate::metrics::Metrics;
use crate::runtime;
use crate::signing::ArtifactSigner;

pub struct AppState {
    pub cfg: Arc<Config>,
    pub pool: PgPool,
    pub cas: Arc<Cas>,
    pub tokens: Arc<BTreeMap<String, Actor>>,
    pub upload_slots: Arc<Semaphore>,
    pub metrics: Arc<Metrics>,
    pub signer: Option<Arc<ArtifactSigner>>,
}

impl AppState {
    pub async fn new(
        cfg: Config,
        pool: PgPool,
        cas: Cas,
        metrics: Arc<Metrics>,
        signer: Option<Arc<ArtifactSigner>>,
    ) -> anyhow::Result<Arc<Self>> {
        let tokens = match cfg.auth_mode {
            AuthMode::Bearer => {
                let data = tokio::fs::read_to_string(&cfg.auth_tokens_file)
                    .await
                    .with_context(|| {
                        format!("read token file {}", cfg.auth_tokens_file.display())
                    })?;
                let meta = tokio::fs::metadata(&cfg.auth_tokens_file).await?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o007 != 0 {
                        tracing::warn!(mode = %format!("{mode:o}"), "token file is world-accessible; expected 0600/0640");
                    }
                }
                parse_token_file(&data, &cfg.auth_admin_actors).context("parse auth token file")?
            }
            AuthMode::MtlsProxy => {
                return Err(anyhow!(
                    "OATMEAL_AUTH_MODE=mtls-proxy is not implemented in this build"
                ));
            }
        };

        let catalog = runtime::load_catalog(&cfg.runtimes_dir).await?;
        runtime::sync_catalog(&pool, &catalog).await?;
        tracing::info!(count = catalog.len(), "runtime catalog loaded");

        let upload_slots = Arc::new(Semaphore::new(cfg.max_concurrent_uploads));
        Ok(Arc::new(Self {
            upload_slots,
            metrics,
            signer,
            tokens: Arc::new(tokens),
            cfg: Arc::new(cfg),
            pool,
            cas: Arc::new(cas),
        }))
    }
}
