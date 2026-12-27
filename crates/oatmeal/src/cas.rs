use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{anyhow, Context};
use oatmeal_core::config::{CasBackend, Config};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

pub struct Cas {
    root: PathBuf,
    staging: PathBuf,
    fsync: bool,
    seq: AtomicU64,
}

impl Cas {
    pub async fn new(cfg: &Config) -> anyhow::Result<Self> {
        if cfg.cas_backend != CasBackend::Filesystem {
            return Err(anyhow!("OATMEAL_CAS_BACKEND=s3 is not implemented in this build"));
        }
        if cfg.cas_root.as_os_str().is_empty() || cfg.cas_staging_root.as_os_str().is_empty() {
            return Err(anyhow!("OATMEAL_CAS_ROOT and OATMEAL_CAS_STAGING_ROOT are required"));
        }
        fs::create_dir_all(&cfg.cas_root).await.with_context(|| format!("create CAS root {}", cfg.cas_root.display()))?;
        fs::create_dir_all(&cfg.cas_staging_root)
            .await
            .with_context(|| format!("create CAS staging root {}", cfg.cas_staging_root.display()))?;
        Ok(Self {
            root: cfg.cas_root.clone(),
            staging: cfg.cas_staging_root.clone(),
            fsync: cfg.cas_fsync,
            seq: AtomicU64::new(0),
        })
    }

    pub fn blob_key(sha256: &str) -> String {
        format!("blobs/{}/{}/{}", &sha256[0..2], &sha256[2..4], sha256)
    }

    pub fn artifact_key(cache_key: &str) -> String {
        format!("artifacts/{}/{}/{}.tar.zst", &cache_key[0..2], &cache_key[2..4], cache_key)
    }

    pub fn blob_path(&self, sha256: &str) -> PathBuf {
        self.root.join(Self::blob_key(sha256))
    }

    pub fn artifact_path(&self, cache_key: &str) -> PathBuf {
        self.root.join(Self::artifact_key(cache_key))
    }

    /// Creates a unique staging file path in the configured staging root.
    pub async fn new_staging_file(&self, prefix: &str) -> anyhow::Result<(String, fs::File)> {
        let id = format!(
            "{}-{}-{}-{}",
            prefix,
            std::process::id(),
            Uuid::now_v7(),
            self.seq.fetch_add(1, Ordering::Relaxed)
        );
        let name = format!("{id}.tmp");
        let path = self.staging.join(&name);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
            .with_context(|| format!("create staging file {}", path.display()))?;
        Ok((name, file))
    }

    pub async fn staging_path(&self, name: &str) -> PathBuf {
        self.staging.join(name)
    }

    pub async fn finish_file(&self, mut file: fs::File) -> anyhow::Result<()> {
        file.flush().await?;
        if self.fsync {
            file.sync_all().await?;
        }
        Ok(())
    }

    async fn sync_parent_dir(path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent).await {
                let _ = dir.sync_all().await;
            }
        }
        Ok(())
    }

    /// Atomically publishes a staging file at a content-addressed target.
    pub async fn publish_file(&self, staging_name: &str, final_path: &Path) -> anyhow::Result<()> {
        let src = self.staging_path(staging_name).await;
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).await.with_context(|| format!("create CAS dir {}", parent.display()))?;
        }
        if fs::try_exists(final_path).await.unwrap_or(false) {
            let _ = fs::remove_file(&src).await;
            return Ok(());
        }
        fs::rename(&src, final_path)
            .await
            .with_context(|| format!("publish {} -> {}", src.display(), final_path.display()))?;
        if self.fsync {
            Self::sync_parent_dir(final_path).await?;
        }
        Ok(())
    }

    pub async fn publish_blob(&self, staging_name: &str, sha256: &str) -> anyhow::Result<()> {
        let final_path = self.blob_path(sha256);
        self.publish_file(staging_name, &final_path).await
    }

    pub async fn publish_artifact(&self, staging_name: &str, cache_key: &str) -> anyhow::Result<()> {
        let final_path = self.artifact_path(cache_key);
        self.publish_file(staging_name, &final_path).await
    }

    pub async fn ensure_blob_removed(&self, sha256: &str) -> anyhow::Result<()> {
        let p = self.blob_path(sha256);
        match fs::remove_file(&p).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("remove blob {}", p.display())),
        }
    }

    pub async fn ensure_artifact_removed(&self, key: &str) -> anyhow::Result<()> {
        let p = self.artifact_path(key);
        match fs::remove_file(&p).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("remove artifact {}", p.display())),
        }
    }

    pub async fn blob_metadata_size(&self, sha256: &str) -> Option<u64> {
        let p = self.blob_path(sha256);
        fs::metadata(p).await.ok().map(|m| m.len())
    }

    pub async fn artifact_size(&self, key: &str) -> Option<u64> {
        let p = self.artifact_path(key);
        fs::metadata(p).await.ok().map(|m| m.len())
    }

    pub async fn read_blob(&self, sha256: &str) -> anyhow::Result<Vec<u8>> {
        let p = self.blob_path(sha256);
        fs::read(&p).await.with_context(|| format!("read blob {}", p.display()))
    }

    pub async fn probe(&self) -> Result<(), String> {
        let (name, mut file) = self.new_staging_file("probe").await.map_err(|e| e.to_string())?;
        file.write_all(b"probe").await.map_err(|e| e.to_string())?;
        file.flush().await.map_err(|e| e.to_string())?;
        drop(file);
        let p = self.staging_path(&name).await;
        fs::remove_file(&p).await.map_err(|e| e.to_string())?;
        if !fs::try_exists(&self.root).await.unwrap_or(false) {
            return Err("CAS root missing".into());
        }
        Ok(())
    }
}
