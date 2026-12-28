use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use oatmeal_core::cache_key::{compute_runtime_fingerprint, sha256_hex, RuntimeJar, RuntimeRecord};
use oatmeal_core::config::Config;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSpec {
    pub image: String,
    pub abi: String,
    pub instruction_set: String,
    pub instruction_features: String,
    pub root: String,
    pub boot_art_rel: String,
    pub boot_oat_rel: String,
    pub dex2oat_rel: String,
    pub runtime_jars: Vec<RuntimeJarSpec>,
    pub filters: Vec<String>,
    pub class_loader_context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeJarSpec {
    pub name: String,
    pub path: String,
}

impl RuntimeSpec {
    /// The fixed WebOS-ATL armel runtime contract, with a caller-chosen image name and root.
    pub fn for_atl(image: impl Into<String>, root: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            abi: "armeabi-v7a".into(),
            instruction_set: "arm".into(),
            instruction_features: "-div,-atomic_ldrd_strd,-armv8a".into(),
            root: root.into(),
            boot_art_rel: "lib/java/dex/art/oat/arm/boot.art".into(),
            boot_oat_rel: "lib/java/dex/art/oat/arm/boot.oat".into(),
            dex2oat_rel: "bin/dex2oat-nr".into(),
            runtime_jars: vec![
                RuntimeJarSpec {
                    name: "api-impl.jar".into(),
                    path: "lib/java/dex/android_translation_layer/api-impl.jar".into(),
                },
                RuntimeJarSpec {
                    name: "ghax.jar".into(),
                    path: "lib/java/dex/android_translation_layer/ghax.jar".into(),
                },
                RuntimeJarSpec {
                    name: "gstub.jar".into(),
                    path: "lib/java/dex/android_translation_layer/gstub.jar".into(),
                },
            ],
            filters: vec!["verify".into(), "speed-profile".into()],
            class_loader_context: "PCL[ghax.jar];PCL[api-impl.jar]".into(),
        }
    }
}

fn safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let p = Path::new(rel);
    !p.is_absolute()
        && !p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

async fn file_sha_size(path: &Path) -> anyhow::Result<(String, u64)> {
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("read runtime file {}", path.display()))?;
    Ok((sha256_hex(&bytes), bytes.len() as u64))
}

pub async fn load_one(path: &Path, base: &Path) -> anyhow::Result<RuntimeRecord> {
    let data = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("read runtime spec {}", path.display()))?;
    let spec: RuntimeSpec = serde_json::from_str(&data)
        .with_context(|| format!("parse runtime spec {}", path.display()))?;
    if !safe_relative_path(&spec.boot_art_rel)
        || !safe_relative_path(&spec.boot_oat_rel)
        || !safe_relative_path(&spec.dex2oat_rel)
        || spec
            .runtime_jars
            .iter()
            .any(|j| !safe_relative_path(&j.path))
    {
        return Err(anyhow!(
            "runtime spec {} contains an invalid relative path",
            path.display()
        ));
    }
    let root = if Path::new(&spec.root).is_absolute() {
        PathBuf::from(&spec.root)
    } else {
        base.join(&spec.root)
    };
    let boot_art = root.join(&spec.boot_art_rel);
    let boot_oat = root.join(&spec.boot_oat_rel);
    let dex2oat = root.join(&spec.dex2oat_rel);
    let (boot_art_sha256, boot_art_size) = file_sha_size(&boot_art).await?;
    let (boot_oat_sha256, boot_oat_size) = file_sha_size(&boot_oat).await?;
    // hash both the dex2oat wrapper script and the ELF binary (if present) so any change invalidates.
    let dex2oat_elf = root.join("bin/.elf/dex2oat");
    let mut dex_bytes = tokio::fs::read(&dex2oat)
        .await
        .with_context(|| format!("read {}", dex2oat.display()))?;
    if let Ok(elf) = tokio::fs::read(&dex2oat_elf).await {
        dex_bytes.extend_from_slice(&elf);
    }
    let dex2oat_sha256 = sha256_hex(&dex_bytes);
    let mut runtime_jars = Vec::new();
    for j in &spec.runtime_jars {
        let p = root.join(&j.path);
        let (sha, size) = file_sha_size(&p).await?;
        runtime_jars.push(RuntimeJar {
            name: j.name.clone(),
            sha256: sha,
            size,
        });
    }
    let prep_stamp = format!("{} {} {}", spec.image, boot_art_size, boot_oat_size);
    let mut rec = RuntimeRecord {
        fingerprint: String::new(),
        image: spec.image,
        abi: spec.abi,
        instruction_set: spec.instruction_set,
        instruction_features: spec.instruction_features,
        prep_stamp,
        boot_art_sha256,
        boot_oat_sha256,
        dex2oat_sha256,
        runtime_jars,
        filters: spec.filters,
        class_loader_context: spec.class_loader_context,
        source_path: root.to_string_lossy().to_string(),
        root: root.to_string_lossy().to_string(),
    };
    if rec.filters.is_empty() {
        return Err(anyhow!("runtime spec {} has no filters", path.display()));
    }
    rec.fingerprint = compute_runtime_fingerprint(&rec);
    Ok(rec)
}

async fn scan_spec_dir(
    dir: &Path,
    optional: bool,
    out: &mut BTreeMap<String, RuntimeRecord>,
) -> anyhow::Result<()> {
    let mut rd = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(
                anyhow::Error::new(e).context(format!("read runtimes dir {}", dir.display()))
            )
        }
    };
    while let Some(entry) = rd.next_entry().await? {
        let p = entry.path();
        // ConfigMap/Secret volume entries are symlinks; follow to the real file.
        if p.extension().and_then(|e| e.to_str()) == Some("json")
            && tokio::fs::metadata(&p)
                .await
                .map(|m| m.is_file())
                .unwrap_or(false)
        {
            let rec = load_one(&p, dir).await?;
            out.insert(rec.fingerprint.clone(), rec);
        }
    }
    Ok(())
}

/// Loads runtime specs discovered from the static catalog dir and the writable runtime store dir.
/// The static directory must be readable; the store directory is optional until first use.
pub async fn load_catalog_with_store(
    runtimes_dir: &Path,
    store_dir: &Path,
) -> anyhow::Result<Vec<RuntimeRecord>> {
    let mut out = BTreeMap::new();
    scan_spec_dir(runtimes_dir, false, &mut out).await?;
    scan_spec_dir(store_dir, true, &mut out).await?;
    if out.is_empty() {
        return Err(anyhow!(
            "no runtime specs found in {} or {}",
            runtimes_dir.display(),
            store_dir.display()
        ));
    }
    Ok(out.into_values().collect())
}

#[derive(Debug, Default, Clone)]
pub struct CatalogSync {
    pub active: Vec<String>,
    pub added: Vec<String>,
    pub disabled: Vec<String>,
}

pub async fn sync_catalog(
    pool: &sqlx::PgPool,
    runtimes: &[RuntimeRecord],
) -> anyhow::Result<CatalogSync> {
    let mut tx = pool.begin().await?;
    let before: Vec<String> = sqlx::query_scalar(
        "SELECT fingerprint FROM runtimes WHERE status='active' ORDER BY fingerprint",
    )
    .fetch_all(&mut *tx)
    .await?;
    for r in runtimes {
        let jars = serde_json::to_value(&r.runtime_jars)?;
        sqlx::query(
            "INSERT INTO runtimes (fingerprint, image, abi, instruction_set, instruction_features, prep_stamp,
                                   boot_art_sha256, boot_oat_sha256, dex2oat_sha256, runtime_jars, filters,
                                   class_loader_context, status, source_path, verified_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'active',$13,clock_timestamp())
             ON CONFLICT (fingerprint) DO UPDATE SET
               image=EXCLUDED.image, abi=EXCLUDED.abi, instruction_set=EXCLUDED.instruction_set,
               instruction_features=EXCLUDED.instruction_features, prep_stamp=EXCLUDED.prep_stamp,
               boot_art_sha256=EXCLUDED.boot_art_sha256, boot_oat_sha256=EXCLUDED.boot_oat_sha256,
               dex2oat_sha256=EXCLUDED.dex2oat_sha256, runtime_jars=EXCLUDED.runtime_jars,
               filters=EXCLUDED.filters, class_loader_context=EXCLUDED.class_loader_context,
               status='active', source_path=EXCLUDED.source_path, verified_at=clock_timestamp()",
        )
        .bind(&r.fingerprint)
        .bind(&r.image)
        .bind(&r.abi)
        .bind(&r.instruction_set)
        .bind(&r.instruction_features)
        .bind(&r.prep_stamp)
        .bind(&r.boot_art_sha256)
        .bind(&r.boot_oat_sha256)
        .bind(&r.dex2oat_sha256)
        .bind(&jars)
        .bind(&r.filters)
        .bind(&r.class_loader_context)
        .bind(&r.root)
        .execute(&mut *tx)
        .await?;
    }
    // disable runtime rows no longer present in the catalog
    if runtimes.is_empty() {
        sqlx::query("UPDATE runtimes SET status='disabled'")
            .execute(&mut *tx)
            .await?;
    } else {
        let fps: Vec<&str> = runtimes.iter().map(|r| r.fingerprint.as_str()).collect();
        sqlx::query("UPDATE runtimes SET status='disabled' WHERE NOT (fingerprint = ANY($1))")
            .bind(&fps)
            .execute(&mut *tx)
            .await?;
    }
    let active: Vec<String> = runtimes
        .iter()
        .map(|r| r.fingerprint.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let before_set: std::collections::BTreeSet<&String> = before.iter().collect();
    let active_set: std::collections::BTreeSet<&String> = active.iter().collect();
    let added = active
        .iter()
        .filter(|fp| !before_set.contains(*fp))
        .cloned()
        .collect();
    let disabled = before
        .iter()
        .filter(|fp| !active_set.contains(*fp))
        .cloned()
        .collect();
    tx.commit().await?;
    Ok(CatalogSync {
        active,
        added,
        disabled,
    })
}

pub async fn refresh_catalog(pool: &sqlx::PgPool, cfg: &Config) -> anyhow::Result<CatalogSync> {
    let catalog = load_catalog_with_store(&cfg.runtimes_dir, &cfg.runtime_store_dir).await?;
    sync_catalog(pool, &catalog).await
}

/// Spawns the periodic filesystem discovery loop for runtime specs (static + store dirs).
pub fn spawn_discovery(cfg: Arc<Config>, pool: sqlx::PgPool) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(cfg.runtime_discovery_interval_seconds));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Startup already synced the catalog; consume the immediate first tick.
        interval.tick().await;
        loop {
            interval.tick().await;
            match refresh_catalog(&pool, &cfg).await {
                Ok(sync) => {
                    if !sync.added.is_empty() || !sync.disabled.is_empty() {
                        tracing::info!(
                            event = "runtime.refresh",
                            active = sync.active.len(),
                            added = ?sync.added,
                            disabled = ?sync.disabled,
                            "runtime catalog refreshed"
                        );
                    } else {
                        tracing::debug!(active = sync.active.len(), "runtime catalog unchanged");
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "runtime catalog refresh failed; keeping the previous catalog"
                    );
                }
            }
        }
    })
}

pub async fn fetch_runtime(
    pool: &sqlx::PgPool,
    fingerprint: &str,
) -> anyhow::Result<Option<RuntimeRecord>> {
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        serde_json::Value,
        Vec<String>,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT fingerprint, image, abi, instruction_set, instruction_features, prep_stamp,
                boot_art_sha256, boot_oat_sha256, dex2oat_sha256, runtime_jars, filters,
                class_loader_context, source_path
         FROM runtimes WHERE fingerprint=$1 AND status='active'",
    )
    .bind(fingerprint)
    .fetch_optional(pool)
    .await?;
    row.map(|r| -> anyhow::Result<RuntimeRecord> {
        let jars: Vec<RuntimeJar> = serde_json::from_value(r.9)?;
        Ok(RuntimeRecord {
            fingerprint: r.0,
            image: r.1,
            abi: r.2,
            instruction_set: r.3,
            instruction_features: r.4,
            prep_stamp: r.5,
            boot_art_sha256: r.6,
            boot_oat_sha256: r.7,
            dex2oat_sha256: r.8,
            runtime_jars: jars,
            filters: r.10,
            class_loader_context: r.11,
            source_path: r.12.clone(),
            root: r.12,
        })
    })
    .transpose()
}
