use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context};
use oatmeal_core::cache_key::{compute_runtime_fingerprint, sha256_hex, RuntimeJar, RuntimeRecord};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSpec {
    image: String,
    abi: String,
    instruction_set: String,
    instruction_features: String,
    root: String,
    boot_art_rel: String,
    boot_oat_rel: String,
    dex2oat_rel: String,
    runtime_jars: Vec<RuntimeJarSpec>,
    filters: Vec<String>,
    class_loader_context: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeJarSpec {
    name: String,
    path: String,
}

async fn file_sha_size(path: &Path) -> anyhow::Result<(String, u64)> {
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("read runtime file {}", path.display()))?;
    Ok((sha256_hex(&bytes), bytes.len() as u64))
}

async fn load_one(path: &Path, base: &Path) -> anyhow::Result<RuntimeRecord> {
    let data = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("read runtime spec {}", path.display()))?;
    let spec: RuntimeSpec = serde_json::from_str(&data)
        .with_context(|| format!("parse runtime spec {}", path.display()))?;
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

/// Loads all `*.json` runtime specs from the configured runtimes directory.
pub async fn load_catalog(dir: &Path) -> anyhow::Result<Vec<RuntimeRecord>> {
    let mut out = Vec::new();
    let mut rd = tokio::fs::read_dir(dir)
        .await
        .with_context(|| format!("read runtimes dir {}", dir.display()))?;
    while let Some(entry) = rd.next_entry().await? {
        let p = entry.path();
        // ConfigMap/Secret volume entries are symlinks; follow to the real file.
        if p.extension().and_then(|e| e.to_str()) == Some("json")
            && tokio::fs::metadata(&p)
                .await
                .map(|m| m.is_file())
                .unwrap_or(false)
        {
            out.push(load_one(&p, dir).await?);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("no runtime specs found in {}", dir.display()));
    }
    Ok(out)
}

pub async fn sync_catalog(pool: &sqlx::PgPool, runtimes: &[RuntimeRecord]) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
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
    tx.commit().await?;
    Ok(())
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
