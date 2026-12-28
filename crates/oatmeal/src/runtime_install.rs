use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, Context};
use flate2::read::GzDecoder;
use oatmeal_core::cache_key::RuntimeRecord;
use oatmeal_core::config::Config;
use sqlx::PgPool;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::runtime::{self, RuntimeSpec};

pub const WEBOS_ATL_PACKAGE: &str = "io.github.sarahahzub.webosatl";
const MAX_RUNTIME_ENTRIES: usize = 100_000;

#[derive(Debug, Error)]
pub enum InstallError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    TooLarge(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

fn internal(msg: impl Into<String>) -> InstallError {
    InstallError::Internal(anyhow!(msg.into()))
}

fn io_internal(context: &str, e: io::Error) -> InstallError {
    InstallError::Internal(anyhow!("{context}: {e}"))
}

fn invalid(msg: impl Into<String>) -> InstallError {
    InstallError::Invalid(msg.into())
}

#[derive(Debug, Clone)]
pub struct ExtractedIpk {
    pub image: String,
    pub runtime_root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct InstallOptions<'a> {
    pub qemu_arm: &'a Path,
    pub runtime_logical_root: &'a Path,
    pub max_unpacked_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct InstalledRuntime {
    pub runtime: RuntimeRecord,
    pub created: bool,
}

struct ArMember {
    offset: u64,
    size: u64,
}

fn parse_ar_members(path: &Path) -> Result<HashMap<String, ArMember>, InstallError> {
    let mut file = File::open(path).map_err(|e| io_internal("open IPK", e))?;
    let len = file
        .metadata()
        .map_err(|e| io_internal("stat IPK", e))?
        .len();
    if len < 8 {
        return Err(invalid("file is too small to be an IPK"));
    }
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|e| io_internal("read IPK header", e))?;
    if &magic != b"!<arch>\n" {
        return Err(invalid("not a Debian ar/IPK archive"));
    }
    let mut members = HashMap::new();
    let mut offset: u64 = 8;
    while offset < len {
        if len - offset < 60 {
            return Err(invalid("truncated IPK archive member header"));
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| io_internal("seek IPK header", e))?;
        let mut hdr = [0u8; 60];
        file.read_exact(&mut hdr)
            .map_err(|e| io_internal("read IPK member header", e))?;
        if &hdr[58..60] != b"`\n" {
            return Err(invalid("invalid IPK archive member header"));
        }
        let raw_name =
            std::str::from_utf8(&hdr[0..16]).map_err(|_| invalid("non-UTF-8 IPK member name"))?;
        let name = raw_name
            .trim_end_matches(' ')
            .trim_end_matches('/')
            .to_string();
        if name.is_empty() {
            return Err(invalid("empty IPK archive member name"));
        }
        let size_s = std::str::from_utf8(&hdr[48..58])
            .map_err(|_| invalid("non-ASCII IPK member size"))?
            .trim();
        let size: u64 = size_s
            .parse()
            .map_err(|_| invalid("invalid IPK archive member size"))?;
        if size > len {
            return Err(invalid("IPK archive member size exceeds file size"));
        }
        let data_offset = offset + 60;
        let end = data_offset
            .checked_add(size)
            .ok_or_else(|| invalid("IPK archive member offset overflow"))?;
        if end > len {
            return Err(invalid("IPK archive member extends past end of file"));
        }
        if members
            .insert(
                name.clone(),
                ArMember {
                    offset: data_offset,
                    size,
                },
            )
            .is_some()
        {
            return Err(invalid(format!("duplicate IPK archive member {name}")));
        }
        offset = end + (size % 2);
    }
    Ok(members)
}

fn read_control_package(path: &Path, member: &ArMember) -> Result<String, InstallError> {
    let mut file = File::open(path).map_err(|e| io_internal("open IPK", e))?;
    file.seek(SeekFrom::Start(member.offset))
        .map_err(|e| io_internal("seek IPK control archive", e))?;
    let gz = GzDecoder::new(file.take(member.size));
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| invalid(format!("invalid IPK control.tar.gz: {e}")))?;
    for entry in entries {
        let mut entry =
            entry.map_err(|e| invalid(format!("invalid IPK control.tar.gz entry: {e}")))?;
        let raw = entry
            .path()
            .map_err(|e| invalid(format!("invalid control archive path: {e}")))?
            .to_string_lossy()
            .to_string();
        let normalized = raw.trim_start_matches("./");
        if normalized == "control" {
            if !entry.header().entry_type().is_file() {
                return Err(invalid("IPK control entry is not a regular file"));
            }
            if entry.header().size().unwrap_or(u64::MAX) > 64 * 1024 {
                return Err(invalid("IPK control file is too large"));
            }
            let mut text = String::new();
            entry
                .read_to_string(&mut text)
                .map_err(|e| invalid(format!("read IPK control file: {e}")))?;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("Package:") {
                    let package = rest.trim();
                    if package.is_empty() {
                        break;
                    }
                    return Ok(package.to_string());
                }
            }
            return Err(invalid("IPK control file has no Package field"));
        }
    }
    Err(invalid("IPK control.tar.gz has no control file"))
}

fn validate_relative_components(raw: &str) -> Result<PathBuf, InstallError> {
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(invalid(format!("absolute path in runtime archive: {raw}")));
    }
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(name) => out.push(name),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(invalid(format!("path traversal in runtime archive: {raw}")))
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(invalid(format!("empty path in runtime archive: {raw}")));
    }
    Ok(out)
}

fn ensure_dir_under(root: &Path, rel: &Path) -> Result<(), InstallError> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(name) = comp else {
            return Err(invalid(format!("invalid directory path {}", rel.display())));
        };
        cur.push(name);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(invalid(format!(
                        "runtime archive path {} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| io_internal(&format!("create {}", cur.display()), e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o755));
                }
            }
            Err(e) => return Err(io_internal(&format!("stat {}", cur.display()), e)),
        }
    }
    Ok(())
}

fn validate_symlink_target(rel: &Path, target: &str) -> Result<(), InstallError> {
    let tp = Path::new(target);
    if target.is_empty() || tp.is_absolute() {
        return Err(invalid(format!(
            "invalid symlink target for {}: {target}",
            rel.display()
        )));
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(name) = comp {
                stack.push(name.to_os_string());
            }
        }
    }
    for comp in tp.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(name) => stack.push(name.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(invalid(format!(
                        "symlink {} escapes runtime root: {target}",
                        rel.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid(format!(
                    "invalid symlink target for {}: {target}",
                    rel.display()
                )))
            }
        }
    }
    if stack.is_empty() {
        return Err(invalid(format!(
            "invalid symlink target for {}: {target}",
            rel.display()
        )));
    }
    Ok(())
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn transform_runtime_loader(rt_root: &Path, opts: &InstallOptions<'_>) -> Result<(), InstallError> {
    let loader = rt_root.join("atl/sys/lib/ld-linux.so.3");
    let meta = fs::symlink_metadata(&loader)
        .map_err(|e| invalid(format!("runtime is missing sys/lib/ld-linux.so.3: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid("runtime ld-linux.so.3 must be a regular file"));
    }
    let mut f = File::open(&loader).map_err(|e| io_internal("open ld-linux.so.3", e))?;
    let mut head = [0u8; 4];
    f.read_exact(&mut head)
        .map_err(|e| invalid(format!("read ld-linux.so.3: {e}")))?;
    if &head != b"\x7fELF" {
        return Err(invalid("runtime ld-linux.so.3 is not an ELF file"));
    }
    let real = rt_root.join("atl/sys/lib/ld-linux.so.3.real");
    if fs::symlink_metadata(&real).is_ok() {
        return Err(invalid(
            "runtime unexpectedly already contains ld-linux.so.3.real",
        ));
    }
    fs::rename(&loader, &real).map_err(|e| io_internal("rename ld-linux.so.3", e))?;
    let logical = opts.runtime_logical_root.to_string_lossy();
    let logical_sys = format!("{}/sys", logical.trim_end_matches('/'));
    let logical_real = format!("{logical_sys}/lib/ld-linux.so.3.real");
    let script = format!(
        "#!/bin/sh\nexec {} -L {} {} \"$@\"\n",
        sh_quote(&opts.qemu_arm.to_string_lossy()),
        sh_quote(&logical_sys),
        sh_quote(&logical_real)
    );
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&loader)
        .map_err(|e| io_internal("create qemu loader wrapper", e))?;
    out.write_all(script.as_bytes())
        .map_err(|e| io_internal("write qemu loader wrapper", e))?;
    out.sync_all()
        .map_err(|e| io_internal("sync qemu loader wrapper", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&loader, fs::Permissions::from_mode(0o755))
            .map_err(|e| io_internal("chmod qemu loader wrapper", e))?;
    }
    Ok(())
}

/// Extracts the runtime payload (`.../rt/`) from a WebOS-ATL IPK into `out_dir/rt`
/// and converts the runtime loader into the qemu-arm wrapper expected by the worker.
pub fn extract_runtime_ipk(
    ipk_path: &Path,
    out_dir: &Path,
    opts: &InstallOptions<'_>,
) -> Result<ExtractedIpk, InstallError> {
    let members = parse_ar_members(ipk_path)?;
    let control = members
        .get("control.tar.gz")
        .ok_or_else(|| invalid("IPK has no control.tar.gz member"))?;
    let package = read_control_package(ipk_path, control)?;
    if package != WEBOS_ATL_PACKAGE {
        return Err(invalid(format!(
            "unsupported IPK package {package:?}; expected {WEBOS_ATL_PACKAGE:?}"
        )));
    }
    let data = members
        .get("data.tar.gz")
        .ok_or_else(|| invalid("IPK has no data.tar.gz member"))?;

    let rt_root = out_dir.join("rt");
    fs::create_dir_all(&rt_root).map_err(|e| io_internal("create runtime staging", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&rt_root, fs::Permissions::from_mode(0o755));
    }
    let prefix = format!("usr/palm/applications/{WEBOS_ATL_PACKAGE}/rt");

    let mut file = File::open(ipk_path).map_err(|e| io_internal("open IPK", e))?;
    file.seek(SeekFrom::Start(data.offset))
        .map_err(|e| io_internal("seek IPK data archive", e))?;
    let gz = GzDecoder::new(file.take(data.size));
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| invalid(format!("invalid IPK data.tar.gz: {e}")))?;
    let mut seen = HashSet::new();
    let mut total: u64 = 0;
    let mut count: usize = 0;
    let mut saw_runtime = false;

    for entry in entries {
        let mut entry =
            entry.map_err(|e| invalid(format!("invalid IPK data.tar.gz entry: {e}")))?;
        count += 1;
        if count > MAX_RUNTIME_ENTRIES {
            return Err(invalid("runtime archive has too many entries"));
        }
        let path_cow = entry
            .path()
            .map_err(|e| invalid(format!("invalid data archive path: {e}")))?;
        let raw = path_cow
            .to_str()
            .ok_or_else(|| invalid("non-UTF-8 path in runtime archive"))?
            .trim_start_matches("./");
        let rel_str = if raw == prefix {
            ""
        } else if let Some(rest) = raw.strip_prefix(&format!("{prefix}/")) {
            rest
        } else {
            continue;
        };
        saw_runtime = true;
        if rel_str.is_empty() {
            continue;
        }
        let rel = validate_relative_components(rel_str)?;
        if !seen.insert(rel.clone()) {
            return Err(invalid(format!(
                "duplicate entry in runtime archive: {}",
                rel.display()
            )));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            ensure_dir_under(&rt_root, &rel)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let dst = rt_root.join(&rel);
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
            }
            continue;
        }
        if let Some(parent) = rel.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_dir_under(&rt_root, parent)?;
            }
        }
        let dst = rt_root.join(&rel);
        if entry_type.is_symlink() {
            let target = entry
                .link_name()
                .map_err(|e| invalid(format!("invalid symlink in runtime archive: {e}")))?
                .ok_or_else(|| invalid(format!("symlink has no target: {}", rel.display())))?;
            let target = target
                .to_str()
                .ok_or_else(|| invalid("non-UTF-8 symlink target in runtime archive"))?
                .to_string();
            validate_symlink_target(&rel, &target)?;
            if fs::symlink_metadata(&dst).is_ok() {
                return Err(invalid(format!(
                    "runtime archive path already exists: {}",
                    rel.display()
                )));
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &dst)
                .map_err(|e| io_internal(&format!("create symlink {}", dst.display()), e))?;
            continue;
        }
        if !entry_type.is_file() {
            return Err(invalid(format!(
                "unsupported archive entry type for {}",
                rel.display()
            )));
        }
        let size = entry
            .header()
            .size()
            .map_err(|e| invalid(format!("invalid entry size: {e}")))?;
        total = total
            .checked_add(size)
            .ok_or_else(|| InstallError::TooLarge("unpacked runtime size overflow".into()))?;
        if total > opts.max_unpacked_bytes {
            return Err(InstallError::TooLarge(format!(
                "unpacked runtime exceeds max {} bytes",
                opts.max_unpacked_bytes
            )));
        }
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
        let mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
        let mut out = match OpenOptions::new().write(true).create_new(true).open(&dst) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(invalid(format!(
                    "runtime archive path already exists: {}",
                    rel.display()
                )))
            }
            Err(e) => return Err(io_internal(&format!("create {}", dst.display()), e)),
        };
        let copied = io::copy(&mut entry, &mut out)
            .map_err(|e| invalid(format!("extract {}: {e}", rel.display())))?;
        if copied != size {
            return Err(invalid(format!(
                "truncated runtime archive entry {}",
                rel.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode))
                .map_err(|e| io_internal(&format!("chmod {}", dst.display()), e))?;
        }
    }
    if !saw_runtime {
        return Err(invalid(format!(
            "IPK contains no {prefix}/ runtime payload"
        )));
    }

    let image_path = rt_root.join("IMAGE");
    let image_meta = fs::symlink_metadata(&image_path)
        .map_err(|e| invalid(format!("runtime is missing rt/IMAGE: {e}")))?;
    if image_meta.file_type().is_symlink() || !image_meta.is_file() {
        return Err(invalid("rt/IMAGE must be a regular file"));
    }
    let image = fs::read_to_string(&image_path)
        .map_err(|e| invalid(format!("read rt/IMAGE: {e}")))?
        .trim()
        .to_string();
    if image.is_empty()
        || image.len() > 128
        || !image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(invalid("rt/IMAGE has an invalid runtime image name"));
    }

    transform_runtime_loader(&rt_root, opts)?;

    Ok(ExtractedIpk {
        image,
        runtime_root: rt_root.join("atl"),
    })
}

fn image_slug(image: &str) -> String {
    let mut s = String::new();
    for ch in image.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    let s = s.trim_matches('.');
    if s.is_empty() {
        "runtime".into()
    } else {
        s.chars().take(80).collect()
    }
}

async fn write_spec_file(path: &Path, spec: &RuntimeSpec) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(spec)?;
    bytes.push(b'\n');
    let tmp = path.with_extension(format!("json.tmp-{}", Uuid::now_v7().simple()));
    {
        let mut f = tokio::fs::File::create(&tmp).await?;
        f.write_all(&bytes).await?;
        f.sync_all().await?;
    }
    match tokio::fs::rename(&tmp, path).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(e.into())
        }
    }
}

async fn install_staged(
    pool: &PgPool,
    cfg: &Config,
    store: &Path,
    staging: &Path,
    extracted: ExtractedIpk,
    rec: RuntimeRecord,
) -> Result<InstalledRuntime, InstallError> {
    // If the same runtime is already active, do not alter the store.
    if let Some(existing) = runtime::fetch_runtime(pool, &rec.fingerprint)
        .await
        .map_err(InstallError::Internal)?
    {
        let _ = tokio::fs::remove_dir_all(staging).await;
        return Ok(InstalledRuntime {
            runtime: existing,
            created: false,
        });
    }

    let short_fp: String = rec.fingerprint.chars().take(16).collect();
    let slug = image_slug(&extracted.image);
    let payload_dir = store.join("payload").join(format!("{slug}-{short_fp}"));
    let spec_path = store.join(format!("runtime-{slug}-{short_fp}.json"));
    let final_root = payload_dir.join("rt/atl");

    // Validate/reuse an existing payload directory if a previous install crashed after moving it.
    let reuse_payload = if tokio::fs::symlink_metadata(&payload_dir).await.is_ok() {
        let check_spec = staging.join("reuse-check.json");
        let spec = RuntimeSpec::for_atl(
            extracted.image.clone(),
            final_root.to_string_lossy().to_string(),
        );
        write_spec_file(&check_spec, &spec)
            .await
            .map_err(InstallError::Internal)?;
        match runtime::load_one(&check_spec, store).await {
            Ok(existing_rec)
                if existing_rec.fingerprint == rec.fingerprint
                    && existing_rec.image == rec.image =>
            {
                true
            }
            _ => {
                tokio::fs::remove_dir_all(&payload_dir)
                    .await
                    .map_err(|e| internal(format!("remove invalid payload dir: {e}")))?;
                false
            }
        }
    } else {
        false
    };

    let mut moved = false;
    if reuse_payload {
        let _ = tokio::fs::remove_dir_all(staging).await;
    } else {
        let leftover_spec = staging.join("spec.json");
        let _ = tokio::fs::remove_file(&leftover_spec).await;
        let reuse_check = staging.join("reuse-check.json");
        let _ = tokio::fs::remove_file(&reuse_check).await;
        if let Some(parent) = payload_dir.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| internal(format!("create payload dir: {e}")))?;
        }
        tokio::fs::rename(staging, &payload_dir)
            .await
            .map_err(|e| internal(format!("move runtime payload into store: {e}")))?;
        moved = true;
    }

    let spec = RuntimeSpec::for_atl(
        extracted.image.clone(),
        final_root.to_string_lossy().to_string(),
    );
    if let Err(e) = write_spec_file(&spec_path, &spec).await {
        if moved {
            let _ = tokio::fs::remove_dir_all(&payload_dir).await;
        }
        return Err(InstallError::Internal(e));
    }
    let final_rec = match runtime::load_one(&spec_path, store).await {
        Ok(r) if r.fingerprint == rec.fingerprint => r,
        Ok(r) => {
            let _ = tokio::fs::remove_file(&spec_path).await;
            if moved {
                let _ = tokio::fs::remove_dir_all(&payload_dir).await;
            }
            return Err(invalid(format!(
                "runtime fingerprint changed during install ({} != {})",
                r.fingerprint, rec.fingerprint
            )));
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&spec_path).await;
            if moved {
                let _ = tokio::fs::remove_dir_all(&payload_dir).await;
            }
            return Err(InstallError::Internal(e));
        }
    };

    match runtime::refresh_catalog(pool, cfg).await {
        Ok(sync) if sync.active.contains(&final_rec.fingerprint) => {}
        Ok(_) => {
            let _ = tokio::fs::remove_file(&spec_path).await;
            if moved {
                let _ = tokio::fs::remove_dir_all(&payload_dir).await;
            }
            return Err(internal(
                "runtime was extracted but did not become active in the catalog",
            ));
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&spec_path).await;
            if moved {
                let _ = tokio::fs::remove_dir_all(&payload_dir).await;
            }
            return Err(InstallError::Internal(e));
        }
    }
    let _ = tokio::fs::remove_dir_all(staging).await;
    Ok(InstalledRuntime {
        runtime: final_rec,
        created: true,
    })
}

/// Install a runtime from an uploaded IPK file into the writable runtime store and sync the catalog.
pub async fn install_ipk_file(
    pool: &PgPool,
    cfg: &Config,
    ipk_path: &Path,
) -> Result<InstalledRuntime, InstallError> {
    tokio::fs::create_dir_all(&cfg.runtime_store_dir)
        .await
        .context("create runtime store dir")
        .map_err(InstallError::Internal)?;
    let store = tokio::fs::canonicalize(&cfg.runtime_store_dir)
        .await
        .context("canonicalize runtime store dir")
        .map_err(InstallError::Internal)?;
    let staging_root = store.join("staging");
    tokio::fs::create_dir_all(&staging_root)
        .await
        .context("create runtime staging dir")
        .map_err(InstallError::Internal)?;
    let staging = staging_root.join(Uuid::now_v7().simple().to_string());
    tokio::fs::create_dir_all(&staging)
        .await
        .context("create runtime staging subdir")
        .map_err(InstallError::Internal)?;

    let result = async {
        let extract_ipk = ipk_path.to_path_buf();
        let extract_out = staging.clone();
        let qemu = cfg.qemu_arm.clone();
        let logical = cfg.runtime_logical_root.clone();
        let max_unpacked = cfg.runtime_unpacked_max_bytes;
        let extracted = tokio::task::spawn_blocking(move || {
            let opts = InstallOptions {
                qemu_arm: &qemu,
                runtime_logical_root: &logical,
                max_unpacked_bytes: max_unpacked,
            };
            extract_runtime_ipk(&extract_ipk, &extract_out, &opts)
        })
        .await
        .map_err(|e| InstallError::Internal(anyhow!("runtime extraction task: {e}")))??;

        let temp_spec = staging.join("spec.json");
        let spec = RuntimeSpec::for_atl(
            extracted.image.clone(),
            extracted.runtime_root.to_string_lossy().to_string(),
        );
        write_spec_file(&temp_spec, &spec)
            .await
            .map_err(InstallError::Internal)?;
        let rec = match runtime::load_one(&temp_spec, &staging).await {
            Ok(r) => r,
            Err(e) => {
                return Err(invalid(format!(
                    "invalid runtime payload (required files/hashes): {e}"
                )))
            }
        };
        install_staged(pool, cfg, &store, &staging, extracted, rec).await
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_dir_all(&staging).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn raw_malicious_tar_gz(name: &str, data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        h[124..136].copy_from_slice(size.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|b| *b as u32).sum();
        let cks = format!("{:06o}\0 ", sum);
        h[148..156].copy_from_slice(cks.as_bytes());
        let mut tar = h.to_vec();
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
        tar.extend_from_slice(&[0u8; 1024]);
        gzip(&tar)
    }

    fn build_tar_gz(entries: &[(&str, &[u8], Option<&str>, u32)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data, link, mode) in entries {
            let mut header = tar::Header::new_gnu();
            if let Some(target) = link {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_link_name(target).unwrap();
                header.set_cksum();
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .unwrap();
            } else {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(data.len() as u64);
                header.set_mode(*mode);
                header.set_cksum();
                builder.append_data(&mut header, name, *data).unwrap();
            }
        }
        let tar = builder.into_inner().unwrap();
        gzip(&tar)
    }

    fn ar_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                format!("{name}/"),
                0,
                0,
                0,
                100644,
                data.len()
            );
            assert_eq!(header.len(), 60);
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    fn sample_ipk(extra_entry: Option<(&str, &[u8])>) -> Vec<u8> {
        let control = build_tar_gz(&[(
            "control",
            b"Package: io.github.sarahahzub.webosatl\nVersion: 0.2.261\n",
            None,
            0o644,
        )]);
        let prefix = "usr/palm/applications/io.github.sarahahzub.webosatl/rt";
        let mut entries: Vec<(String, Vec<u8>, Option<&'static str>, u32)> = vec![
            (
                format!("{prefix}/IMAGE"),
                b"atl32-test.sqfs\n".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/sys/lib/ld-linux.so.3"),
                b"\x7fELFfake-loader".to_vec(),
                None,
                0o755,
            ),
            (
                format!("{prefix}/atl/bin/dex2oat-nr"),
                b"#!/bin/sh\nexit 0\n".to_vec(),
                None,
                0o755,
            ),
            (
                format!("{prefix}/atl/bin/.elf/dex2oat"),
                b"\x7fELFdex2oat".to_vec(),
                None,
                0o755,
            ),
            (
                format!("{prefix}/atl/lib/java/dex/art/oat/arm/boot.art"),
                b"art-bytes".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/lib/java/dex/art/oat/arm/boot.oat"),
                b"oat-bytes".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/lib/java/dex/android_translation_layer/api-impl.jar"),
                b"api".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/lib/java/dex/android_translation_layer/ghax.jar"),
                b"ghax".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/lib/java/dex/android_translation_layer/gstub.jar"),
                b"gstub".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/lib/libfoo.so"),
                b"foo".to_vec(),
                None,
                0o644,
            ),
            (
                format!("{prefix}/atl/lib/libfoo.so.1"),
                Vec::new(),
                Some("libfoo.so"),
                0o777,
            ),
        ];
        if let Some((name, data)) = extra_entry {
            entries.push((name.to_string(), data.to_vec(), None, 0o644));
        }
        let refs: Vec<(&str, &[u8], Option<&str>, u32)> = entries
            .iter()
            .map(|(n, d, l, m)| (n.as_str(), d.as_slice(), *l, *m))
            .collect();
        let data_tar = build_tar_gz(&refs);
        ar_archive(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control),
            ("data.tar.gz", &data_tar),
        ])
    }

    fn opts() -> InstallOptions<'static> {
        // Leak simple static paths for test convenience.
        static QEMU: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        static LOGICAL: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let qemu = QEMU.get_or_init(|| PathBuf::from("/usr/bin/qemu-arm"));
        let logical = LOGICAL.get_or_init(|| PathBuf::from("/tmp/atlnr/atl"));
        InstallOptions {
            qemu_arm: qemu,
            runtime_logical_root: logical,
            max_unpacked_bytes: 10 * 1024 * 1024,
        }
    }

    #[test]
    fn extracts_runtime_and_wraps_loader() {
        let dir = tempfile::tempdir().unwrap();
        let ipk = dir.path().join("runtime.ipk");
        std::fs::write(&ipk, sample_ipk(None)).unwrap();
        let out = dir.path().join("out");
        let extracted = extract_runtime_ipk(&ipk, &out, &opts()).unwrap();
        assert_eq!(extracted.image, "atl32-test.sqfs");
        let wrapper = std::fs::read_to_string(out.join("rt/atl/sys/lib/ld-linux.so.3")).unwrap();
        assert!(wrapper.contains("-L '/tmp/atlnr/atl/sys'"));
        assert!(out.join("rt/atl/sys/lib/ld-linux.so.3.real").is_file());
        let link = std::fs::read_link(out.join("rt/atl/lib/libfoo.so.1")).unwrap();
        assert_eq!(link, PathBuf::from("libfoo.so"));
    }

    #[test]
    fn rejects_traversal_bad_package_and_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let ipk = dir.path().join("runtime.ipk");
        let control = build_tar_gz(&[(
            "control",
            b"Package: io.github.sarahahzub.webosatl\n",
            None,
            0o644,
        )]);
        let bad_data = raw_malicious_tar_gz(
            "usr/palm/applications/io.github.sarahahzub.webosatl/rt/../../evil",
            b"x",
        );
        let bad = ar_archive(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control),
            ("data.tar.gz", &bad_data),
        ]);
        std::fs::write(&ipk, bad).unwrap();
        assert!(matches!(
            extract_runtime_ipk(&ipk, &dir.path().join("out1"), &opts()),
            Err(InstallError::Invalid(_))
        ));

        // Wrong package in control.
        let control = build_tar_gz(&[("control", b"Package: com.example.other\n", None, 0o644)]);
        let prefix = "usr/palm/applications/io.github.sarahahzub.webosatl/rt";
        let data_tar = build_tar_gz(&[
            (prefix, &[][..], None, 0o755),
            (&format!("{prefix}/IMAGE"), b"img\n", None, 0o644),
        ]);
        let bad_pkg = ar_archive(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control),
            ("data.tar.gz", &data_tar),
        ]);
        std::fs::write(&ipk, bad_pkg).unwrap();
        assert!(matches!(
            extract_runtime_ipk(&ipk, &dir.path().join("out2"), &opts()),
            Err(InstallError::Invalid(_))
        ));

        // Unpacked cap.
        std::fs::write(&ipk, sample_ipk(None)).unwrap();
        let mut small = opts();
        small.max_unpacked_bytes = 4;
        assert!(matches!(
            extract_runtime_ipk(&ipk, &dir.path().join("out3"), &small),
            Err(InstallError::TooLarge(_))
        ));
    }

    #[test]
    fn spec_for_atl_roundtrips_expected_fields() {
        let spec = RuntimeSpec::for_atl("img", "/runtime");
        let bytes = serde_json::to_vec(&spec).unwrap();
        let parsed: RuntimeSpec = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.image, "img");
        assert_eq!(parsed.runtime_jars.len(), 3);
    }

    #[tokio::test]
    async fn load_catalog_with_store_merges_and_sorts() {
        let dir = tempfile::tempdir().unwrap();
        let static_dir = dir.path().join("static");
        let store_dir = dir.path().join("store");
        fs::create_dir_all(&static_dir).unwrap();
        // Build two runtime roots with different images and required tiny files.
        for (name, image) in [("static", "img-static"), ("store", "img-store")] {
            let root = dir.path().join(format!("root-{name}"));
            let files = [
                ("bin/dex2oat-nr", b"#!/bin/sh\n" as &[u8]),
                ("bin/.elf/dex2oat", b"elfdex"),
                ("lib/java/dex/art/oat/arm/boot.art", b"art"),
                ("lib/java/dex/art/oat/arm/boot.oat", b"oat"),
                ("lib/java/dex/android_translation_layer/api-impl.jar", b"a"),
                ("lib/java/dex/android_translation_layer/ghax.jar", b"g"),
                ("lib/java/dex/android_translation_layer/gstub.jar", b"s"),
            ];
            for (rel, data) in files {
                let p = root.join(rel);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, data).unwrap();
            }
            let spec = RuntimeSpec::for_atl(image, root.to_string_lossy().to_string());
            let dest = if name == "static" {
                static_dir.join("runtime.json")
            } else {
                store_dir.join("runtime-store.json")
            };
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::write(dest, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();
        }
        let cat = runtime::load_catalog_with_store(&static_dir, &store_dir)
            .await
            .unwrap();
        // load_catalog_with_store returns sorted by fingerprint; both present.
        assert_eq!(cat.len(), 2);
        assert!(cat.iter().any(|r| r.image == "img-static"));
        assert!(cat.iter().any(|r| r.image == "img-store"));
    }
}
