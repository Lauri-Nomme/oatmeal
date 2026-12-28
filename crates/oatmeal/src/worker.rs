use std::io::Read as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use oatmeal_core::cache_key::{
    art_cache_name, compute_cache_key, sha256_hex, validate_manifest, CompileManifest,
    RuntimeRecord,
};
use oatmeal_core::config::{Config, SandboxMode};
use oatmeal_core::profile::{normalize_profile, ProfileKind};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use tokio::sync::{watch, Notify};
use uuid::Uuid;

use crate::apk;
use crate::audit::{write_audit, AuditEntry};
use crate::cas::Cas;
use crate::gc;
use crate::metrics::Metrics;
use crate::runtime;
use crate::signing::ArtifactSigner;

#[derive(Debug, Clone)]
struct ClaimedJob {
    id: Uuid,
    cache_key: String,
    runtime_fingerprint: String,
    appid: String,
    dex_path: String,
    apk_sha256: String,
    profile_sha256: String,
    manifest: CompileManifest,
    attempts: i32,
    max_attempts: i32,
}

#[derive(Debug)]
struct CompileFailure {
    code: &'static str,
    message: String,
    canceled: bool,
}

impl CompileFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize_message(&message.into()),
            canceled: false,
        }
    }
    fn canceled() -> Self {
        Self {
            code: "canceled",
            message: "job canceled".into(),
            canceled: true,
        }
    }
}

fn sanitize_message(msg: &str) -> String {
    msg.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(2000)
        .collect()
}

#[derive(Debug)]
struct CompiledArtifact {
    cache_key: String,
    bundle_sha256: String,
    bundle_size: u64,
    files: Value,
    signature: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct AttemptDiagnostics {
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    stdout_bytes: u64,
    stderr_bytes: u64,
    exit_code: Option<i32>,
    signal: Option<i32>,
    wall_ms: i64,
    cpu_user_ms: i64,
    cpu_sys_ms: i64,
    max_rss_kb: i64,
}

fn log_tail(bytes: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(bytes);
    let trimmed = s.trim();
    if trimmed.len() <= max {
        trimmed.to_string()
    } else {
        trimmed[trimmed.len() - max..].to_string()
    }
}

async fn claim_job(pool: &PgPool, cfg: &Config) -> anyhow::Result<Option<ClaimedJob>> {
    let mut tx = pool.begin().await?;
    let row: Option<(
        Uuid,
        String,
        String,
        String,
        String,
        String,
        String,
        serde_json::Value,
        i32,
        i32,
    )> = sqlx::query_as(
        "WITH next AS (
             SELECT id FROM compile_jobs
             WHERE state = 'queued' AND run_after <= clock_timestamp() AND NOT cancel_requested
             ORDER BY priority DESC, created_at
             FOR UPDATE SKIP LOCKED
             LIMIT 1
         )
         UPDATE compile_jobs j
         SET state = 'leased', lease_owner = $1,
             lease_expires_at = clock_timestamp() + ($2::bigint * interval '1 second'),
             heartbeat_at = clock_timestamp(),
             attempts = attempts + 1,
             started_at = COALESCE(started_at, clock_timestamp()),
             updated_at = clock_timestamp()
         FROM next WHERE j.id = next.id
         RETURNING j.id, j.cache_key, j.runtime_fingerprint, j.appid, j.dex_path,
                   j.apk_sha256, j.profile_sha256, j.manifest, j.attempts, j.max_attempts",
    )
    .bind(&cfg.worker_id)
    .bind(cfg.worker_lease_seconds as i64)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some((
        id,
        cache_key,
        runtime_fingerprint,
        appid,
        dex_path,
        apk_sha256,
        profile_sha256,
        manifest,
        attempts,
        max_attempts,
    )) = row
    else {
        return Ok(None);
    };
    let manifest: CompileManifest =
        serde_json::from_value(manifest).context("stored manifest is invalid")?;
    Ok(Some(ClaimedJob {
        id,
        cache_key,
        runtime_fingerprint,
        appid,
        dex_path,
        apk_sha256,
        profile_sha256,
        manifest,
        attempts,
        max_attempts,
    }))
}

async fn heartbeat_loop(
    pool: PgPool,
    cfg: Arc<Config>,
    job_id: Uuid,
    cancel: Arc<Notify>,
    stop: Arc<AtomicBool>,
) {
    let interval = Duration::from_secs(cfg.worker_heartbeat_seconds.max(1));
    loop {
        tokio::time::sleep(interval).await;
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let res: Result<Option<(bool,)>, _> = sqlx::query_as(
            "UPDATE compile_jobs
             SET heartbeat_at = clock_timestamp(),
                 lease_expires_at = clock_timestamp() + ($3::bigint * interval '1 second'),
                 updated_at = clock_timestamp()
             WHERE id = $1 AND lease_owner = $2 AND state IN ('leased', 'running')
             RETURNING cancel_requested",
        )
        .bind(job_id)
        .bind(&cfg.worker_id)
        .bind(cfg.worker_lease_seconds as i64)
        .fetch_optional(&pool)
        .await;
        match res {
            Ok(Some((true,))) => {
                cancel.notify_one();
                return;
            }
            Ok(Some((false,))) => {}
            Ok(None) => {
                // Lease lost or job no longer active; terminate compile.
                cancel.notify_one();
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, job_id = %job_id, "heartbeat update failed");
            }
        }
    }
}

async fn mark_running(pool: &PgPool, cfg: &Config, job_id: Uuid) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE compile_jobs SET state = 'running', updated_at = clock_timestamp()
         WHERE id = $1 AND lease_owner = $2 AND state = 'leased'",
    )
    .bind(job_id)
    .bind(&cfg.worker_id)
    .execute(pool)
    .await?;
    Ok(())
}

fn add_bwrap_dirs(
    args: &mut Vec<String>,
    path: &Path,
    created: &mut std::collections::BTreeSet<PathBuf>,
) {
    let mut parents = Vec::new();
    let mut p = path.parent();
    while let Some(dir) = p {
        if dir == Path::new("/") || dir.as_os_str().is_empty() {
            break;
        }
        if created.contains(dir) {
            break;
        }
        parents.push(dir.to_path_buf());
        p = dir.parent();
    }
    parents.reverse();
    for dir in parents {
        if created.insert(dir.clone()) {
            args.push("--dir".into());
            args.push(dir.to_string_lossy().to_string());
        }
    }
}

fn build_sandbox_args(
    cfg: &Config,
    runtime: &RuntimeRecord,
    job: &ClaimedJob,
    apk_host_path: &Path,
    workdir: &Path,
    logical_root: &str,
) -> Vec<String> {
    let runtime_host = Path::new(&runtime.source_path);
    let logical_root = logical_root.trim_end_matches('/').to_string();
    let logical_boot = format!("{logical_root}/lib/art/../java/dex/art/oat/boot.art");
    let base = job.dex_path.trim_start_matches('/').replace('/', "@") + "@classes.dex";
    let oat_logical = format!("/work/{base}");
    let dex2oat = format!("{logical_root}/bin/dex2oat-nr");

    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-all".into(),
    ];
    if Path::new("/usr").exists() {
        args.push("--ro-bind".into());
        args.push("/usr".into());
        args.push("/usr".into());
    }
    for (target, source) in [
        ("/bin", "usr/bin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib64"),
    ] {
        args.push("--symlink".into());
        args.push(source.into());
        args.push(target.into());
    }
    args.push("--dev".into());
    args.push("/dev".into());
    // Unprivileged/nested containers often cannot mount a fresh procfs (their capability
    // bounding set is empty). dex2oat/qemu do not require /proc; provide an empty directory.
    args.push("--dir".into());
    args.push("/proc".into());
    let tmpfs_mb = cfg.compile_tmpfs_size_mb.or({
        if cfg.worker_memory_limit_mb > 0 {
            Some(cfg.worker_memory_limit_mb)
        } else {
            None
        }
    });
    if let Some(mb) = tmpfs_mb {
        args.push("--size".into());
        args.push((mb.saturating_mul(1024 * 1024)).to_string());
    }
    args.push("--tmpfs".into());
    args.push("/tmp".into());

    let mut created = std::collections::BTreeSet::new();
    for base_dir in [
        "/tmp", "/dev", "/proc", "/usr", "/bin", "/lib", "/lib64", "/media", "/work",
    ] {
        created.insert(PathBuf::from(base_dir));
    }

    add_bwrap_dirs(&mut args, Path::new(&logical_root), &mut created);
    args.push("--ro-bind".into());
    args.push(runtime_host.to_string_lossy().to_string());
    args.push(logical_root.clone());
    created.insert(PathBuf::from(&logical_root));
    if runtime.source_path != logical_root {
        let src = runtime_host.to_string_lossy().to_string();
        add_bwrap_dirs(&mut args, runtime_host, &mut created);
        args.push("--ro-bind".into());
        args.push(src.clone());
        args.push(src);
    }

    if cfg.qemu_arm.exists() && cfg.qemu_arm != Path::new("/usr/bin/qemu-arm") {
        let qemu = cfg.qemu_arm.to_string_lossy().to_string();
        add_bwrap_dirs(&mut args, &cfg.qemu_arm, &mut created);
        args.push("--ro-bind".into());
        args.push(qemu.clone());
        args.push(qemu);
    }

    let apk_logical = job.dex_path.clone();
    add_bwrap_dirs(&mut args, Path::new(&apk_logical), &mut created);
    args.push("--ro-bind".into());
    args.push(apk_host_path.to_string_lossy().to_string());
    args.push(apk_logical.clone());

    args.push("--bind".into());
    args.push(workdir.to_string_lossy().to_string());
    args.push("/work".into());

    args.push("--clearenv".into());
    for (k, v) in [
        ("PATH", "/usr/bin:/bin".to_string()),
        ("HOME", "/work".to_string()),
        ("TMPDIR", "/work".to_string()),
        ("ANDROID_DATA", "/work".to_string()),
        ("ANDROID_ROOT", logical_root.clone()),
    ] {
        args.push("--setenv".into());
        args.push(k.into());
        args.push(v);
    }
    if let Some(uid) = cfg.worker_uid {
        args.push("--uid".into());
        args.push(uid.to_string());
    }
    if let Some(gid) = cfg.worker_gid {
        args.push("--gid".into());
        args.push(gid.to_string());
    }
    args.push("--chdir".into());
    args.push("/work".into());
    args.push("--".into());
    args.push(dex2oat);
    args.push(format!("--dex-file={}", job.dex_path));
    args.push(format!("--oat-file={oat_logical}"));
    args.push("--profile-file=/work/profile.prof".into());
    args.push("--instruction-set=arm".into());
    args.push(format!(
        "--instruction-set-features={}",
        runtime.instruction_features
    ));
    args.push("--host".into());
    args.push(format!("--boot-image={logical_boot}"));
    args
}

fn mkdir_parents_in_root(root: &Path, abs: &Path) -> std::io::Result<()> {
    if let Some(parent) = abs.parent() {
        let dst = root.join(parent.to_string_lossy().trim_start_matches('/'));
        std::fs::create_dir_all(dst)?;
    }
    Ok(())
}

fn build_unshare_invocation(
    cfg: &Config,
    runtime_rec: &RuntimeRecord,
    job: &ClaimedJob,
    apk_host_path: &Path,
    workdir: &Path,
    root_dir: &Path,
    logical_root: &str,
) -> anyhow::Result<Vec<String>> {
    let runtime_host = Path::new(&runtime_rec.source_path);
    let logical_root = logical_root.trim_end_matches('/').to_string();
    let logical_boot = format!("{logical_root}/lib/art/../java/dex/art/oat/boot.art");
    let base = job.dex_path.trim_start_matches('/').replace('/', "@") + "@classes.dex";
    let oat_logical = format!("/work/{base}");
    let dex2oat = format!("{logical_root}/bin/dex2oat-nr");

    // Prepare the chroot skeleton on the host before entering the namespace.
    for d in ["usr", "dev", "proc", "tmp", "work"] {
        std::fs::create_dir_all(root_dir.join(d))?;
    }
    for link in [
        ("bin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib64"),
    ] {
        let p = root_dir.join(link.0);
        if !p.exists() {
            std::os::unix::fs::symlink(link.1, &p)?;
        }
    }
    // Parent directories for the runtime, qemu, APK, and original runtime path.
    mkdir_parents_in_root(root_dir, Path::new(&logical_root))?;
    std::fs::create_dir_all(root_dir.join(logical_root.trim_start_matches('/')))?;
    mkdir_parents_in_root(root_dir, runtime_host)?;
    std::fs::create_dir_all(root_dir.join(runtime_host.to_string_lossy().trim_start_matches('/')))?;
    if cfg.qemu_arm.exists() {
        mkdir_parents_in_root(root_dir, &cfg.qemu_arm)?;
        let p = root_dir.join(cfg.qemu_arm.to_string_lossy().trim_start_matches('/'));
        if !p.exists() {
            std::fs::File::create(&p)?;
        }
    }
    mkdir_parents_in_root(root_dir, Path::new(&job.dex_path))?;
    let apk_dest = root_dir.join(job.dex_path.trim_start_matches('/'));
    if !apk_dest.exists() {
        std::fs::File::create(&apk_dest)?;
    }

    let script = r#"set -eu
R="$1"; RT="$2"; LR="$3"; QEMU="$4"; APK="$5"; DEXP="$6"; WORK="$7"; TMPSZ="$8"; D2O="$9"
shift 9
mount --make-rprivate /
mount --bind /usr "$R/usr"
mount -t tmpfs tmpfs "$R/dev"
for dev in null zero urandom random; do
  if [ -e "/dev/$dev" ]; then
    : > "$R/dev/$dev"
    mount --bind "/dev/$dev" "$R/dev/$dev"
  fi
done
if [ -n "$TMPSZ" ]; then
  mount -t tmpfs -o "size=$TMPSZ" tmpfs "$R/tmp"
else
  mount -t tmpfs tmpfs "$R/tmp"
fi
mount --bind "$WORK" "$R/work"
mkdir -p "$R$LR"
mount --bind "$RT" "$R$LR"
mount -o remount,bind,ro "$R$LR" 2>/dev/null || true
if [ "$RT" != "$LR" ]; then
  mkdir -p "$R$RT"
  mount --bind "$RT" "$R$RT"
  mount -o remount,bind,ro "$R$RT" 2>/dev/null || true
fi
if [ -n "$QEMU" ] && [ -e "$QEMU" ]; then
  mkdir -p "$R$(dirname "$QEMU")"
  : > "$R$QEMU"
  mount --bind "$QEMU" "$R$QEMU"
  mount -o remount,bind,ro "$R$QEMU" 2>/dev/null || true
fi
mkdir -p "$R$(dirname "$DEXP")"
: > "$R$DEXP"
mount --bind "$APK" "$R$DEXP"
mount -o remount,bind,ro "$R$DEXP" 2>/dev/null || true
exec /usr/sbin/chroot "$R" /bin/sh -c 'cd /work && exec "$0" "$@"' "$D2O" "$@"
"#;
    let tmpfs = cfg
        .compile_tmpfs_size_mb
        .or({
            if cfg.worker_memory_limit_mb > 0 {
                Some(cfg.worker_memory_limit_mb)
            } else {
                None
            }
        })
        .map(|mb| format!("{}k", mb.saturating_mul(1024)))
        .unwrap_or_default();
    let qemu = if cfg.qemu_arm.exists() {
        cfg.qemu_arm.to_string_lossy().to_string()
    } else {
        String::new()
    };
    let unshare_bin = which_unshare()?;
    let mut args: Vec<String> = vec![
        "--user".into(),
        "--map-root-user".into(),
        "--mount".into(),
        "--pid".into(),
        "--fork".into(),
        "--net".into(),
        "/bin/sh".into(),
        "-c".into(),
        script.to_string(),
        "sh".into(),
        root_dir.to_string_lossy().to_string(),
        runtime_host.to_string_lossy().to_string(),
        logical_root.clone(),
        qemu,
        apk_host_path.to_string_lossy().to_string(),
        job.dex_path.clone(),
        workdir.to_string_lossy().to_string(),
        tmpfs,
        dex2oat,
        "--dex-file=".to_string() + &job.dex_path,
        format!("--oat-file={oat_logical}"),
        "--profile-file=/work/profile.prof".into(),
        "--instruction-set=arm".into(),
        format!(
            "--instruction-set-features={}",
            runtime_rec.instruction_features
        ),
        "--host".into(),
        format!("--boot-image={logical_boot}"),
    ];
    let mut out = vec![unshare_bin];
    out.append(&mut args);
    Ok(out)
}

fn which_unshare() -> anyhow::Result<String> {
    for p in ["/usr/bin/unshare", "/bin/unshare"] {
        if Path::new(p).exists() {
            return Ok(p.to_string());
        }
    }
    Err(anyhow!("unshare binary not found"))
}

fn set_rlimit(resource: libc::__rlimit_resource_t, soft: u64, hard: u64) -> std::io::Result<()> {
    if soft == 0 {
        return Ok(());
    }
    let lim = libc::rlimit {
        rlim_cur: soft as libc::rlim_t,
        rlim_max: hard as libc::rlim_t,
    };
    let rc = unsafe { libc::setrlimit(resource, &lim) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn read_limited<R: std::io::Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool, u64) {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    let mut total: u64 = 0;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if out.len() < max_bytes {
                    let take = (max_bytes - out.len()).min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated, total)
}

fn clean_log(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('\0', "")
}

fn proc_descendants(root: i32) -> Vec<i32> {
    let mut children: std::collections::BTreeMap<i32, Vec<i32>> = std::collections::BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for entry in rd.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let rest = stat[close + 1..].trim_start();
            let mut fields = rest.split_whitespace();
            let _state = fields.next();
            let Some(ppid_s) = fields.next() else {
                continue;
            };
            if let Ok(ppid) = ppid_s.parse::<i32>() {
                children.entry(ppid).or_default().push(pid);
            }
        }
    }
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        if let Some(kids) = children.get(&pid) {
            for &k in kids {
                out.push(k);
                stack.push(k);
            }
        }
    }
    out.reverse();
    out
}

fn proc_tree(root: i32) -> Vec<i32> {
    let mut children: std::collections::BTreeMap<i32, Vec<i32>> = std::collections::BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for entry in rd.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let rest = stat[close + 1..].trim_start();
            let mut fields = rest.split_whitespace();
            let _state = fields.next();
            let Some(ppid_s) = fields.next() else {
                continue;
            };
            if let Ok(ppid) = ppid_s.parse::<i32>() {
                children.entry(ppid).or_default().push(pid);
            }
        }
    }
    let mut out = vec![root];
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        if let Some(kids) = children.get(&pid) {
            for &k in kids {
                out.push(k);
                stack.push(k);
            }
        }
    }
    out
}

/// Samples CPU ticks (user, sys) and resident memory (KB) for the sandbox process tree.
fn sample_proc_tree(root: i32) -> (u64, u64, u64) {
    let mut user_ticks = 0u64;
    let mut sys_ticks = 0u64;
    let mut rss_pages = 0u64;
    for pid in proc_tree(root) {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let fields: Vec<&str> = stat[close + 1..].trim_start().split_whitespace().collect();
        // After comm/state/ppid, utime=11, stime=12, cutime=13, cstime=14, rss=21.
        if fields.len() < 22 {
            continue;
        }
        let get = |i: usize| fields[i].parse::<u64>().unwrap_or(0);
        user_ticks = user_ticks.saturating_add(get(11)).saturating_add(get(13));
        sys_ticks = sys_ticks.saturating_add(get(12)).saturating_add(get(14));
        rss_pages = rss_pages.saturating_add(get(21));
    }
    let page_kb = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64) / 1024;
    (user_ticks, sys_ticks, rss_pages.saturating_mul(page_kb))
}

fn kill_process_tree(root: i32) {
    if root <= 1 {
        return;
    }
    for pid in proc_descendants(root) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    unsafe {
        libc::kill(root, libc::SIGKILL);
    }
}

#[derive(Debug)]
struct WaitInfo {
    exit_code: Option<i32>,
    signal: Option<i32>,
    success: bool,
    cpu_user_ms: i64,
    cpu_sys_ms: i64,
    max_rss_kb: i64,
}

fn wait_for_child(pid: i32) -> Result<WaitInfo, String> {
    let mut status: libc::c_int = 0;
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
    if rc < 0 {
        return Err(format!("wait4 failed: {}", std::io::Error::last_os_error()));
    }
    let exited = libc::WIFEXITED(status);
    let signaled = libc::WIFSIGNALED(status);
    let exit_code = if exited {
        Some(libc::WEXITSTATUS(status))
    } else {
        None
    };
    let signal = if signaled {
        Some(libc::WTERMSIG(status))
    } else {
        None
    };
    let timeval_ms =
        |tv: libc::timeval| -> i64 { tv.tv_sec as i64 * 1000 + tv.tv_usec as i64 / 1000 };
    Ok(WaitInfo {
        exit_code,
        signal,
        success: exited && exit_code == Some(0),
        cpu_user_ms: timeval_ms(ru.ru_utime),
        cpu_sys_ms: timeval_ms(ru.ru_stime),
        max_rss_kb: ru.ru_maxrss as i64,
    })
}

fn read_regular_output(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open output {}: {e}", path.display()))?;
    let md = file
        .metadata()
        .map_err(|e| format!("stat output {}: {e}", path.display()))?;
    if !md.file_type().is_file() {
        return Err("sandbox output is not a regular file".into());
    }
    if md.nlink() != 1 {
        return Err("sandbox output has unexpected hard links".into());
    }
    if md.len() == 0 {
        return Err("sandbox output is empty".into());
    }
    if md.len() > max_bytes {
        return Err(format!(
            "sandbox output is {} bytes, exceeding limit {}",
            md.len(),
            max_bytes
        ));
    }
    let mut data = Vec::with_capacity(md.len().min(16 * 1024 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("read output {}: {e}", path.display()))?;
    if data.len() as u64 != md.len() || data.len() as u64 > max_bytes {
        return Err("sandbox output changed size while reading".into());
    }
    Ok(data)
}

fn dir_usage_bytes(root: &Path, sandbox_pid: i32) -> u64 {
    let mut total = 0u64;
    let mut seen_inodes: std::collections::BTreeSet<(u64, u64)> = std::collections::BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            // Unreadable directory could hide quota usage; treat as over quota.
            return u64::MAX;
        };
        for entry in rd.flatten() {
            let Ok(md) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if md.file_type().is_dir() {
                stack.push(entry.path());
            } else if md.file_type().is_file() {
                seen_inodes.insert((md.dev(), md.ino()));
                total = total.saturating_add(md.len());
            }
        }
    }
    // Include unlinked files still held open by sandbox processes.
    let root_str = root.to_string_lossy();
    for pid in proc_tree(sandbox_pid) {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let target_s = target.to_string_lossy();
            if target_s.starts_with(root_str.as_ref()) && target_s.ends_with(" (deleted)") {
                if let Ok(md) = std::fs::metadata(fd.path()) {
                    if seen_inodes.insert((md.dev(), md.ino())) {
                        total = total.saturating_add(md.len());
                    }
                }
            }
        }
    }
    total
}

fn validate_output_metadata(path: &Path, max_bytes: u64) -> Result<u64, CompileFailure> {
    let md = std::fs::symlink_metadata(path).map_err(|_| {
        CompileFailure::new(
            "missing_output",
            format!("dex2oat produced no output {}", path.display()),
        )
    })?;
    if !md.file_type().is_file() {
        return Err(CompileFailure::new(
            "invalid_output",
            "dex2oat output is not a regular file",
        ));
    }
    if md.len() == 0 {
        return Err(CompileFailure::new(
            "empty_output",
            "dex2oat produced empty output",
        ));
    }
    if md.len() > max_bytes {
        return Err(CompileFailure::new(
            "output_too_large",
            "dex2oat output exceeds configured limit",
        ));
    }
    Ok(md.len())
}

async fn run_compile(
    cfg: &Config,
    cas: &Cas,
    runtime_rec: &RuntimeRecord,
    job: &ClaimedJob,
    cancel: &Notify,
    workdir: &Path,
    logical_root: &str,
) -> (
    Result<(PathBuf, PathBuf, String), CompileFailure>,
    AttemptDiagnostics,
) {
    let start = std::time::Instant::now();
    let mut diag = AttemptDiagnostics::default();

    let prep = async {
        let apk_path = cas.blob_path(&job.apk_sha256);
        let profile_bytes = tokio::fs::read(cas.blob_path(&job.profile_sha256))
            .await
            .map_err(|e| CompileFailure::new("storage_error", format!("read profile blob: {e}")))?;
        let apk_bytes = tokio::fs::read(&apk_path)
            .await
            .map_err(|e| CompileFailure::new("storage_error", format!("read apk blob: {e}")))?;
        let crc_map = apk::dex_crc_map(&apk_bytes)
            .map_err(|e| CompileFailure::new("invalid_apk", e.to_string()))?;
        let kind = match job.manifest.profile.kind.as_str() {
            "baseline" => ProfileKind::Baseline,
            _ => ProfileKind::Profile,
        };
        let normalized_profile =
            normalize_profile(&profile_bytes, &crc_map, kind, cfg.profile_max_bytes)
                .map_err(|e| CompileFailure::new("invalid_profile", e.to_string()))?;
        let profile_path = workdir.join("profile.prof");
        tokio::fs::write(&profile_path, &normalized_profile)
            .await
            .map_err(|e| CompileFailure::new("io_error", format!("write profile: {e}")))?;

        let base = job.dex_path.trim_start_matches('/').replace('/', "@") + "@classes.dex";
        let oat_host = workdir.join(&base);
        let vdex_host = workdir.join(art_cache_name(&job.dex_path, "vdex"));
        let _ = std::fs::remove_file(&oat_host);
        let _ = std::fs::remove_file(&vdex_host);

        let root_dir = cfg.work_dir.join(format!("job-{}-root", job.id));
        let _ = std::fs::remove_dir_all(&root_dir);
        let (program, args): (String, Vec<String>) = match cfg.sandbox_mode {
            SandboxMode::Bwrap => {
                let a = build_sandbox_args(cfg, runtime_rec, job, &apk_path, workdir, logical_root);
                (cfg.sandbox_bwrap_bin.to_string_lossy().to_string(), a)
            }
            SandboxMode::Unshare => {
                let all = build_unshare_invocation(
                    cfg,
                    runtime_rec,
                    job,
                    &apk_path,
                    workdir,
                    &root_dir,
                    logical_root,
                )
                .map_err(|e| CompileFailure::new("sandbox_setup_failed", e.to_string()))?;
                let mut it = all.into_iter();
                let program = it
                    .next()
                    .ok_or_else(|| CompileFailure::new("sandbox_setup_failed", "empty command"))?;
                (program, it.collect())
            }
            SandboxMode::None => {
                let runtime_host = Path::new(&runtime_rec.source_path);
                let boot = format!(
                    "{}/lib/art/../java/dex/art/oat/boot.art",
                    runtime_host.to_string_lossy().trim_end_matches('/')
                );
                let dex2oat = runtime_host
                    .join("bin/dex2oat-nr")
                    .to_string_lossy()
                    .to_string();
                let a = vec![
                    format!("--dex-file={}", apk_path.to_string_lossy()),
                    format!("--oat-file={}", oat_host.to_string_lossy()),
                    format!("--profile-file={}", profile_path.to_string_lossy()),
                    "--instruction-set=arm".into(),
                    format!(
                        "--instruction-set-features={}",
                        runtime_rec.instruction_features
                    ),
                    "--host".into(),
                    format!("--boot-image={boot}"),
                ];
                (dex2oat, a)
            }
        };
        Ok::<_, CompileFailure>((apk_path, profile_path, oat_host, vdex_host, program, args))
    }
    .await;

    let (apk_path, profile_path, oat_host, vdex_host, program, args) = match prep {
        Ok(v) => v,
        Err(e) => {
            diag.wall_ms = start.elapsed().as_millis() as i64;
            return (Err(e), diag);
        }
    };
    let _ = (&apk_path, &profile_path);

    let cancel_fut = cancel.notified();
    tokio::pin!(cancel_fut);
    let cpu_limit = cfg.worker_cpu_limit_seconds;
    let mem_limit = cfg.worker_memory_limit_mb;
    let disk_limit = cfg.worker_disk_quota_mb;
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if cfg.sandbox_mode != SandboxMode::None {
        unsafe {
            cmd.pre_exec(move || {
                set_rlimit(libc::RLIMIT_CPU, cpu_limit, cpu_limit)?;
                // qemu-user reserves a multi-GiB virtual address window for the ARM guest; the
                // configured memory limit bounds guest/worker RSS (use cgroups for strict RSS),
                // while RLIMIT_AS adds the qemu address-space reserve on top.
                if mem_limit > 0 {
                    let as_mb = mem_limit.saturating_add(8192);
                    let as_bytes = as_mb.saturating_mul(1024 * 1024);
                    set_rlimit(libc::RLIMIT_AS, as_bytes, as_bytes)?;
                }
                set_rlimit(
                    libc::RLIMIT_FSIZE,
                    disk_limit.saturating_mul(1024 * 1024),
                    disk_limit.saturating_mul(1024 * 1024),
                )?;
                Ok(())
            });
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            diag.wall_ms = start.elapsed().as_millis() as i64;
            return (
                Err(CompileFailure::new(
                    "sandbox_spawn_failed",
                    format!("spawn sandbox: {e}"),
                )),
                diag,
            );
        }
    };
    let pid = child.id() as i32;
    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");
    drop(child);

    let max_log = cfg.job_log_max_bytes;
    let stdout_task = tokio::task::spawn_blocking(move || read_limited(stdout_pipe, max_log));
    let stderr_task = tokio::task::spawn_blocking(move || read_limited(stderr_pipe, max_log));
    let wait_task = tokio::task::spawn_blocking(move || wait_for_child(pid));
    tokio::pin!(wait_task);

    let timeout = Duration::from_secs(cfg.dex2oat_timeout_seconds.max(1));
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);
    let mut monitor = tokio::time::interval(Duration::from_millis(100));
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let disk_limit_bytes = cfg.worker_disk_quota_mb.saturating_mul(1024 * 1024);
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let mut max_user_ticks = 0u64;
    let mut max_sys_ticks = 0u64;
    let mut max_rss_sampled_kb = 0u64;
    let mut forced_failure: Option<CompileFailure> = None;
    let wait_join = loop {
        tokio::select! {
            res = &mut wait_task => break res,
            _ = &mut sleep => {
                kill_process_tree(pid);
                forced_failure = Some(CompileFailure::new("timeout", "dex2oat timed out"));
                break (&mut wait_task).await;
            }
            _ = &mut cancel_fut => {
                kill_process_tree(pid);
                forced_failure = Some(CompileFailure::canceled());
                break (&mut wait_task).await;
            }
            _ = monitor.tick() => {
                let (u, st, rss) = sample_proc_tree(pid);
                max_user_ticks = max_user_ticks.max(u);
                max_sys_ticks = max_sys_ticks.max(st);
                max_rss_sampled_kb = max_rss_sampled_kb.max(rss);
                if disk_limit_bytes > 0 && dir_usage_bytes(workdir, pid) > disk_limit_bytes {
                    kill_process_tree(pid);
                    forced_failure = Some(CompileFailure::new(
                        "disk_quota_exceeded",
                        "sandbox work directory exceeded configured disk quota",
                    ));
                    break (&mut wait_task).await;
                }
            }
        }
    };
    diag.cpu_user_ms = (max_user_ticks.saturating_mul(1000) / clk_tck) as i64;
    diag.cpu_sys_ms = (max_sys_ticks.saturating_mul(1000) / clk_tck) as i64;
    diag.max_rss_kb = max_rss_sampled_kb as i64;

    let (out_bytes, out_trunc, out_total) = stdout_task.await.unwrap_or((Vec::new(), false, 0));
    let (err_bytes, err_trunc, err_total) = stderr_task.await.unwrap_or((Vec::new(), false, 0));
    diag.stdout = clean_log(&out_bytes);
    diag.stderr = clean_log(&err_bytes);
    diag.stdout_truncated = out_trunc;
    diag.stderr_truncated = err_trunc;
    diag.stdout_bytes = out_total;
    diag.stderr_bytes = err_total;
    diag.wall_ms = start.elapsed().as_millis() as i64;

    let wait_result = match wait_join {
        Ok(Ok(info)) => {
            diag.exit_code = info.exit_code;
            diag.signal = info.signal;
            diag.cpu_user_ms = diag.cpu_user_ms.max(info.cpu_user_ms);
            diag.cpu_sys_ms = diag.cpu_sys_ms.max(info.cpu_sys_ms);
            diag.max_rss_kb = diag.max_rss_kb.max(info.max_rss_kb);
            Ok(info)
        }
        Ok(Err(e)) => Err(CompileFailure::new("compile_error", e)),
        Err(e) => Err(CompileFailure::new(
            "compile_error",
            format!("wait task: {e}"),
        )),
    };

    if let Some(failure) = forced_failure {
        return (Err(failure), diag);
    }
    let info = match wait_result {
        Ok(i) => i,
        Err(e) => return (Err(e), diag),
    };
    if !info.success {
        let tail = format!(
            "{}\n{}",
            log_tail(diag.stdout.as_bytes(), 800),
            log_tail(diag.stderr.as_bytes(), 800)
        );
        let status = match (info.exit_code, info.signal) {
            (Some(c), _) => format!("exit code {c}"),
            (_, Some(s)) => format!("signal {s}"),
            _ => "unknown status".into(),
        };
        return (
            Err(CompileFailure::new(
                "dex2oat_failed",
                format!("dex2oat failed ({status}): {}", tail.trim()),
            )),
            diag,
        );
    }
    let oat_size = match validate_output_metadata(&oat_host, cfg.artifact_max_bytes) {
        Ok(sz) => sz,
        Err(e) => return (Err(e), diag),
    };
    let vdex_size = match validate_output_metadata(&vdex_host, cfg.artifact_max_bytes) {
        Ok(sz) => sz,
        Err(e) => return (Err(e), diag),
    };
    if oat_size.saturating_add(vdex_size) > cfg.artifact_max_bytes {
        return (
            Err(CompileFailure::new(
                "output_too_large",
                "combined dex2oat outputs exceed configured artifact limit",
            )),
            diag,
        );
    }
    (Ok((vdex_host, oat_host, String::new())), diag)
}

fn build_artifact_bundle(
    job: &ClaimedJob,
    runtime_rec: &RuntimeRecord,
    cache_key: &str,
    vdex_path: &Path,
    oat_path: &Path,
    cfg: &Config,
    signer: Option<&ArtifactSigner>,
) -> anyhow::Result<(Vec<u8>, Value, Option<String>)> {
    let vdex = read_regular_output(vdex_path, cfg.artifact_max_bytes)
        .map_err(|e| anyhow!("vdex output rejected: {e}"))?;
    let oat = read_regular_output(oat_path, cfg.artifact_max_bytes)
        .map_err(|e| anyhow!("dex output rejected: {e}"))?;
    let vdex_name = art_cache_name(&job.dex_path, "vdex");
    let dex_name = art_cache_name(&job.dex_path, "dex");
    let files_json = json!([
        {"name": vdex_name, "sha256": sha256_hex(&vdex), "size": vdex.len()},
        {"name": dex_name, "sha256": sha256_hex(&oat), "size": oat.len()},
    ]);
    let manifest = json!({
        "schema": "atl-aot-artifact/1",
        "cache_key": cache_key,
        "runtime": {
            "fingerprint": format!("sha256:{}", runtime_rec.fingerprint),
            "image": runtime_rec.image,
            "prep_stamp": runtime_rec.prep_stamp,
        },
        "app": {
            "appid": job.appid,
            "dex_path": job.dex_path,
            "apk_sha256": format!("sha256:{}", job.apk_sha256),
        },
        "profile": {
            "sha256": format!("sha256:{}", job.profile_sha256),
            "format": "art-profile-010",
            "kind": job.manifest.profile.kind,
        },
        "compiler": {
            "filter": job.manifest.compiler.filter,
            "dex2oat_sha256": format!("sha256:{}", runtime_rec.dex2oat_sha256),
        },
        "files": files_json,
        "created_at": chrono::Utc::now().to_rfc3339(),
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    let signature_json = if let Some(s) = signer {
        let envelope = s.sign_manifest(&manifest_bytes);
        Some(crate::signing::envelope_json(&envelope)?)
    } else {
        None
    };

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut entries: Vec<(String, &[u8])> =
            vec![("manifest.json".to_string(), manifest_bytes.as_slice())];
        if let Some(sig) = signature_json.as_deref() {
            entries.push(("manifest.sig".to_string(), sig.as_bytes()));
        }
        entries.push((vdex_name, vdex.as_slice()));
        entries.push((dex_name, oat.as_slice()));
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, &name, data)?;
        }
        builder.finish()?;
    }
    let level = 3;
    let compressed = zstd::stream::encode_all(&tar_buf[..], level)?;
    let _ = cfg;
    Ok((compressed, files_json, signature_json))
}

async fn insert_attempt<'e, E>(
    executor: E,
    cfg: &Config,
    job: &ClaimedJob,
    attempt_state: &str,
    error_code: Option<&str>,
    error_message: Option<&str>,
    diag: &AttemptDiagnostics,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO job_attempts (
             job_id, attempt, worker_id, state, error_code, error_message, exit_code, signal,
             started_at, finished_at, wall_ms, cpu_user_ms, cpu_sys_ms, max_rss_kb,
             stdout_bytes, stderr_bytes, stdout, stderr, stdout_truncated, stderr_truncated)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,
                 clock_timestamp() - ($9::bigint * interval '1 millisecond'), clock_timestamp(),
                 $9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
         ON CONFLICT (job_id, attempt) DO UPDATE SET
             worker_id=EXCLUDED.worker_id, state=EXCLUDED.state,
             error_code=EXCLUDED.error_code, error_message=EXCLUDED.error_message,
             exit_code=EXCLUDED.exit_code, signal=EXCLUDED.signal,
             finished_at=EXCLUDED.finished_at, wall_ms=EXCLUDED.wall_ms,
             cpu_user_ms=EXCLUDED.cpu_user_ms, cpu_sys_ms=EXCLUDED.cpu_sys_ms,
             max_rss_kb=EXCLUDED.max_rss_kb, stdout_bytes=EXCLUDED.stdout_bytes,
             stderr_bytes=EXCLUDED.stderr_bytes, stdout=EXCLUDED.stdout, stderr=EXCLUDED.stderr,
             stdout_truncated=EXCLUDED.stdout_truncated, stderr_truncated=EXCLUDED.stderr_truncated",
    )
    .bind(job.id)
    .bind(job.attempts)
    .bind(&cfg.worker_id)
    .bind(attempt_state)
    .bind(error_code)
    .bind(error_message)
    .bind(diag.exit_code)
    .bind(diag.signal)
    .bind(diag.wall_ms.max(0))
    .bind(diag.cpu_user_ms.max(0))
    .bind(diag.cpu_sys_ms.max(0))
    .bind(diag.max_rss_kb.max(0))
    .bind(diag.stdout_bytes.min(i64::MAX as u64) as i64)
    .bind(diag.stderr_bytes.min(i64::MAX as u64) as i64)
    .bind(&diag.stdout)
    .bind(&diag.stderr)
    .bind(diag.stdout_truncated)
    .bind(diag.stderr_truncated)
    .execute(executor)
    .await?;
    Ok(())
}

async fn complete_success(
    pool: &PgPool,
    cfg: &Config,
    cas: &Cas,
    job: &ClaimedJob,
    artifact: &CompiledArtifact,
    diag: &AttemptDiagnostics,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let owner: Option<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT state, lease_owner, appid, dex_path FROM compile_jobs WHERE id=$1 FOR UPDATE",
    )
    .bind(job.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state, lease_owner, _, _)) = owner else {
        return Ok(false);
    };
    if lease_owner.as_deref() != Some(cfg.worker_id.as_str())
        || !matches!(state.as_str(), "leased" | "running")
    {
        return Ok(false);
    }
    let manifest_value = serde_json::to_value(&job.manifest)?;
    let manifest_sha = sha256_hex(&serde_json::to_vec(&job.manifest)?);
    sqlx::query(
        "INSERT INTO artifacts (cache_key, runtime_fingerprint, manifest, manifest_sha256, bundle_sha256,
                                bundle_size, bundle_storage_key, files, created_by_job, last_access_at,
                                state, signature)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp(),'committed',$10)
         ON CONFLICT (cache_key) DO UPDATE SET
             bundle_sha256=EXCLUDED.bundle_sha256,
             bundle_size=EXCLUDED.bundle_size,
             bundle_storage_key=EXCLUDED.bundle_storage_key,
             files=EXCLUDED.files,
             signature=EXCLUDED.signature,
             last_access_at=clock_timestamp()
         WHERE artifacts.signature IS NULL AND EXCLUDED.signature IS NOT NULL",
    )
    .bind(&artifact.cache_key)
    .bind(&job.runtime_fingerprint)
    .bind(&manifest_value)
    .bind(&manifest_sha)
    .bind(&artifact.bundle_sha256)
    .bind(artifact.bundle_size as i64)
    .bind(Cas::artifact_key(&artifact.cache_key))
    .bind(&artifact.files)
    .bind(job.id)
    .bind(artifact.signature.as_deref())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE compile_jobs
         SET state='succeeded', result_artifact_key=$2, finished_at=clock_timestamp(),
             updated_at=clock_timestamp(), lease_owner=NULL, lease_expires_at=NULL,
             error_code=NULL, error_message=NULL
         WHERE id=$1",
    )
    .bind(job.id)
    .bind(&artifact.cache_key)
    .execute(&mut *tx)
    .await?;
    insert_attempt(&mut *tx, cfg, job, "succeeded", None, None, diag).await?;
    let audit = AuditEntry {
        request_id: None,
        actor: format!("worker:{}", cfg.worker_id),
        action: "job.succeed".into(),
        resource_type: "compile_job".into(),
        resource_id: Some(job.id.to_string()),
        outcome: "ok".into(),
        source_ip: None,
        user_agent: None,
        details: json!({
            "cache_key": artifact.cache_key,
            "attempts": job.attempts,
            "wall_ms": diag.wall_ms,
            "max_rss_kb": diag.max_rss_kb,
            "cpu_user_ms": diag.cpu_user_ms,
            "cpu_sys_ms": diag.cpu_sys_ms,
            "signed": artifact.signature.is_some(),
        }),
    };
    if let Err(e) = write_audit(&mut *tx, cfg.audit_max_detail_bytes, audit).await {
        tracing::error!(error = %e, "audit insert failed in job completion");
        if cfg.audit_required {
            return Err(e.into());
        }
    }
    tx.commit().await?;
    let _ = cas;
    Ok(true)
}

async fn complete_failure(
    pool: &PgPool,
    cfg: &Config,
    job: &ClaimedJob,
    failure: &CompileFailure,
    diag: &AttemptDiagnostics,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let row: Option<(i32, i32, bool, String)> = sqlx::query_as(
        "SELECT attempts, max_attempts, cancel_requested, state FROM compile_jobs WHERE id=$1 FOR UPDATE",
    )
    .bind(job.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((attempts, max_attempts, cancel_requested, state)) = row else {
        return Ok(());
    };
    if !matches!(state.as_str(), "leased" | "running") {
        return Ok(());
    }
    let canceled = failure.canceled || cancel_requested;
    let will_retry = !canceled && attempts < max_attempts;
    let state_new = if canceled {
        "canceled"
    } else if will_retry {
        "queued"
    } else {
        "failed"
    };
    let backoff = if will_retry {
        let exp = (attempts.max(1) - 1).min(30) as u32;
        let secs = cfg
            .job_backoff_base_seconds
            .saturating_mul(1u64 << exp)
            .min(cfg.job_backoff_max_seconds)
            .max(1);
        secs as i64
    } else {
        0
    };
    sqlx::query(
        "UPDATE compile_jobs
         SET state=$2,
             lease_owner=NULL,
             lease_expires_at=NULL,
             error_code=$3,
             error_message=$4,
             run_after=clock_timestamp() + ($5::bigint * interval '1 second'),
             finished_at=CASE WHEN $2 IN ('failed','canceled') THEN clock_timestamp() ELSE NULL END,
             updated_at=clock_timestamp()
         WHERE id=$1",
    )
    .bind(job.id)
    .bind(state_new)
    .bind(failure.code)
    .bind(&failure.message)
    .bind(backoff)
    .execute(&mut *tx)
    .await?;
    let attempt_state = if canceled { "canceled" } else { "failed" };
    insert_attempt(
        &mut *tx,
        cfg,
        job,
        attempt_state,
        Some(failure.code),
        Some(&failure.message),
        diag,
    )
    .await?;
    let audit = AuditEntry {
        request_id: None,
        actor: format!("worker:{}", cfg.worker_id),
        action: if will_retry {
            "job.retry".into()
        } else if canceled {
            "job.cancel".into()
        } else {
            "job.fail".into()
        },
        resource_type: "compile_job".into(),
        resource_id: Some(job.id.to_string()),
        outcome: if canceled {
            "denied".into()
        } else {
            "error".into()
        },
        source_ip: None,
        user_agent: None,
        details: json!({
            "code": failure.code,
            "attempts": attempts,
            "max_attempts": max_attempts,
            "wall_ms": diag.wall_ms,
            "max_rss_kb": diag.max_rss_kb,
        }),
    };
    if let Err(e) = write_audit(&mut *tx, cfg.audit_max_detail_bytes, audit).await {
        tracing::error!(error = %e, "audit insert failed in job failure");
        if cfg.audit_required {
            return Err(e.into());
        }
    }
    tx.commit().await?;
    Ok(())
}

async fn process_job(
    pool: &PgPool,
    cfg: Arc<Config>,
    cas: Arc<Cas>,
    metrics: Arc<Metrics>,
    signer: Option<Arc<ArtifactSigner>>,
    mut job: ClaimedJob,
) -> anyhow::Result<()> {
    // Validate runtime and cache key before doing any work.
    let empty_diag = AttemptDiagnostics::default();
    let runtime_rec = match runtime::fetch_runtime(pool, &job.runtime_fingerprint).await? {
        Some(r) => r,
        None => {
            let failure = CompileFailure::new("runtime_disabled", "runtime no longer active");
            complete_failure(pool, &cfg, &job, &failure, &empty_diag).await?;
            return Ok(());
        }
    };
    let expected_path = format!(
        "{}/{}/app.apk",
        cfg.app_logical_root.to_string_lossy().trim_end_matches('/'),
        job.appid
    );
    let normalized = match validate_manifest(&job.manifest, &runtime_rec, &expected_path) {
        Ok(m) => m,
        Err(e) => {
            complete_failure(
                pool,
                &cfg,
                &job,
                &CompileFailure::new("invalid_manifest", e.to_string()),
                &empty_diag,
            )
            .await?;
            return Ok(());
        }
    };
    let key = compute_cache_key(&normalized, &runtime_rec);
    if key != job.cache_key {
        complete_failure(
            pool,
            &cfg,
            &job,
            &CompileFailure::new(
                "cache_key_mismatch",
                "stored cache key does not match manifest",
            ),
            &empty_diag,
        )
        .await?;
        return Ok(());
    }
    job.manifest = normalized;

    // If an artifact already exists (race), finish immediately.
    let existing: Option<(String, i64, serde_json::Value, Option<String>)> = sqlx::query_as(
        "SELECT bundle_sha256, bundle_size, files, signature FROM artifacts WHERE cache_key=$1 AND state='committed'",
    )
    .bind(&key)
    .fetch_optional(pool)
    .await?;
    let mut replacing_unsigned = false;
    if let Some((bundle_sha256, bundle_size, files, signature)) = existing {
        if signer.is_some() && signature.is_none() {
            replacing_unsigned = true;
        } else {
            let artifact = CompiledArtifact {
                cache_key: key,
                bundle_sha256,
                bundle_size: bundle_size as u64,
                files,
                signature,
            };
            let _ = complete_success(pool, &cfg, &cas, &job, &artifact, &empty_diag).await?;
            return Ok(());
        }
    }

    mark_running(pool, &cfg, job.id).await?;
    let compile_started = std::time::Instant::now();
    let workdir = cfg.work_dir.join(format!("job-{}", job.id));
    let _ = tokio::fs::remove_dir_all(&workdir).await;
    let _ = tokio::fs::remove_dir_all(cfg.work_dir.join(format!("job-{}-root", job.id))).await;
    tokio::fs::create_dir_all(&workdir)
        .await
        .with_context(|| format!("create workdir {}", workdir.display()))?;

    let cancel = Arc::new(Notify::new());
    let stop = Arc::new(AtomicBool::new(false));
    let hb = tokio::spawn(heartbeat_loop(
        pool.clone(),
        cfg.clone(),
        job.id,
        cancel.clone(),
        stop.clone(),
    ));

    let logical_root = cfg.runtime_logical_root.to_string_lossy().to_string();
    let (result, diag) = run_compile(
        &cfg,
        &cas,
        &runtime_rec,
        &job,
        &cancel,
        &workdir,
        &logical_root,
    )
    .await;
    stop.store(true, Ordering::Relaxed);
    hb.abort();

    match result {
        Ok((vdex_path, oat_path, _)) => {
            let bundle_res = {
                let job2 = job.clone();
                let rt2 = runtime_rec.clone();
                let key2 = key.clone();
                let vdex = vdex_path.clone();
                let oat = oat_path.clone();
                let cfg2 = cfg.clone();
                let signer2 = signer.clone();
                tokio::task::spawn_blocking(move || {
                    build_artifact_bundle(
                        &job2,
                        &rt2,
                        &key2,
                        &vdex,
                        &oat,
                        &cfg2,
                        signer2.as_deref(),
                    )
                })
                .await
                .map_err(|e| anyhow!("bundle task: {e}"))
                .and_then(|r| r)
            };
            let (bundle, files, signature) = match bundle_res {
                Ok(v) => v,
                Err(e) => {
                    let failure = CompileFailure::new("bundle_failed", e.to_string());
                    complete_failure(pool, &cfg, &job, &failure, &diag).await?;
                    let _ = tokio::fs::remove_dir_all(&workdir).await;
                    let _ = tokio::fs::remove_dir_all(
                        cfg.work_dir.join(format!("job-{}-root", job.id)),
                    )
                    .await;
                    return Ok(());
                }
            };
            if bundle.len() as u64 > cfg.artifact_max_bytes {
                let failure = CompileFailure::new(
                    "artifact_too_large",
                    "generated artifact exceeds configured limit",
                );
                complete_failure(pool, &cfg, &job, &failure, &diag).await?;
                metrics.inc("jobs.failed");
                let _ = tokio::fs::remove_dir_all(&workdir).await;
                return Ok(());
            }
            let bundle_sha = sha256_hex(&bundle);
            let (staging_name, mut file) = cas.new_staging_file("artifact").await?;
            file.write_all(&bundle).await?;
            cas.finish_file(file).await?;
            if replacing_unsigned {
                cas.ensure_artifact_removed(&key).await?;
            }
            cas.publish_artifact(&staging_name, &key).await?;
            let artifact = CompiledArtifact {
                cache_key: key.clone(),
                bundle_sha256: bundle_sha,
                bundle_size: bundle.len() as u64,
                files,
                signature,
            };
            let completed = complete_success(pool, &cfg, &cas, &job, &artifact, &diag).await?;
            if completed {
                let _ = sqlx::query("SELECT pg_notify($1, $2)")
                    .bind(&cfg.db_listen_channel)
                    .bind(&job.id.to_string())
                    .execute(pool)
                    .await;
                metrics.observe_compile_ms(compile_started.elapsed().as_secs_f64() * 1000.0);
                metrics.inc("jobs.completed");
                tracing::info!(
                    job_id = %job.id,
                    cache_key = %key,
                    wall_ms = diag.wall_ms,
                    max_rss_kb = diag.max_rss_kb,
                    cpu_user_ms = diag.cpu_user_ms,
                    cpu_sys_ms = diag.cpu_sys_ms,
                    "compile job succeeded"
                );
            } else {
                tracing::warn!(job_id = %job.id, "compile job lost lease before completion");
            }
            let _ = tokio::fs::remove_dir_all(&workdir).await;
            let _ =
                tokio::fs::remove_dir_all(cfg.work_dir.join(format!("job-{}-root", job.id))).await;
            Ok(())
        }
        Err(failure) => {
            tracing::warn!(
                job_id = %job.id,
                code = failure.code,
                error = %failure.message,
                wall_ms = diag.wall_ms,
                "compile job failed"
            );
            if failure.code == "timeout" {
                metrics.inc("workers.sandbox_timeouts");
            }
            let canceled = failure.canceled;
            let will_retry = !canceled && job.attempts < job.max_attempts;
            if canceled {
                metrics.inc("jobs.canceled");
            } else if will_retry {
                metrics.inc("jobs.retried");
            } else {
                metrics.inc("jobs.failed");
            }
            complete_failure(pool, &cfg, &job, &failure, &diag).await?;
            let _ = sqlx::query("SELECT pg_notify($1, $2)")
                .bind(&cfg.db_listen_channel)
                .bind(&job.id.to_string())
                .execute(pool)
                .await;
            let _ = tokio::fs::remove_dir_all(&workdir).await;
            let _ =
                tokio::fs::remove_dir_all(cfg.work_dir.join(format!("job-{}-root", job.id))).await;
            Ok(())
        }
    }
}

async fn worker_loop(
    index: usize,
    pool: PgPool,
    cfg: Arc<Config>,
    cas: Arc<Cas>,
    metrics: Arc<Metrics>,
    signer: Option<Arc<ArtifactSigner>>,
    mut shutdown: watch::Receiver<bool>,
    notify: Arc<Notify>,
) {
    tracing::info!(worker_index = index, "worker loop started");
    loop {
        if *shutdown.borrow() {
            break;
        }
        match claim_job(&pool, &cfg).await {
            Ok(Some(job)) => {
                metrics.worker_started();
                if let Err(e) = process_job(
                    &pool,
                    cfg.clone(),
                    cas.clone(),
                    metrics.clone(),
                    signer.clone(),
                    job,
                )
                .await
                {
                    tracing::error!(error = %e, "job processing error");
                }
                metrics.worker_stopped();
                continue;
            }
            Ok(None) => {}
            Err(e) => tracing::error!(error = %e, "job claim error"),
        }
        let sleep = tokio::time::sleep(Duration::from_millis(cfg.worker_poll_interval_ms.max(1)));
        tokio::select! {
            _ = sleep => {}
            _ = notify.notified() => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    tracing::info!(worker_index = index, "worker loop stopped");
}

async fn reap_once(pool: &PgPool, cfg: &Config, metrics: &Metrics) -> anyhow::Result<u64> {
    let mut tx = pool.begin().await?;
    let queued_canceled = sqlx::query(
        "UPDATE compile_jobs
         SET state='canceled', finished_at=clock_timestamp(), updated_at=clock_timestamp()
         WHERE state='queued' AND cancel_requested",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let expired: Vec<(Uuid, i32, i32, bool)> = sqlx::query_as(
        "SELECT id, attempts, max_attempts, cancel_requested
         FROM compile_jobs
         WHERE state IN ('leased','running') AND lease_expires_at < clock_timestamp()
         FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut count = queued_canceled;
    for (id, attempts, max_attempts, cancel_requested) in expired {
        let canceled = cancel_requested;
        let will_retry = !canceled && attempts < max_attempts;
        let state = if canceled {
            metrics.inc("jobs.canceled");
            "canceled"
        } else if will_retry {
            metrics.inc("reaper.requeues");
            metrics.inc("jobs.retried");
            "queued"
        } else {
            metrics.inc("reaper.expired_failures");
            metrics.inc("jobs.failed");
            "failed"
        };
        let backoff = if will_retry {
            let exp = (attempts.max(1) - 1).min(30) as u32;
            let secs = cfg
                .job_backoff_base_seconds
                .saturating_mul(1u64 << exp)
                .min(cfg.job_backoff_max_seconds)
                .max(1);
            secs as i64
        } else {
            0
        };
        sqlx::query(
            "UPDATE compile_jobs
             SET state=$2, lease_owner=NULL, lease_expires_at=NULL,
                 error_code=$3, error_message=$4,
                 run_after=clock_timestamp() + ($5::bigint * interval '1 second'),
                 finished_at=CASE WHEN $2 IN ('failed','canceled') THEN clock_timestamp() ELSE NULL END,
                 updated_at=clock_timestamp()
             WHERE id=$1",
        )
        .bind(id)
        .bind(state)
        .bind(if will_retry { "lease_expired" } else { "lease_expired_final" })
        .bind("worker lease expired before job completion")
        .bind(backoff)
        .execute(&mut *tx)
        .await?;
        count += 1;
    }
    tx.commit().await?;
    Ok(count)
}

async fn reaper_loop(
    pool: PgPool,
    cfg: Arc<Config>,
    metrics: Arc<Metrics>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            break;
        }
        match reap_once(&pool, &cfg, &metrics).await {
            Ok(n) if n > 0 => tracing::warn!(count = n, "reaped expired or canceled jobs"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "reaper error"),
        }
        let wait = Duration::from_secs(cfg.worker_reaper_interval_seconds.max(1));
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
        }
    }
}

pub struct Workers {
    pub shutdown: watch::Sender<bool>,
    pub handles: Vec<tokio::task::JoinHandle<()>>,
}

/// Starts worker loops (when `OATMEAL_ROLES` includes worker) and the lease reaper.
pub fn spawn(
    pool: PgPool,
    cfg: Arc<Config>,
    cas: Arc<Cas>,
    metrics: Arc<Metrics>,
    signer: Option<Arc<ArtifactSigner>>,
) -> Workers {
    let (tx, rx) = watch::channel(false);
    let mut handles = Vec::new();
    if cfg.roles.worker {
        let notify = Arc::new(Notify::new());
        // Optional LISTEN task wakes polling workers sooner on NOTIFY.
        if let Ok(opts) = cfg.database_url.parse::<sqlx::postgres::PgConnectOptions>() {
            let opts = opts.application_name(&cfg.db_app_name);
            let channel = cfg.db_listen_channel.clone();
            let notify2 = notify.clone();
            let mut stop_rx = rx.clone();
            let url = cfg.database_url.clone();
            handles.push(tokio::spawn(async move {
                let _ = opts;
                if let Ok(mut listener) = sqlx::postgres::PgListener::connect(&url).await {
                    if listener.listen(&channel).await.is_ok() {
                        loop {
                            tokio::select! {
                                _ = listener.recv() => notify2.notify_one(),
                                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                            }
                        }
                    }
                }
            }));
        }
        for i in 0..cfg.worker_concurrency.max(1) {
            let pool = pool.clone();
            let cfg = cfg.clone();
            let cas = cas.clone();
            let metrics = metrics.clone();
            let signer = signer.clone();
            let rx = rx.clone();
            let notify = notify.clone();
            handles.push(tokio::spawn(worker_loop(
                i, pool, cfg, cas, metrics, signer, rx, notify,
            )));
        }
        let pool = pool.clone();
        let cfg = cfg.clone();
        let rx = rx.clone();
        let reaper_metrics = metrics.clone();
        handles.push(tokio::spawn(reaper_loop(pool, cfg, reaper_metrics, rx)));
    }
    {
        let pool = pool.clone();
        let cfg = cfg.clone();
        let cas = cas.clone();
        let metrics = metrics.clone();
        let rx = rx.clone();
        handles.push(tokio::spawn(gc::loop_task(pool, cfg, cas, metrics, rx)));
    }
    Workers {
        shutdown: tx,
        handles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_output_rejects_symlinks_and_oversize() {
        let dir = std::env::temp_dir().join(format!("oatmeal-worker-test-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside");
        std::fs::write(&outside, b"secretdata").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(read_regular_output(&link, 1024).is_err());
        assert!(read_regular_output(&outside, 4).is_err());
        assert_eq!(read_regular_output(&outside, 1024).unwrap(), b"secretdata");
        let hard = dir.join("hard");
        std::fs::hard_link(&outside, &hard).unwrap();
        assert!(read_regular_output(&hard, 1024).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
