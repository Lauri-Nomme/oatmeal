use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use oatmeal_core::auth::hash_token;
use oatmeal_core::profile::{build_profile, build_profile_with_method_counts};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tempfile::TempDir;
use uuid::Uuid;

const TEST_TOKEN: &str = "it-test-token";
const ADMIN_TOKEN: &str = "it-admin-token";
const OTHER_TOKEN: &str = "it-other-token";
struct Fixtures {
    runtime_root: PathBuf,
    qemu_arm: PathBuf,
    apk: PathBuf,
}

fn fixtures() -> Option<Fixtures> {
    let runtime_root = PathBuf::from(std::env::var("OATMEAL_TEST_RUNTIME_ROOT").ok()?);
    let qemu_arm = PathBuf::from(std::env::var("OATMEAL_TEST_QEMU_ARM").ok()?);
    let apk = PathBuf::from(std::env::var("OATMEAL_TEST_APK").ok()?);
    if !runtime_root.join("bin/dex2oat-nr").exists() || !qemu_arm.exists() || !apk.exists() {
        return None;
    }
    Some(Fixtures {
        runtime_root,
        qemu_arm,
        apk,
    })
}

fn runtime_available() -> bool {
    fixtures().is_some() && Path::new("/usr/bin/bwrap").exists()
}

fn apk_fixture() -> PathBuf {
    fixtures().expect("fixtures available").apk
}

struct Server {
    child: Child,
    base: String,
    log_path: PathBuf,
    _tmp: TempDir,
    db_name: String,
    admin_url: String,
}

impl Server {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn create_database(base_url: &str, db_name: &str) -> anyhow::Result<String> {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(base_url)
        .await?;
    let sql = format!("CREATE DATABASE \"{}\"", db_name);
    sqlx::query(&sql).execute(&admin).await?;
    admin.close().await;
    let url = base_url.replace("/postgres", &format!("/{db_name}"));
    Ok(url)
}

async fn drop_database(base_url: &str, db_name: &str) {
    let Ok(admin) = PgPoolOptions::new()
        .max_connections(1)
        .connect(base_url)
        .await
    else {
        return;
    };
    let _ = sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1")
        .bind(db_name)
        .execute(&admin)
        .await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS \"{db_name}\""))
        .execute(&admin)
        .await;
    admin.close().await;
}

fn base_env() -> BTreeMap<String, String> {
    include_str!("../../../.env.example")
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

fn wait_port(port: u16, timeout: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server did not start listening on port {port}");
}

async fn start_server() -> Server {
    start_server_with(&[]).await
}

async fn start_server_with(extra: &[(&str, &str)]) -> Server {
    let fx = fixtures().expect("integration fixtures available");
    let runtime_root = fx.runtime_root.to_string_lossy().to_string();
    let qemu_arm = fx.qemu_arm.to_string_lossy().to_string();
    let tmp = tempfile::Builder::new()
        .prefix("oatmeal-it-")
        .tempdir()
        .unwrap();
    let root = tmp.path();
    let db_name = format!("oatmeal_it_{}", Uuid::now_v7().simple());
    let admin_url = std::env::var("OATMEAL_TEST_ADMIN_URL").unwrap_or_else(|_| {
        "postgresql://oatmeal:oatmeal_test@127.0.0.1:5432/postgres?sslmode=disable".into()
    });
    let db_url = create_database(&admin_url, &db_name)
        .await
        .expect("create test database");

    for d in ["cas", "staging", "work", "runtimes"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let tokens_path = root.join("tokens");
    let token_data = format!(
        "tester:{}\nadmin:{}\nother:{}\n",
        hash_token(TEST_TOKEN),
        hash_token(ADMIN_TOKEN),
        hash_token(OTHER_TOKEN)
    );
    std::fs::write(&tokens_path, token_data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let image = std::fs::read_to_string(Path::new(&runtime_root).join("IMAGE")).unwrap_or_default();
    let runtime_spec = json!({
        "image": image.trim(),
        "abi": "armeabi-v7a",
        "instruction_set": "arm",
        "instruction_features": "-div,-atomic_ldrd_strd,-armv8a",
        "root": runtime_root,
        "boot_art_rel": "lib/java/dex/art/oat/arm/boot.art",
        "boot_oat_rel": "lib/java/dex/art/oat/arm/boot.oat",
        "dex2oat_rel": "bin/dex2oat-nr",
        "runtime_jars": [
            {"name": "api-impl.jar", "path": "lib/java/dex/android_translation_layer/api-impl.jar"},
            {"name": "ghax.jar", "path": "lib/java/dex/android_translation_layer/ghax.jar"},
            {"name": "gstub.jar", "path": "lib/java/dex/android_translation_layer/gstub.jar"}
        ],
        "filters": ["verify", "speed-profile"],
        "class_loader_context": "PCL[ghax.jar];PCL[api-impl.jar]"
    });
    std::fs::write(
        root.join("runtimes/runtime.json"),
        serde_json::to_vec_pretty(&runtime_spec).unwrap(),
    )
    .unwrap();

    let port = free_port();
    let mut env = base_env();
    let overrides = [
        ("OATMEAL_ENV", "test".to_string()),
        ("OATMEAL_ROLES", "all".to_string()),
        ("OATMEAL_BIND_ADDR", "127.0.0.1".to_string()),
        ("OATMEAL_BIND_PORT", port.to_string()),
        ("OATMEAL_PUBLIC_BASE_PATH", "/aot".to_string()),
        (
            "OATMEAL_AUTH_TOKENS_FILE",
            tokens_path.to_string_lossy().to_string(),
        ),
        ("OATMEAL_AUTH_ADMIN_ACTORS", "admin".to_string()),
        ("OATMEAL_DATABASE_URL", db_url.clone()),
        (
            "OATMEAL_CAS_ROOT",
            root.join("cas").to_string_lossy().to_string(),
        ),
        (
            "OATMEAL_CAS_STAGING_ROOT",
            root.join("staging").to_string_lossy().to_string(),
        ),
        (
            "OATMEAL_WORK_DIR",
            root.join("work").to_string_lossy().to_string(),
        ),
        (
            "OATMEAL_RUNTIMES_DIR",
            root.join("runtimes").to_string_lossy().to_string(),
        ),
        (
            "OATMEAL_RUNTIME_STORE_DIR",
            root.join("runtime-store").to_string_lossy().to_string(),
        ),
        ("OATMEAL_QEMU_ARM", qemu_arm.clone()),
        ("OATMEAL_SANDBOX_MODE", "bwrap".to_string()),
        ("OATMEAL_SANDBOX_BWRAP_BIN", "/usr/bin/bwrap".to_string()),
        ("OATMEAL_RUNTIME_LOGICAL_ROOT", "/tmp/atlnr/atl".to_string()),
        (
            "OATMEAL_APP_LOGICAL_ROOT",
            "/media/developer/apps/usr/palm/applications".to_string(),
        ),
        ("OATMEAL_WORKER_ID", "it-worker-1".to_string()),
        ("OATMEAL_WORKER_CONCURRENCY", "1".to_string()),
        ("OATMEAL_QUEUE_MAX_DEPTH", "4".to_string()),
        ("OATMEAL_WORKER_POLL_INTERVAL_MS", "100".to_string()),
        ("OATMEAL_WORKER_LEASE_SECONDS", "10".to_string()),
        ("OATMEAL_WORKER_HEARTBEAT_SECONDS", "2".to_string()),
        ("OATMEAL_WORKER_REAPER_INTERVAL_SECONDS", "2".to_string()),
        ("OATMEAL_DEX2OAT_TIMEOUT_SECONDS", "60".to_string()),
        ("OATMEAL_JOB_TIMEOUT_SECONDS", "120".to_string()),
        ("OATMEAL_LOG_LEVEL", "info".to_string()),
        ("OATMEAL_METRICS_ENABLED", "false".to_string()),
        ("OATMEAL_COLLECTD_MODE", "none".to_string()),
    ];
    for (k, v) in overrides {
        env.insert(k.to_string(), v);
    }
    for (k, v) in extra {
        env.insert(k.to_string(), v.to_string());
    }

    let log_path = root.join("server.log");
    let log_file = File::create(&log_path).unwrap();

    let bin = env!("CARGO_BIN_EXE_oatmeal");
    let migrate = Command::new(bin)
        .arg("migrate")
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .envs(&env)
        .output()
        .expect("run migrate");
    assert!(
        migrate.status.success(),
        "migrate failed: {}\n{}",
        String::from_utf8_lossy(&migrate.stdout),
        String::from_utf8_lossy(&migrate.stderr)
    );

    let child = Command::new(bin)
        .arg("serve")
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("HOME", root)
        .envs(&env)
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn oatmeal");
    let server = Server {
        child,
        base: format!("http://127.0.0.1:{port}"),
        log_path,
        _tmp: tmp,
        db_name,
        admin_url,
    };
    wait_port(port, Duration::from_secs(20));
    let client = reqwest::Client::new();
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(resp) = client
            .get(format!("{}/health/ready", server.base))
            .send()
            .await
        {
            if resp.status().is_success() {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ready {
        panic!("server not ready; log:\n{}", server.log());
    }
    server
}

async fn cleanup_database(server: &Server) {
    drop_database(&server.admin_url, &server.db_name).await;
}

fn apk_dex_method_counts(apk: &Path, crcs: &BTreeMap<String, u32>) -> BTreeMap<String, u32> {
    let f = File::open(apk).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut out = BTreeMap::new();
    for (name, _) in crcs {
        let mut file = z.by_name(name).unwrap();
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data).unwrap();
        let n = if data.len() >= 0x5c {
            u32::from_le_bytes(data[0x58..0x5c].try_into().unwrap())
        } else {
            1
        };
        out.insert(name.clone(), n.max(1));
    }
    out
}

fn apk_dex_crcs(apk: &Path) -> BTreeMap<String, u32> {
    let f = File::open(apk).unwrap();
    let mut z = zip::ZipArchive::new(f).unwrap();
    let mut map = BTreeMap::new();
    for i in 0..z.len() {
        let file = z.by_index(i).unwrap();
        let name = file.name().to_string();
        if name == "classes.dex" || (name.starts_with("classes") && name.ends_with(".dex")) {
            map.insert(name, file.crc32());
        }
    }
    map
}

async fn put_blob(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    bytes: &[u8],
) -> reqwest::Response {
    let sha = oatmeal_core::cache_key::sha256_hex(bytes);
    client
        .put(format!("{base}/v1/blobs/{sha}"))
        .bearer_auth(token)
        .header("content-type", "application/octet-stream")
        .body(bytes.to_vec())
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_compile_and_download_flow() {
    if !runtime_available() {
        eprintln!("skipping: local ARM runtime/qemu/bwrap/APK fixture not available");
        return;
    }
    let server = start_server().await;
    let client = reqwest::Client::new();
    let base = server.base.clone();

    // health and auth
    let live = client
        .get(format!("{base}/health/live"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 200);
    let live_json: Value = live.json().await.unwrap();
    let version = live_json["version"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !version.is_empty(),
        "health/live must include version: {live_json}"
    );
    let ready: Value = client
        .get(format!("{base}/health/ready"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ready["version"], version);
    let unauth = client
        .get(format!("{base}/v1/capabilities"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let caps = client
        .get(format!("{base}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(caps.status(), 200);
    let caps_json: Value = caps.json().await.unwrap();
    let runtime = &caps_json["runtimes"][0];
    let fingerprint = runtime["fingerprint"].as_str().unwrap().to_string();
    let image = runtime["image"].as_str().unwrap().to_string();
    assert_eq!(caps_json["schema"], "atl-aot/1");
    assert_eq!(caps_json["version"], version);

    // upload blobs
    let apk_bytes = std::fs::read(apk_fixture()).unwrap();
    let apk_sha = oatmeal_core::cache_key::sha256_hex(&apk_bytes);
    let head_missing = client
        .head(format!("{base}/v1/blobs/{apk_sha}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(head_missing.status(), 404);

    let bad = client
        .put(format!("{base}/v1/blobs/{}", "0".repeat(64)))
        .bearer_auth(TEST_TOKEN)
        .body(apk_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 422);

    let put1 = put_blob(&client, &base, TEST_TOKEN, &apk_bytes).await;
    assert_eq!(put1.status(), 201);
    assert_eq!(put1.headers()["etag"], format!("\"{apk_sha}\""));
    let put2 = put_blob(&client, &base, TEST_TOKEN, &apk_bytes).await;
    assert_eq!(put2.status(), 204);
    let head = client
        .head(format!("{base}/v1/blobs/{apk_sha}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 204);
    assert_eq!(
        head.headers()["content-length"],
        apk_bytes.len().to_string()
    );

    let crc_map = apk_dex_crcs(&apk_fixture());
    let entries: Vec<(&str, u32)> = crc_map.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let method_counts = apk_dex_method_counts(&apk_fixture(), &crc_map);
    let count_refs: Vec<u32> = entries
        .iter()
        .map(|(name, _)| *method_counts.get(*name).unwrap_or(&1))
        .collect();
    let profile = build_profile_with_method_counts(&entries, &count_refs, 0);
    let profile_sha = oatmeal_core::cache_key::sha256_hex(&profile);
    let put_prof = put_blob(&client, &base, TEST_TOKEN, &profile).await;
    assert_eq!(put_prof.status(), 201);

    // invalid profile (wrong CRC) must be rejected before enqueue
    let bad_profile = build_profile(
        &entries
            .iter()
            .map(|(k, _)| (*k, 12345u32))
            .collect::<Vec<_>>(),
        0,
    );
    let bad_prof_sha = oatmeal_core::cache_key::sha256_hex(&bad_profile);
    let bad_prof_put = put_blob(&client, &base, TEST_TOKEN, &bad_profile).await;
    assert_eq!(bad_prof_put.status(), 201);

    let dex_crc32: Vec<Value> = crc_map
        .iter()
        .map(|(entry, crc)| json!({"entry": entry, "crc32": crc}))
        .collect();
    let manifest = json!({
        "schema": "atl-aot/1",
        "runtime": {"image": image, "fingerprint": fingerprint},
        "app": {
            "appid": "org.example.demo",
            "dex_path": "/media/developer/apps/usr/palm/applications/org.example.demo/app.apk",
            "apk_sha256": format!("sha256:{apk_sha}"),
            "dex_crc32": dex_crc32,
        },
        "profile": {"sha256": format!("sha256:{profile_sha}"), "format": "art-profile-010", "kind": "baseline"},
        "compiler": {"filter": "speed-profile"},
    });
    let mut bad_manifest = manifest.clone();
    bad_manifest["profile"]["sha256"] = json!(format!("sha256:{bad_prof_sha}"));
    let reject = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&bad_manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(reject.status(), 422);

    // unsupported runtime -> 409
    let mut bad_rt = manifest.clone();
    bad_rt["runtime"]["fingerprint"] = json!(format!("sha256:{}", "a".repeat(64)));
    let reject_rt = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&bad_rt)
        .send()
        .await
        .unwrap();
    assert_eq!(reject_rt.status(), 409);

    // submit compile
    let resp = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .header("idempotency-key", "it-1")
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        202,
        "body: {}",
        resp.text().await.unwrap_or_default()
    );
    let submitted: Value = resp.json().await.unwrap();
    let job_id = submitted["job"].as_str().unwrap().to_string();
    let key = submitted["key"].as_str().unwrap().to_string();
    assert_eq!(submitted["poll"], format!("/aot/v1/jobs/{job_id}"));

    // duplicate active submission returns same job
    let dup = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), 202);
    let dup_json: Value = dup.json().await.unwrap();
    assert_eq!(dup_json["job"], job_id);

    // job ownership: other actor denied
    let other = client
        .get(format!("{base}/v1/jobs/{job_id}"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 403);
    let admin_get = client
        .get(format!("{base}/v1/jobs/{job_id}"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_get.status(), 200);

    // poll until finished
    let mut final_job = Value::Null;
    for _ in 0..600 {
        let r = client
            .get(format!("{base}/v1/jobs/{job_id}"))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        let j: Value = r.json().await.unwrap();
        if matches!(
            j["status"].as_str(),
            Some("succeeded") | Some("failed") | Some("canceled")
        ) {
            final_job = j;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(
        final_job["status"],
        "succeeded",
        "job={final_job}\nlog:\n{}",
        server.log()
    );
    assert_eq!(final_job["key"], key);

    // Attempt diagnostics: logs and resource usage retained in PostgreSQL and exposed via API.
    let attempts_resp: Value = client
        .get(format!("{base}/v1/jobs/{job_id}/attempts"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let attempts = attempts_resp["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1, "attempts={attempts_resp}");
    let att = &attempts[0];
    assert_eq!(att["attempt"], 1);
    assert_eq!(att["state"], "succeeded");
    assert_eq!(att["exit_code"], 0);
    assert!(att["wall_ms"].as_i64().unwrap() > 0);
    assert!(att["max_rss_kb"].as_i64().unwrap() > 0);
    assert!(att["cpu_user_ms"].as_i64().unwrap() >= 0);
    assert!(att["stdout_bytes"].as_i64().unwrap() + att["stderr_bytes"].as_i64().unwrap() > 0);
    assert!(
        !att["stdout"].as_str().unwrap().is_empty() || !att["stderr"].as_str().unwrap().is_empty()
    );

    // artifact download
    let art = client
        .get(format!("{base}/v1/artifacts/{key}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(art.status(), 200);
    let etag = art.headers()["etag"].to_str().unwrap().to_string();
    assert_eq!(art.headers()["accept-ranges"], "bytes");
    let bundle = art.bytes().await.unwrap();
    let not_modified = client
        .get(format!("{base}/v1/artifacts/{key}"))
        .bearer_auth(TEST_TOKEN)
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_modified.status(), 304);
    let ranged = client
        .get(format!("{base}/v1/artifacts/{key}"))
        .bearer_auth(TEST_TOKEN)
        .header("range", "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(ranged.status(), 206);
    assert_eq!(ranged.bytes().await.unwrap(), bundle[..16]);

    // inspect bundle
    let tar_bytes = zstd::stream::decode_all(&bundle[..]).unwrap();
    let mut archive = tar::Archive::new(&tar_bytes[..]);
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut data).unwrap();
        files.insert(path, data);
    }
    let manifest_doc: Value =
        serde_json::from_slice(files.get("manifest.json").expect("manifest.json")).unwrap();
    assert_eq!(manifest_doc["cache_key"], key);
    assert_eq!(manifest_doc["runtime"]["prep_stamp"], runtime["prep_stamp"]);
    let expected_vdex =
        "media@developer@apps@usr@palm@applications@org.example.demo@app.apk@classes.vdex";
    let expected_dex =
        "media@developer@apps@usr@palm@applications@org.example.demo@app.apk@classes.dex";
    assert!(
        files.contains_key(expected_vdex),
        "files={:?}",
        files.keys().collect::<Vec<_>>()
    );
    assert!(files.contains_key(expected_dex));
    assert!(!files[expected_vdex].is_empty());
    assert!(!files[expected_dex].is_empty());

    // cache hit on resubmission
    let cached = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(cached.status(), 200);
    let cached_json: Value = cached.json().await.unwrap();
    assert_eq!(cached_json["status"], "cached");
    assert_eq!(cached_json["key"], key);
    assert_eq!(cached_json["artifact"], format!("/aot/v1/artifacts/{key}"));

    // idempotent resubmission returns cached artifact
    let idem = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .header("idempotency-key", "it-1")
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(idem.status(), 200);

    // audit rows were written
    let db_url = server
        .admin_url
        .replace("/postgres", &format!("/{}", server.db_name));
    let pool = PgPool::connect(&db_url).await.unwrap();
    let count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM audit_log WHERE action='compile.submit'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(count.0 >= 1);

    // Trusted proxy headers resolve the real client IP for audit records.
    let realip_blob = b"real-client-ip-test".to_vec();
    let realip_sha = oatmeal_core::cache_key::sha256_hex(&realip_blob);
    let realip_resp = client
        .put(format!("{base}/v1/blobs/{realip_sha}"))
        .bearer_auth(TEST_TOKEN)
        .header("x-real-ip", "203.0.113.77")
        .header("x-forwarded-for", "198.51.100.1, 203.0.113.77")
        .body(realip_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(realip_resp.status(), 201);
    let (audit_ip,): (String,) = sqlx::query_as(
        "SELECT host(source_ip) FROM audit_log WHERE action='blob.put' AND resource_id=$1 LIMIT 1",
    )
    .bind(&realip_sha)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_ip, "203.0.113.77");
    pool.close().await;
    cleanup_database(&server).await;
    let _ = std::io::stderr().flush();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_deletes_expired_orphan_blob_and_audit_partitions_exist() {
    if !runtime_available() {
        eprintln!("skipping: integration fixtures not available");
        return;
    }
    let server = start_server_with(&[
        ("OATMEAL_GC_INTERVAL_SECONDS", "1"),
        ("OATMEAL_BLOB_RETENTION_DAYS", "1"),
        ("OATMEAL_ARTIFACT_RETENTION_DAYS", "1"),
    ])
    .await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let blob = b"orphan-blob-for-gc".to_vec();
    let sha = oatmeal_core::cache_key::sha256_hex(&blob);
    let put = put_blob(&client, &base, TEST_TOKEN, &blob).await;
    assert_eq!(put.status(), 201);
    let db_url = server
        .admin_url
        .replace("/postgres", &format!("/{}", server.db_name));
    let pool = PgPool::connect(&db_url).await.unwrap();
    sqlx::query("UPDATE blobs SET committed_at=clock_timestamp() - interval '10 days', last_access_at=clock_timestamp() - interval '10 days' WHERE sha256=$1")
        .bind(&sha)
        .execute(&pool)
        .await
        .unwrap();
    let mut deleted = false;
    for _ in 0..80 {
        let head = client
            .head(format!("{base}/v1/blobs/{sha}"))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        if head.status() == 404 {
            deleted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        deleted,
        "expired blob was not garbage collected; log:\n{}",
        server.log()
    );
    let audit_count: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM audit_log WHERE action='gc.blob_delete' AND resource_id=$1",
    )
    .bind(&sha)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count.0, 1);
    // Audit partitions were created for the current and configured ahead months.
    let partitions: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM pg_class WHERE relname LIKE 'audit_log_%' AND relkind='r'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        partitions.0 >= 1,
        "expected monthly audit partitions, got {}",
        partitions.0
    );
    pool.close().await;
    cleanup_database(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn collectd_unixsock_and_network_export() {
    if !runtime_available() {
        eprintln!("skipping: integration fixtures not available");
        return;
    }
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // --- unixsock ---
    let sock_dir = tempfile::Builder::new()
        .prefix("oatmeal-sock-")
        .tempdir()
        .unwrap();
    let sock_path = sock_dir.path().join("collectd.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let recv2 = received.clone();
    let sock_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let recv3 = recv2.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut lines = BufReader::new(read_half).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    recv3.lock().unwrap().push(line);
                    let _ = write_half.write_all(b"0 Success: ok\n").await;
                }
            });
        }
    });
    let sock_str = sock_path.to_string_lossy().to_string();
    let server = start_server_with(&[
        ("OATMEAL_METRICS_ENABLED", "true"),
        ("OATMEAL_COLLECTD_MODE", "unixsock"),
        ("OATMEAL_COLLECTD_SOCKET", &sock_str),
        ("OATMEAL_COLLECTD_INTERVAL_MS", "100"),
        ("OATMEAL_COLLECTD_TIMEOUT_MS", "500"),
        ("OATMEAL_METRICS_HOSTNAME", "it-host"),
        ("OATMEAL_METRICS_PLUGIN", "oatmeal"),
        ("OATMEAL_METRICS_PREFIX", "it"),
    ])
    .await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let caps = client
        .get(format!("{base}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(caps.status(), 200);
    // Trigger a couple of counters / gauges and wait for a flush.
    let mut saw_lines = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lines = received.lock().unwrap();
        if lines
            .iter()
            .any(|l| l.contains("it-host/oatmeal-it-http/counter-requests"))
            && lines
                .iter()
                .any(|l| l.contains("it-host/oatmeal-it-jobs/gauge-queued"))
        {
            saw_lines = true;
            break;
        }
    }
    assert!(
        saw_lines,
        "collectd unixsock samples not received: {:?}",
        received.lock().unwrap()
    );
    sock_task.abort();
    cleanup_database(&server).await;

    // --- network (UDP) ---
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let packets: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let p2 = packets.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, _)) = udp.recv_from(&mut buf).await {
            p2.lock().unwrap().push(buf[..n].to_vec());
        }
    });
    let server2 = start_server_with(&[
        ("OATMEAL_METRICS_ENABLED", "true"),
        ("OATMEAL_COLLECTD_MODE", "network"),
        ("OATMEAL_COLLECTD_HOST", "127.0.0.1"),
        ("OATMEAL_COLLECTD_PORT", &port.to_string()),
        ("OATMEAL_COLLECTD_TRANSPORT", "udp"),
        ("OATMEAL_COLLECTD_INTERVAL_MS", "100"),
        ("OATMEAL_COLLECTD_TIMEOUT_MS", "500"),
        ("OATMEAL_METRICS_HOSTNAME", "it-host"),
        ("OATMEAL_METRICS_PLUGIN", "oatmeal"),
        ("OATMEAL_METRICS_PREFIX", "it"),
    ])
    .await;
    let base2 = server2.base.clone();
    let _ = client
        .get(format!("{base2}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    let mut saw_packet = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let pkts = packets.lock().unwrap();
        if pkts.iter().any(|p| {
            let s = String::from_utf8_lossy(p);
            s.contains("it-jobs") && s.contains("queued") && s.contains("gauge")
        }) && pkts.iter().any(|p| {
            String::from_utf8_lossy(p).contains("it-http")
                && String::from_utf8_lossy(p).contains("requests")
        }) {
            saw_packet = true;
            break;
        }
    }
    assert!(saw_packet, "collectd network packets not received");
    udp_task.abort();
    cleanup_database(&server2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unshare_sandbox_mode_compiles() {
    if !runtime_available() {
        eprintln!("skipping: local ARM runtime/qemu/bwrap/APK fixture not available");
        return;
    }
    let server = start_server_with(&[("OATMEAL_SANDBOX_MODE", "unshare")]).await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let caps: Value = client
        .get(format!("{base}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let runtime = &caps["runtimes"][0];
    let fingerprint = runtime["fingerprint"].as_str().unwrap().to_string();
    let image = runtime["image"].as_str().unwrap().to_string();
    let apk_bytes = std::fs::read(apk_fixture()).unwrap();
    let apk_sha = oatmeal_core::cache_key::sha256_hex(&apk_bytes);
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &apk_bytes)
            .await
            .status(),
        201
    );
    let crc_map = apk_dex_crcs(&apk_fixture());
    let entries: Vec<(&str, u32)> = crc_map.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let method_counts = apk_dex_method_counts(&apk_fixture(), &crc_map);
    let counts: Vec<u32> = entries
        .iter()
        .map(|(n, _)| *method_counts.get(*n).unwrap_or(&1))
        .collect();
    let profile = build_profile_with_method_counts(&entries, &counts, 0);
    let profile_sha = oatmeal_core::cache_key::sha256_hex(&profile);
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &profile)
            .await
            .status(),
        201
    );
    let dex_crc32: Vec<Value> = crc_map
        .iter()
        .map(|(entry, crc)| json!({"entry": entry, "crc32": crc}))
        .collect();
    let manifest = json!({
        "schema": "atl-aot/1",
        "runtime": {"image": image, "fingerprint": fingerprint},
        "app": {
            "appid": "org.example.unshare",
            "dex_path": "/media/developer/apps/usr/palm/applications/org.example.unshare/app.apk",
            "apk_sha256": format!("sha256:{apk_sha}"),
            "dex_crc32": dex_crc32,
        },
        "profile": {"sha256": format!("sha256:{profile_sha}"), "format": "art-profile-010", "kind": "baseline"},
        "compiler": {"filter": "verify"},
    });
    let resp = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        202,
        "body: {}",
        resp.text().await.unwrap_or_default()
    );
    let submitted: Value = resp.json().await.unwrap();
    let job_id = submitted["job"].as_str().unwrap().to_string();
    let mut final_job = Value::Null;
    for _ in 0..400 {
        let j: Value = client
            .get(format!("{base}/v1/jobs/{job_id}"))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if matches!(
            j["status"].as_str(),
            Some("succeeded") | Some("failed") | Some("canceled")
        ) {
            final_job = j;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(
        final_job["status"],
        "succeeded",
        "job={final_job}\nlog:\n{}",
        server.log()
    );
    cleanup_database(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_only_queue_limit_and_cancel() {
    if !runtime_available() {
        eprintln!("skipping: local ARM runtime/qemu/bwrap/APK fixture not available");
        return;
    }
    let server =
        start_server_with(&[("OATMEAL_ROLES", "api"), ("OATMEAL_QUEUE_MAX_DEPTH", "1")]).await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let caps: Value = client
        .get(format!("{base}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let runtime = &caps["runtimes"][0];
    let fingerprint = runtime["fingerprint"].as_str().unwrap().to_string();
    let image = runtime["image"].as_str().unwrap().to_string();
    let apk_bytes = std::fs::read(apk_fixture()).unwrap();
    let apk_sha = oatmeal_core::cache_key::sha256_hex(&apk_bytes);
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &apk_bytes)
            .await
            .status(),
        201
    );
    let crc_map = apk_dex_crcs(&apk_fixture());
    let entries: Vec<(&str, u32)> = crc_map.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let method_counts = apk_dex_method_counts(&apk_fixture(), &crc_map);
    let counts: Vec<u32> = entries
        .iter()
        .map(|(n, _)| *method_counts.get(*n).unwrap_or(&1))
        .collect();
    let prof1 = build_profile_with_method_counts(&entries, &counts, 0);
    let prof2 = build_profile_with_method_counts(&entries, &counts, 1);
    let sha1 = oatmeal_core::cache_key::sha256_hex(&prof1);
    let sha2 = oatmeal_core::cache_key::sha256_hex(&prof2);
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &prof1).await.status(),
        201
    );
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &prof2).await.status(),
        201
    );
    let dex_crc32: Vec<Value> = crc_map
        .iter()
        .map(|(entry, crc)| json!({"entry": entry, "crc32": crc}))
        .collect();
    let make_manifest = |profile_sha: &str| {
        json!({
            "schema": "atl-aot/1",
            "runtime": {"image": image, "fingerprint": fingerprint},
            "app": {
                "appid": "org.example.cancel",
                "dex_path": "/media/developer/apps/usr/palm/applications/org.example.cancel/app.apk",
                "apk_sha256": format!("sha256:{apk_sha}"),
                "dex_crc32": dex_crc32,
            },
            "profile": {"sha256": format!("sha256:{profile_sha}"), "format": "art-profile-010", "kind": "baseline"},
            "compiler": {"filter": "verify"},
        })
    };
    let resp1 = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&make_manifest(&sha1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 202);
    let sub1: Value = resp1.json().await.unwrap();
    let job1 = sub1["job"].as_str().unwrap().to_string();

    // Queue is full for a different cache key.
    let resp2 = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&make_manifest(&sha2))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 429);
    assert!(resp2.headers().contains_key("retry-after"));

    // Cancel queued job.
    let del = client
        .delete(format!("{base}/v1/jobs/{job1}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 202);
    let canceled: Value = del.json().await.unwrap();
    assert_eq!(canceled["status"], "canceled");
    let get: Value = client
        .get(format!("{base}/v1/jobs/{job1}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get["status"], "canceled");

    // Re-submitting after cancellation creates a new job.
    let resp3 = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&make_manifest(&sha1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), 202);
    let sub3: Value = resp3.json().await.unwrap();
    assert_ne!(sub3["job"], job1);
    cleanup_database(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_artifacts_verify_and_tamper_fails() {
    if !runtime_available() {
        eprintln!("skipping: integration fixtures not available");
        return;
    }
    use ed25519_dalek::{Signature, VerifyingKey};
    let seed_hex = "2222222222222222222222222222222222222222222222222222222222222222";
    let key_dir = tempfile::Builder::new()
        .prefix("oatmeal-key-")
        .tempdir()
        .unwrap();
    let key_path = key_dir.path().join("signing.key");
    std::fs::write(&key_path, format!("{seed_hex}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let server = start_server_with(&[
        ("OATMEAL_ARTIFACT_SIGNING_ENABLED", "true"),
        (
            "OATMEAL_ARTIFACT_SIGNING_KEY_FILE",
            key_path.to_str().unwrap(),
        ),
        ("OATMEAL_ARTIFACT_SIGNING_KEY_ID", "it-key-1"),
        (
            "OATMEAL_ARTIFACT_SIGNING_PUBLIC_KEY",
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        ),
    ])
    .await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let caps: Value = client
        .get(format!("{base}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps["signing"]["enabled"], true);
    assert_eq!(caps["signing"]["algorithm"], "ed25519");
    assert_eq!(caps["signing"]["key_id"], "it-key-1");
    let public_hex = caps["signing"]["public_key"].as_str().unwrap().to_string();
    let rt = &caps["runtimes"][0];
    let fingerprint = rt["fingerprint"].as_str().unwrap().to_string();
    let image = rt["image"].as_str().unwrap().to_string();

    let apk_bytes = std::fs::read(apk_fixture()).unwrap();
    let apk_sha = oatmeal_core::cache_key::sha256_hex(&apk_bytes);
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &apk_bytes)
            .await
            .status(),
        201
    );
    let crc_map = apk_dex_crcs(&apk_fixture());
    let entries: Vec<(&str, u32)> = crc_map.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let method_counts = apk_dex_method_counts(&apk_fixture(), &crc_map);
    let counts: Vec<u32> = entries
        .iter()
        .map(|(n, _)| *method_counts.get(*n).unwrap_or(&1))
        .collect();
    let profile = build_profile_with_method_counts(&entries, &counts, 0);
    let prof_sha = oatmeal_core::cache_key::sha256_hex(&profile);
    assert_eq!(
        put_blob(&client, &base, TEST_TOKEN, &profile)
            .await
            .status(),
        201
    );
    let manifest = json!({
        "schema": "atl-aot/1",
        "runtime": {"image": image, "fingerprint": fingerprint},
        "app": {
            "appid": "org.example.signed",
            "dex_path": "/media/developer/apps/usr/palm/applications/org.example.signed/app.apk",
            "apk_sha256": format!("sha256:{apk_sha}"),
            "dex_crc32": crc_map.iter().map(|(k,v)| json!({"entry": k, "crc32": v})).collect::<Vec<_>>(),
        },
        "profile": {"sha256": format!("sha256:{prof_sha}"), "format": "art-profile-010", "kind": "baseline"},
        "compiler": {"filter": "speed-profile"},
    });
    let resp = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let sub: Value = resp.json().await.unwrap();
    let job_id = sub["job"].as_str().unwrap().to_string();
    let mut final_job = Value::Null;
    for _ in 0..240 {
        let j: Value = client
            .get(format!("{base}/v1/jobs/{job_id}"))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if matches!(
            j["status"].as_str(),
            Some("succeeded") | Some("failed") | Some("canceled")
        ) {
            final_job = j;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        final_job["status"],
        "succeeded",
        "job={final_job}\n{}",
        server.log()
    );
    let key = final_job["key"].as_str().unwrap().to_string();
    let bundle = client
        .get(format!("{base}/v1/artifacts/{key}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let tar_bytes = zstd::stream::decode_all(&bundle[..]).unwrap();
    let mut archive = tar::Archive::new(&tar_bytes[..]);
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut data).unwrap();
        files.insert(path, data);
    }
    let manifest_bytes = files.get("manifest.json").expect("manifest.json");
    let sig_bytes = files.get("manifest.sig").expect("manifest.sig");
    let envelope: Value = serde_json::from_slice(sig_bytes).unwrap();
    assert_eq!(envelope["schema"], "atl-aot-signature/1");
    assert_eq!(envelope["algorithm"], "ed25519");
    assert_eq!(envelope["key_id"], "it-key-1");
    assert_eq!(envelope["public_key"], public_hex);
    let pk_bytes: [u8; 32] = hex::decode(&public_hex).unwrap().try_into().unwrap();
    let verifying = VerifyingKey::from_bytes(&pk_bytes).unwrap();
    let sig_array: [u8; 64] = hex::decode(envelope["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signature = Signature::from_bytes(&sig_array);
    verifying.verify_strict(manifest_bytes, &signature).unwrap();
    let mut tampered = manifest_bytes.clone();
    tampered[0] ^= 0x01;
    assert!(verifying.verify_strict(&tampered, &signature).is_err());
    // Cache hit response carries the stored signature too.
    let cached: Value = client
        .post(format!("{base}/v1/compile"))
        .bearer_auth(TEST_TOKEN)
        .json(&manifest)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cached["status"], "cached");
    assert_eq!(cached["signature"]["key_id"], "it-key-1");
    // DB stores the signature envelope in artifacts.signature.
    let db_url = server
        .admin_url
        .replace("/postgres", &format!("/{}", server.db_name));
    let pool = PgPool::connect(&db_url).await.unwrap();
    let (sig_db,): (Option<String>,) =
        sqlx::query_as("SELECT signature FROM artifacts WHERE cache_key=$1")
            .bind(&key)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(sig_db
        .as_deref()
        .unwrap_or_default()
        .contains("atl-aot-signature/1"));
    // A legacy unsigned artifact row must not be served while signing is enabled.
    let unsigned_key = "ab".repeat(32);
    let (rfp,): (String,) = sqlx::query_as("SELECT fingerprint FROM runtimes LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO artifacts (cache_key, runtime_fingerprint, manifest, manifest_sha256, bundle_sha256,
                                bundle_size, bundle_storage_key, files, state)
         VALUES ($1,$2,'{}'::jsonb,$3,$4,1,'x','[]'::jsonb,'committed')",
    )
    .bind(&unsigned_key)
    .bind(&rfp)
    .bind("00".repeat(32))
    .bind("11".repeat(32))
    .execute(&pool)
    .await
    .unwrap();
    let unsigned_get = client
        .get(format!("{base}/v1/artifacts/{unsigned_key}"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(unsigned_get.status(), 404);
    pool.close().await;
    cleanup_database(&server).await;
}

fn write_synthetic_runtime_files(root: &Path) {
    let files: &[(&str, &[u8])] = &[
        ("bin/dex2oat-nr", b"#!/bin/sh\nexit 0\n"),
        ("bin/.elf/dex2oat", b"\x7fELFdex2oat-test"),
        ("lib/java/dex/art/oat/arm/boot.art", b"boot-art-test"),
        ("lib/java/dex/art/oat/arm/boot.oat", b"boot-oat-test"),
        (
            "lib/java/dex/android_translation_layer/api-impl.jar",
            b"api-impl",
        ),
        ("lib/java/dex/android_translation_layer/ghax.jar", b"ghax"),
        ("lib/java/dex/android_translation_layer/gstub.jar", b"gstub"),
        ("sys/lib/ld-linux.so.3", b"\x7fELFarm-loader"),
    ];
    for (rel, data) in files {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
}

fn synthetic_runtime_spec(image: &str, root: &Path) -> Value {
    json!({
        "image": image,
        "abi": "armeabi-v7a",
        "instruction_set": "arm",
        "instruction_features": "-div,-atomic_ldrd_strd,-armv8a",
        "root": root.to_string_lossy(),
        "boot_art_rel": "lib/java/dex/art/oat/arm/boot.art",
        "boot_oat_rel": "lib/java/dex/art/oat/arm/boot.oat",
        "dex2oat_rel": "bin/dex2oat-nr",
        "runtime_jars": [
            {"name": "api-impl.jar", "path": "lib/java/dex/android_translation_layer/api-impl.jar"},
            {"name": "ghax.jar", "path": "lib/java/dex/android_translation_layer/ghax.jar"},
            {"name": "gstub.jar", "path": "lib/java/dex/android_translation_layer/gstub.jar"}
        ],
        "filters": ["verify", "speed-profile"],
        "class_loader_context": "PCL[ghax.jar];PCL[api-impl.jar]"
    })
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(
            if name.ends_with("ld-linux.so.3") || name.contains("/bin/") {
                0o755
            } else {
                0o644
            },
        );
        header.set_cksum();
        builder.append_data(&mut header, name, *data).unwrap();
    }
    gzip_bytes(&builder.into_inner().unwrap())
}

fn synthetic_runtime_ipk(image: &str) -> Vec<u8> {
    let control = tar_gz(&[(
        "control",
        b"Package: io.github.sarahahzub.webosatl\nVersion: 0.2.261\n",
    )]);
    let prefix = "usr/palm/applications/io.github.sarahahzub.webosatl/rt";
    let image_file = format!("{image}\n");
    let paths = [
        (format!("{prefix}/IMAGE"), image_file.as_bytes()),
        (
            format!("{prefix}/atl/sys/lib/ld-linux.so.3"),
            b"\x7fELFarm-loader".as_slice(),
        ),
        (
            format!("{prefix}/atl/bin/dex2oat-nr"),
            b"#!/bin/sh\nexit 0\n".as_slice(),
        ),
        (
            format!("{prefix}/atl/bin/.elf/dex2oat"),
            b"\x7fELFdex2oat-test".as_slice(),
        ),
        (
            format!("{prefix}/atl/lib/java/dex/art/oat/arm/boot.art"),
            b"boot-art-test".as_slice(),
        ),
        (
            format!("{prefix}/atl/lib/java/dex/art/oat/arm/boot.oat"),
            b"boot-oat-test".as_slice(),
        ),
        (
            format!("{prefix}/atl/lib/java/dex/android_translation_layer/api-impl.jar"),
            b"api-impl".as_slice(),
        ),
        (
            format!("{prefix}/atl/lib/java/dex/android_translation_layer/ghax.jar"),
            b"ghax".as_slice(),
        ),
        (
            format!("{prefix}/atl/lib/java/dex/android_translation_layer/gstub.jar"),
            b"gstub".as_slice(),
        ),
    ];
    let refs: Vec<(&str, &[u8])> = paths.iter().map(|(n, d)| (n.as_str(), *d)).collect();
    let data = tar_gz(&refs);
    let mut out = b"!<arch>\n".to_vec();
    for (name, bytes) in [
        ("debian-binary", b"2.0\n".as_slice()),
        ("control.tar.gz", control.as_slice()),
        ("data.tar.gz", data.as_slice()),
    ] {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            format!("{name}/"),
            0,
            0,
            0,
            100644,
            bytes.len()
        );
        assert_eq!(header.len(), 60);
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(bytes);
        if bytes.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

async fn capability_images(client: &reqwest::Client, base: &str) -> Vec<String> {
    let caps: Value = client
        .get(format!("{base}/v1/capabilities"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    caps["runtimes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["image"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_admin_ipk_install() {
    if !runtime_available() {
        eprintln!("skipping: local ARM runtime/qemu/bwrap/APK fixture not available");
        return;
    }
    let server = start_server().await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let ipk = synthetic_runtime_ipk("atl32-admin-test.sqfs");

    let unauth = client
        .post(format!("{base}/v1/admin/runtimes/ipk"))
        .body(ipk.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let non_admin = client
        .post(format!("{base}/v1/admin/runtimes/ipk"))
        .bearer_auth(TEST_TOKEN)
        .body(ipk.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(non_admin.status(), 403);

    let bad = client
        .post(format!("{base}/v1/admin/runtimes/ipk"))
        .bearer_auth(ADMIN_TOKEN)
        .body(b"not an ipk".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 422);
    let bad_json: Value = bad.json().await.unwrap();
    assert_eq!(bad_json["code"], "invalid_runtime_ipk");

    let created = client
        .post(format!("{base}/v1/admin/runtimes/ipk"))
        .bearer_auth(ADMIN_TOKEN)
        .header("content-type", "application/octet-stream")
        .body(ipk.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let created_json: Value = created.json().await.unwrap();
    assert_eq!(created_json["status"], "added");
    assert_eq!(created_json["runtime"]["image"], "atl32-admin-test.sqfs");
    let fp = created_json["runtime"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(fp.starts_with("sha256:"));
    assert_eq!(
        created_json["runtime"]["prep_stamp"],
        "atl32-admin-test.sqfs 13 13"
    );

    let images = capability_images(&client, &base).await;
    assert!(images.iter().any(|i| i == "atl32-admin-test.sqfs"));
    assert!(images.len() >= 2);

    let again = client
        .post(format!("{base}/v1/admin/runtimes/ipk"))
        .bearer_auth(ADMIN_TOKEN)
        .body(ipk)
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 200);
    let again_json: Value = again.json().await.unwrap();
    assert_eq!(again_json["status"], "already_supported");
    assert_eq!(again_json["runtime"]["fingerprint"], fp);

    let db_url = server
        .admin_url
        .replace("/postgres", &format!("/{}", server.db_name));
    let pool = PgPool::connect(&db_url).await.unwrap();
    let (ok_count,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM audit_log WHERE action='runtime.install' AND actor='admin' AND outcome='ok'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ok_count >= 1);
    let (denied_count,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM audit_log WHERE action='runtime.install' AND actor='tester' AND outcome='denied'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(denied_count >= 1);
    pool.close().await;

    cleanup_database(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_discovery_loads_and_disables_specs_from_filesystem() {
    if !runtime_available() {
        eprintln!("skipping: local ARM runtime/qemu/bwrap/APK fixture not available");
        return;
    }
    let server = start_server_with(&[("OATMEAL_RUNTIME_DISCOVERY_INTERVAL_SECONDS", "1")]).await;
    let client = reqwest::Client::new();
    let base = server.base.clone();
    let root = server._tmp.path();
    let extra_root = root.join("extra-runtime");
    std::fs::create_dir_all(extra_root.parent().unwrap()).unwrap();
    write_synthetic_runtime_files(&extra_root);
    let spec = synthetic_runtime_spec("atl32-extra-test.sqfs", &extra_root);
    let spec_path = root.join("runtime-store/runtime-extra.json");
    std::fs::create_dir_all(spec_path.parent().unwrap()).unwrap();
    std::fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();

    let mut seen = false;
    for _ in 0..60 {
        if capability_images(&client, &base)
            .await
            .iter()
            .any(|i| i == "atl32-extra-test.sqfs")
        {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen, "periodic discovery did not activate runtime spec");

    std::fs::remove_file(&spec_path).unwrap();
    let mut gone = false;
    for _ in 0..60 {
        if !capability_images(&client, &base)
            .await
            .iter()
            .any(|i| i == "atl32-extra-test.sqfs")
        {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        gone,
        "periodic discovery did not disable removed runtime spec"
    );
    cleanup_database(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn landing_page_and_logo_are_public() {
    if !runtime_available() {
        eprintln!("skipping: local ARM runtime/qemu/bwrap/APK fixture not available");
        return;
    }
    let server = start_server().await;
    let client = reqwest::Client::new();
    let base = server.base.clone();

    let page = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(page
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    let html = page.text().await.unwrap();
    assert!(html.contains("/aot/assets/logo.png"));
    assert!(html.contains("oatmeal"));

    let png = client
        .get(format!("{base}/assets/logo.png"))
        .send()
        .await
        .unwrap();
    assert_eq!(png.status(), 200);
    assert_eq!(
        png.headers().get("content-type").unwrap().to_str().unwrap(),
        "image/png"
    );
    let bytes = png.bytes().await.unwrap();
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(bytes.len(), 2789);

    let svg = client
        .get(format!("{base}/assets/logo.svg"))
        .send()
        .await
        .unwrap();
    assert_eq!(svg.status(), 200);
    assert_eq!(
        svg.headers().get("content-type").unwrap().to_str().unwrap(),
        "image/svg+xml"
    );
    let svg_text = svg.text().await.unwrap();
    assert!(svg_text.contains("<svg"));
    assert!(svg_text.contains("#f5e2b3"));

    cleanup_database(&server).await;
}
