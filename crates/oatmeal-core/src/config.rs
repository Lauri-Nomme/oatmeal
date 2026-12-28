use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    Missing(String),
    #[error("unknown OATMEAL_* environment variable: {0}")]
    Unknown(String),
    #[error("invalid {key}: {reason}")]
    Invalid { key: String, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Api,
    Worker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roles {
    pub api: bool,
    pub worker: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Bearer,
    MtlsProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasBackend {
    Filesystem,
    S3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Bwrap,
    Unshare,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSink {
    Stdout,
    Stderr,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectdMode {
    Unixsock,
    Network,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectdTransport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub env: String,
    pub roles: Roles,
    pub bind_addr: IpAddr,
    pub bind_port: u16,
    pub public_base_path: String,
    pub trusted_proxy_cidrs: Vec<String>,
    pub request_id_header: String,
    pub shutdown_grace_seconds: u64,
    pub http_read_timeout_seconds: u64,
    pub http_write_timeout_seconds: u64,
    pub http_max_connections: usize,
    pub http_max_header_bytes: usize,
    pub upload_chunk_bytes: usize,
    pub http_keepalive_timeout_seconds: u64,

    pub auth_mode: AuthMode,
    pub auth_tokens_file: PathBuf,
    pub auth_admin_actors: Vec<String>,
    pub rate_limit_requests_per_minute: u32,
    pub rate_limit_burst: u32,
    pub max_concurrent_uploads: usize,
    pub retry_after_seconds: u64,

    pub database_url: String,
    pub db_pool_min_size: u32,
    pub db_pool_max_size: u32,
    pub db_connect_timeout_seconds: u64,
    pub db_acquire_timeout_seconds: u64,
    pub db_statement_timeout_seconds: u64,
    pub db_startup_timeout_seconds: u64,
    pub db_retry_base_ms: u64,
    pub db_retry_max_ms: u64,
    pub db_schema_version: i64,
    pub db_app_name: String,
    pub db_listen_channel: String,

    pub cas_backend: CasBackend,
    pub cas_root: PathBuf,
    pub cas_staging_root: PathBuf,
    pub cas_fsync: bool,
    pub s3_endpoint_url: String,
    pub s3_bucket: String,
    pub s3_region: String,
    pub s3_access_key_id: String,
    pub s3_secret_access_key: String,
    pub s3_prefix: String,
    pub s3_use_path_style: bool,
    pub blob_max_bytes: u64,
    pub profile_max_bytes: u64,
    pub artifact_max_bytes: u64,
    pub artifact_cache_control: String,
    pub artifact_signing_enabled: bool,
    pub artifact_signing_key_file: PathBuf,
    pub artifact_signing_key_id: String,
    pub artifact_signing_public_key: String,
    pub job_log_max_bytes: usize,
    pub blob_retention_days: u64,
    pub artifact_retention_days: u64,
    pub gc_interval_seconds: u64,
    pub gc_dry_run: bool,

    pub queue_max_depth: usize,
    pub worker_concurrency: usize,
    pub worker_id: String,
    pub worker_poll_interval_ms: u64,
    pub worker_lease_seconds: u64,
    pub worker_heartbeat_seconds: u64,
    pub worker_reaper_interval_seconds: u64,
    pub job_timeout_seconds: u64,
    pub job_max_attempts: u32,
    pub job_backoff_base_seconds: u64,
    pub job_backoff_max_seconds: u64,
    pub work_dir: PathBuf,
    pub runtimes_dir: PathBuf,
    pub runtime_store_dir: PathBuf,
    pub runtime_discovery_interval_seconds: u64,
    pub runtime_ipk_max_bytes: u64,
    pub runtime_unpacked_max_bytes: u64,
    pub qemu_arm: PathBuf,
    pub dex2oat_timeout_seconds: u64,
    pub sandbox_mode: SandboxMode,
    pub sandbox_bwrap_bin: PathBuf,
    pub runtime_logical_root: PathBuf,
    pub app_logical_root: PathBuf,
    pub worker_cpu_limit_seconds: u64,
    pub worker_memory_limit_mb: u64,
    pub worker_disk_quota_mb: u64,
    pub worker_uid: Option<u32>,
    pub worker_gid: Option<u32>,
    pub compile_tmpfs_size_mb: Option<u64>,
    pub dex2oat_path: Option<PathBuf>,

    pub log_level: String,
    pub log_format: LogFormat,
    pub log_sink: LogSink,
    pub log_file: Option<PathBuf>,
    pub log_sample_info: f64,
    pub audit_required: bool,
    pub audit_retention_days: u64,
    pub audit_partitions_ahead: u32,
    pub audit_max_detail_bytes: usize,

    pub metrics_enabled: bool,
    pub collectd_mode: CollectdMode,
    pub collectd_socket: String,
    pub collectd_host: String,
    pub collectd_port: u16,
    pub collectd_transport: CollectdTransport,
    pub collectd_interval_ms: u64,
    pub collectd_timeout_ms: u64,
    pub collectd_queue_capacity: usize,
    pub metrics_hostname: String,
    pub metrics_plugin: String,
    pub metrics_prefix: String,
    pub metrics_stat_interval_ms: u64,
}

fn take(m: &mut BTreeMap<String, String>, key: &str) -> Result<String, ConfigError> {
    m.remove(key)
        .ok_or_else(|| ConfigError::Missing(key.to_string()))
}

fn parse_bool(key: &str, v: &str) -> Result<bool, ConfigError> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::Invalid {
            key: key.into(),
            reason: "expected true|false".into(),
        }),
    }
}

fn parse_u64(key: &str, v: &str) -> Result<u64, ConfigError> {
    v.parse::<u64>().map_err(|e| ConfigError::Invalid {
        key: key.into(),
        reason: e.to_string(),
    })
}

fn parse_u32(key: &str, v: &str) -> Result<u32, ConfigError> {
    v.parse::<u32>().map_err(|e| ConfigError::Invalid {
        key: key.into(),
        reason: e.to_string(),
    })
}

fn parse_i64(key: &str, v: &str) -> Result<i64, ConfigError> {
    v.parse::<i64>().map_err(|e| ConfigError::Invalid {
        key: key.into(),
        reason: e.to_string(),
    })
}

fn parse_usize(key: &str, v: &str) -> Result<usize, ConfigError> {
    v.parse::<usize>().map_err(|e| ConfigError::Invalid {
        key: key.into(),
        reason: e.to_string(),
    })
}

fn parse_f64(key: &str, v: &str) -> Result<f64, ConfigError> {
    let x = v.parse::<f64>().map_err(|e| ConfigError::Invalid {
        key: key.into(),
        reason: e.to_string(),
    })?;
    if !x.is_finite() || !(0.0..=1.0).contains(&x) {
        return Err(ConfigError::Invalid {
            key: key.into(),
            reason: "expected finite number in 0..=1".into(),
        });
    }
    Ok(x)
}

fn non_empty(key: &str, v: String) -> Result<String, ConfigError> {
    if v.is_empty() {
        return Err(ConfigError::Invalid {
            key: key.into(),
            reason: "must not be empty".into(),
        });
    }
    Ok(v)
}

fn parse_roles(key: &str, v: &str) -> Result<Roles, ConfigError> {
    let mut api = false;
    let mut worker = false;
    for part in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        match part {
            "all" => {
                api = true;
                worker = true;
            }
            "api" => api = true,
            "worker" => worker = true,
            other => {
                return Err(ConfigError::Invalid {
                    key: key.into(),
                    reason: format!("unknown role {other:?}"),
                })
            }
        }
    }
    if !api && !worker {
        return Err(ConfigError::Invalid {
            key: key.into(),
            reason: "at least one role required".into(),
        });
    }
    Ok(Roles { api, worker })
}

fn parse_enum<T: Copy>(key: &str, v: &str, table: &[(&str, T)]) -> Result<T, ConfigError> {
    for (name, val) in table {
        if *name == v {
            return Ok(*val);
        }
    }
    Err(ConfigError::Invalid {
        key: key.into(),
        reason: format!("unknown value {v:?}"),
    })
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let map: BTreeMap<String, String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("OATMEAL_"))
            .collect();
        Self::from_map(map)
    }

    pub fn from_map(mut m: BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let env = non_empty("OATMEAL_ENV", take(&mut m, "OATMEAL_ENV")?)?;
        let roles = parse_roles("OATMEAL_ROLES", &take(&mut m, "OATMEAL_ROLES")?)?;
        let bind_addr_s = take(&mut m, "OATMEAL_BIND_ADDR")?;
        let bind_addr = bind_addr_s
            .parse::<IpAddr>()
            .map_err(|e| ConfigError::Invalid {
                key: "OATMEAL_BIND_ADDR".into(),
                reason: e.to_string(),
            })?;
        let bind_port = u16::try_from(parse_u64(
            "OATMEAL_BIND_PORT",
            &take(&mut m, "OATMEAL_BIND_PORT")?,
        )?)
        .map_err(|_| ConfigError::Invalid {
            key: "OATMEAL_BIND_PORT".into(),
            reason: "port out of range".into(),
        })?;
        if bind_port == 0 {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_BIND_PORT".into(),
                reason: "port must be > 0".into(),
            });
        }
        let public_base_path = non_empty(
            "OATMEAL_PUBLIC_BASE_PATH",
            take(&mut m, "OATMEAL_PUBLIC_BASE_PATH")?,
        )?;
        if !public_base_path.starts_with('/')
            || public_base_path.ends_with('/') && public_base_path.len() > 1
        {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_PUBLIC_BASE_PATH".into(),
                reason: "must start with / and not end with /".into(),
            });
        }
        let trusted_proxy_cidrs: Vec<String> = take(&mut m, "OATMEAL_TRUSTED_PROXY_CIDRS")?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        crate::net::TrustedProxies::parse(&trusted_proxy_cidrs).map_err(|e| {
            ConfigError::Invalid {
                key: "OATMEAL_TRUSTED_PROXY_CIDRS".into(),
                reason: e.to_string(),
            }
        })?;
        let request_id_header = non_empty(
            "OATMEAL_REQUEST_ID_HEADER",
            take(&mut m, "OATMEAL_REQUEST_ID_HEADER")?,
        )?;
        let shutdown_grace_seconds = parse_u64(
            "OATMEAL_SHUTDOWN_GRACE_SECONDS",
            &take(&mut m, "OATMEAL_SHUTDOWN_GRACE_SECONDS")?,
        )?;
        let http_read_timeout_seconds = parse_u64(
            "OATMEAL_HTTP_READ_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_HTTP_READ_TIMEOUT_SECONDS")?,
        )?;
        let http_write_timeout_seconds = parse_u64(
            "OATMEAL_HTTP_WRITE_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_HTTP_WRITE_TIMEOUT_SECONDS")?,
        )?;
        let http_max_connections = parse_usize(
            "OATMEAL_HTTP_MAX_CONNECTIONS",
            &take(&mut m, "OATMEAL_HTTP_MAX_CONNECTIONS")?,
        )?;
        let http_max_header_bytes = parse_usize(
            "OATMEAL_HTTP_MAX_HEADER_BYTES",
            &take(&mut m, "OATMEAL_HTTP_MAX_HEADER_BYTES")?,
        )?;
        let upload_chunk_bytes = parse_usize(
            "OATMEAL_UPLOAD_CHUNK_BYTES",
            &take(&mut m, "OATMEAL_UPLOAD_CHUNK_BYTES")?,
        )?;
        let http_keepalive_timeout_seconds = parse_u64(
            "OATMEAL_HTTP_KEEPALIVE_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_HTTP_KEEPALIVE_TIMEOUT_SECONDS")?,
        )?;

        let auth_mode = parse_enum(
            "OATMEAL_AUTH_MODE",
            &take(&mut m, "OATMEAL_AUTH_MODE")?,
            &[
                ("bearer", AuthMode::Bearer),
                ("mtls-proxy", AuthMode::MtlsProxy),
            ],
        )?;
        let auth_tokens_file = PathBuf::from(take(&mut m, "OATMEAL_AUTH_TOKENS_FILE")?);
        let auth_admin_actors = take(&mut m, "OATMEAL_AUTH_ADMIN_ACTORS")?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let rate_limit_requests_per_minute = parse_u32(
            "OATMEAL_RATE_LIMIT_REQUESTS_PER_MINUTE",
            &take(&mut m, "OATMEAL_RATE_LIMIT_REQUESTS_PER_MINUTE")?,
        )?;
        let rate_limit_burst = parse_u32(
            "OATMEAL_RATE_LIMIT_BURST",
            &take(&mut m, "OATMEAL_RATE_LIMIT_BURST")?,
        )?;
        let max_concurrent_uploads = parse_usize(
            "OATMEAL_MAX_CONCURRENT_UPLOADS",
            &take(&mut m, "OATMEAL_MAX_CONCURRENT_UPLOADS")?,
        )?;
        let retry_after_seconds = parse_u64(
            "OATMEAL_RETRY_AFTER_SECONDS",
            &take(&mut m, "OATMEAL_RETRY_AFTER_SECONDS")?,
        )?;

        let database_url = non_empty(
            "OATMEAL_DATABASE_URL",
            take(&mut m, "OATMEAL_DATABASE_URL")?,
        )?;
        let db_pool_min_size = parse_u32(
            "OATMEAL_DB_POOL_MIN_SIZE",
            &take(&mut m, "OATMEAL_DB_POOL_MIN_SIZE")?,
        )?;
        let db_pool_max_size = parse_u32(
            "OATMEAL_DB_POOL_MAX_SIZE",
            &take(&mut m, "OATMEAL_DB_POOL_MAX_SIZE")?,
        )?;
        let db_connect_timeout_seconds = parse_u64(
            "OATMEAL_DB_CONNECT_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_DB_CONNECT_TIMEOUT_SECONDS")?,
        )?;
        let db_acquire_timeout_seconds = parse_u64(
            "OATMEAL_DB_ACQUIRE_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_DB_ACQUIRE_TIMEOUT_SECONDS")?,
        )?;
        let db_statement_timeout_seconds = parse_u64(
            "OATMEAL_DB_STATEMENT_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_DB_STATEMENT_TIMEOUT_SECONDS")?,
        )?;
        let db_startup_timeout_seconds = parse_u64(
            "OATMEAL_DB_STARTUP_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_DB_STARTUP_TIMEOUT_SECONDS")?,
        )?;
        let db_retry_base_ms = parse_u64(
            "OATMEAL_DB_RETRY_BASE_MS",
            &take(&mut m, "OATMEAL_DB_RETRY_BASE_MS")?,
        )?;
        let db_retry_max_ms = parse_u64(
            "OATMEAL_DB_RETRY_MAX_MS",
            &take(&mut m, "OATMEAL_DB_RETRY_MAX_MS")?,
        )?;
        let db_schema_version = parse_i64(
            "OATMEAL_DB_SCHEMA_VERSION",
            &take(&mut m, "OATMEAL_DB_SCHEMA_VERSION")?,
        )?;
        let db_app_name = non_empty("OATMEAL_DB_APP_NAME", take(&mut m, "OATMEAL_DB_APP_NAME")?)?;
        let db_listen_channel = non_empty(
            "OATMEAL_DB_LISTEN_CHANNEL",
            take(&mut m, "OATMEAL_DB_LISTEN_CHANNEL")?,
        )?;

        let cas_backend = parse_enum(
            "OATMEAL_CAS_BACKEND",
            &take(&mut m, "OATMEAL_CAS_BACKEND")?,
            &[
                ("filesystem", CasBackend::Filesystem),
                ("s3", CasBackend::S3),
            ],
        )?;
        let cas_root = PathBuf::from(take(&mut m, "OATMEAL_CAS_ROOT")?);
        let cas_staging_root = PathBuf::from(take(&mut m, "OATMEAL_CAS_STAGING_ROOT")?);
        let cas_fsync = parse_bool("OATMEAL_CAS_FSYNC", &take(&mut m, "OATMEAL_CAS_FSYNC")?)?;
        let s3_endpoint_url = take(&mut m, "OATMEAL_S3_ENDPOINT_URL")?;
        let s3_bucket = take(&mut m, "OATMEAL_S3_BUCKET")?;
        let s3_region = take(&mut m, "OATMEAL_S3_REGION")?;
        let s3_access_key_id = take(&mut m, "OATMEAL_S3_ACCESS_KEY_ID")?;
        let s3_secret_access_key = take(&mut m, "OATMEAL_S3_SECRET_ACCESS_KEY")?;
        let s3_prefix = take(&mut m, "OATMEAL_S3_PREFIX")?;
        let s3_use_path_style = parse_bool(
            "OATMEAL_S3_USE_PATH_STYLE",
            &take(&mut m, "OATMEAL_S3_USE_PATH_STYLE")?,
        )?;
        let blob_max_bytes = parse_u64(
            "OATMEAL_BLOB_MAX_BYTES",
            &take(&mut m, "OATMEAL_BLOB_MAX_BYTES")?,
        )?;
        let profile_max_bytes = parse_u64(
            "OATMEAL_PROFILE_MAX_BYTES",
            &take(&mut m, "OATMEAL_PROFILE_MAX_BYTES")?,
        )?;
        let artifact_max_bytes = parse_u64(
            "OATMEAL_ARTIFACT_MAX_BYTES",
            &take(&mut m, "OATMEAL_ARTIFACT_MAX_BYTES")?,
        )?;
        let artifact_cache_control = non_empty(
            "OATMEAL_ARTIFACT_CACHE_CONTROL",
            take(&mut m, "OATMEAL_ARTIFACT_CACHE_CONTROL")?,
        )?;
        let artifact_signing_enabled = parse_bool(
            "OATMEAL_ARTIFACT_SIGNING_ENABLED",
            &take(&mut m, "OATMEAL_ARTIFACT_SIGNING_ENABLED")?,
        )?;
        let artifact_signing_key_file =
            PathBuf::from(take(&mut m, "OATMEAL_ARTIFACT_SIGNING_KEY_FILE")?);
        let artifact_signing_key_id = take(&mut m, "OATMEAL_ARTIFACT_SIGNING_KEY_ID")?;
        let artifact_signing_public_key = take(&mut m, "OATMEAL_ARTIFACT_SIGNING_PUBLIC_KEY")?;
        let job_log_max_bytes = parse_usize(
            "OATMEAL_JOB_LOG_MAX_BYTES",
            &take(&mut m, "OATMEAL_JOB_LOG_MAX_BYTES")?,
        )?;
        let blob_retention_days = parse_u64(
            "OATMEAL_BLOB_RETENTION_DAYS",
            &take(&mut m, "OATMEAL_BLOB_RETENTION_DAYS")?,
        )?;
        let artifact_retention_days = parse_u64(
            "OATMEAL_ARTIFACT_RETENTION_DAYS",
            &take(&mut m, "OATMEAL_ARTIFACT_RETENTION_DAYS")?,
        )?;
        let gc_interval_seconds = parse_u64(
            "OATMEAL_GC_INTERVAL_SECONDS",
            &take(&mut m, "OATMEAL_GC_INTERVAL_SECONDS")?,
        )?;
        let gc_dry_run = parse_bool("OATMEAL_GC_DRY_RUN", &take(&mut m, "OATMEAL_GC_DRY_RUN")?)?;

        let queue_max_depth = parse_usize(
            "OATMEAL_QUEUE_MAX_DEPTH",
            &take(&mut m, "OATMEAL_QUEUE_MAX_DEPTH")?,
        )?;
        let worker_concurrency = parse_usize(
            "OATMEAL_WORKER_CONCURRENCY",
            &take(&mut m, "OATMEAL_WORKER_CONCURRENCY")?,
        )?;
        let worker_id = take(&mut m, "OATMEAL_WORKER_ID")?;
        let worker_poll_interval_ms = parse_u64(
            "OATMEAL_WORKER_POLL_INTERVAL_MS",
            &take(&mut m, "OATMEAL_WORKER_POLL_INTERVAL_MS")?,
        )?;
        let worker_lease_seconds = parse_u64(
            "OATMEAL_WORKER_LEASE_SECONDS",
            &take(&mut m, "OATMEAL_WORKER_LEASE_SECONDS")?,
        )?;
        let worker_heartbeat_seconds = parse_u64(
            "OATMEAL_WORKER_HEARTBEAT_SECONDS",
            &take(&mut m, "OATMEAL_WORKER_HEARTBEAT_SECONDS")?,
        )?;
        let worker_reaper_interval_seconds = parse_u64(
            "OATMEAL_WORKER_REAPER_INTERVAL_SECONDS",
            &take(&mut m, "OATMEAL_WORKER_REAPER_INTERVAL_SECONDS")?,
        )?;
        let job_timeout_seconds = parse_u64(
            "OATMEAL_JOB_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_JOB_TIMEOUT_SECONDS")?,
        )?;
        let job_max_attempts = parse_u32(
            "OATMEAL_JOB_MAX_ATTEMPTS",
            &take(&mut m, "OATMEAL_JOB_MAX_ATTEMPTS")?,
        )?;
        let job_backoff_base_seconds = parse_u64(
            "OATMEAL_JOB_BACKOFF_BASE_SECONDS",
            &take(&mut m, "OATMEAL_JOB_BACKOFF_BASE_SECONDS")?,
        )?;
        let job_backoff_max_seconds = parse_u64(
            "OATMEAL_JOB_BACKOFF_MAX_SECONDS",
            &take(&mut m, "OATMEAL_JOB_BACKOFF_MAX_SECONDS")?,
        )?;
        let work_dir = PathBuf::from(take(&mut m, "OATMEAL_WORK_DIR")?);
        let runtimes_dir = PathBuf::from(take(&mut m, "OATMEAL_RUNTIMES_DIR")?);
        let runtime_store_dir = PathBuf::from(take(&mut m, "OATMEAL_RUNTIME_STORE_DIR")?);
        let runtime_discovery_interval_seconds = parse_u64(
            "OATMEAL_RUNTIME_DISCOVERY_INTERVAL_SECONDS",
            &take(&mut m, "OATMEAL_RUNTIME_DISCOVERY_INTERVAL_SECONDS")?,
        )?;
        let runtime_ipk_max_bytes = parse_u64(
            "OATMEAL_RUNTIME_IPK_MAX_BYTES",
            &take(&mut m, "OATMEAL_RUNTIME_IPK_MAX_BYTES")?,
        )?;
        let runtime_unpacked_max_bytes = parse_u64(
            "OATMEAL_RUNTIME_UNPACKED_MAX_BYTES",
            &take(&mut m, "OATMEAL_RUNTIME_UNPACKED_MAX_BYTES")?,
        )?;
        let qemu_arm = PathBuf::from(take(&mut m, "OATMEAL_QEMU_ARM")?);
        let dex2oat_timeout_seconds = parse_u64(
            "OATMEAL_DEX2OAT_TIMEOUT_SECONDS",
            &take(&mut m, "OATMEAL_DEX2OAT_TIMEOUT_SECONDS")?,
        )?;
        let sandbox_mode = parse_enum(
            "OATMEAL_SANDBOX_MODE",
            &take(&mut m, "OATMEAL_SANDBOX_MODE")?,
            &[
                ("bwrap", SandboxMode::Bwrap),
                ("unshare", SandboxMode::Unshare),
                ("none", SandboxMode::None),
            ],
        )?;
        let sandbox_bwrap_bin = PathBuf::from(take(&mut m, "OATMEAL_SANDBOX_BWRAP_BIN")?);
        let runtime_logical_root = PathBuf::from(take(&mut m, "OATMEAL_RUNTIME_LOGICAL_ROOT")?);
        let app_logical_root = PathBuf::from(take(&mut m, "OATMEAL_APP_LOGICAL_ROOT")?);
        let worker_cpu_limit_seconds = parse_u64(
            "OATMEAL_WORKER_CPU_LIMIT_SECONDS",
            &take(&mut m, "OATMEAL_WORKER_CPU_LIMIT_SECONDS")?,
        )?;
        let worker_memory_limit_mb = parse_u64(
            "OATMEAL_WORKER_MEMORY_LIMIT_MB",
            &take(&mut m, "OATMEAL_WORKER_MEMORY_LIMIT_MB")?,
        )?;
        let worker_disk_quota_mb = parse_u64(
            "OATMEAL_WORKER_DISK_QUOTA_MB",
            &take(&mut m, "OATMEAL_WORKER_DISK_QUOTA_MB")?,
        )?;
        let worker_uid_s = take(&mut m, "OATMEAL_WORKER_UID")?;
        let worker_uid = if worker_uid_s.is_empty() {
            None
        } else {
            Some(parse_u32("OATMEAL_WORKER_UID", &worker_uid_s)?)
        };
        let worker_gid_s = take(&mut m, "OATMEAL_WORKER_GID")?;
        let worker_gid = if worker_gid_s.is_empty() {
            None
        } else {
            Some(parse_u32("OATMEAL_WORKER_GID", &worker_gid_s)?)
        };
        let tmpfs_s = take(&mut m, "OATMEAL_COMPILE_TMPFS_SIZE_MB")?;
        let compile_tmpfs_size_mb = if tmpfs_s.is_empty() {
            None
        } else {
            Some(parse_u64("OATMEAL_COMPILE_TMPFS_SIZE_MB", &tmpfs_s)?)
        };
        let dex2oat_path_s = take(&mut m, "OATMEAL_DEX2OAT_PATH")?;
        let dex2oat_path = if dex2oat_path_s.is_empty() {
            None
        } else {
            Some(PathBuf::from(dex2oat_path_s))
        };

        let log_level = non_empty("OATMEAL_LOG_LEVEL", take(&mut m, "OATMEAL_LOG_LEVEL")?)?;
        if !matches!(log_level.as_str(), "debug" | "info" | "warn" | "error") {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_LOG_LEVEL".into(),
                reason: "expected debug|info|warn|error".into(),
            });
        }
        let log_format = parse_enum(
            "OATMEAL_LOG_FORMAT",
            &take(&mut m, "OATMEAL_LOG_FORMAT")?,
            &[("json", LogFormat::Json), ("text", LogFormat::Text)],
        )?;
        let log_sink = parse_enum(
            "OATMEAL_LOG_SINK",
            &take(&mut m, "OATMEAL_LOG_SINK")?,
            &[
                ("stdout", LogSink::Stdout),
                ("stderr", LogSink::Stderr),
                ("file", LogSink::File),
            ],
        )?;
        let log_file_s = take(&mut m, "OATMEAL_LOG_FILE")?;
        let log_file = if log_file_s.is_empty() {
            None
        } else {
            Some(PathBuf::from(log_file_s))
        };
        let log_sample_info = parse_f64(
            "OATMEAL_LOG_SAMPLE_INFO",
            &take(&mut m, "OATMEAL_LOG_SAMPLE_INFO")?,
        )?;
        let audit_required = parse_bool(
            "OATMEAL_AUDIT_REQUIRED",
            &take(&mut m, "OATMEAL_AUDIT_REQUIRED")?,
        )?;
        let audit_retention_days = parse_u64(
            "OATMEAL_AUDIT_RETENTION_DAYS",
            &take(&mut m, "OATMEAL_AUDIT_RETENTION_DAYS")?,
        )?;
        let audit_partitions_ahead = parse_u32(
            "OATMEAL_AUDIT_PARTITIONS_AHEAD",
            &take(&mut m, "OATMEAL_AUDIT_PARTITIONS_AHEAD")?,
        )?;
        let audit_max_detail_bytes = parse_usize(
            "OATMEAL_AUDIT_MAX_DETAIL_BYTES",
            &take(&mut m, "OATMEAL_AUDIT_MAX_DETAIL_BYTES")?,
        )?;

        let metrics_enabled = parse_bool(
            "OATMEAL_METRICS_ENABLED",
            &take(&mut m, "OATMEAL_METRICS_ENABLED")?,
        )?;
        let collectd_mode = parse_enum(
            "OATMEAL_COLLECTD_MODE",
            &take(&mut m, "OATMEAL_COLLECTD_MODE")?,
            &[
                ("unixsock", CollectdMode::Unixsock),
                ("network", CollectdMode::Network),
                ("none", CollectdMode::None),
            ],
        )?;
        let collectd_socket = take(&mut m, "OATMEAL_COLLECTD_SOCKET")?;
        let collectd_host = take(&mut m, "OATMEAL_COLLECTD_HOST")?;
        let collectd_port_s = take(&mut m, "OATMEAL_COLLECTD_PORT")?;
        let collectd_port = if collectd_port_s.is_empty() {
            0
        } else {
            u16::try_from(parse_u64("OATMEAL_COLLECTD_PORT", &collectd_port_s)?).map_err(|_| {
                ConfigError::Invalid {
                    key: "OATMEAL_COLLECTD_PORT".into(),
                    reason: "port out of range".into(),
                }
            })?
        };
        let collectd_transport = parse_enum(
            "OATMEAL_COLLECTD_TRANSPORT",
            &take(&mut m, "OATMEAL_COLLECTD_TRANSPORT")?,
            &[
                ("udp", CollectdTransport::Udp),
                ("tcp", CollectdTransport::Tcp),
            ],
        )?;
        let collectd_interval_ms = parse_u64(
            "OATMEAL_COLLECTD_INTERVAL_MS",
            &take(&mut m, "OATMEAL_COLLECTD_INTERVAL_MS")?,
        )?;
        let collectd_timeout_ms = parse_u64(
            "OATMEAL_COLLECTD_TIMEOUT_MS",
            &take(&mut m, "OATMEAL_COLLECTD_TIMEOUT_MS")?,
        )?;
        let collectd_queue_capacity = parse_usize(
            "OATMEAL_COLLECTD_QUEUE_CAPACITY",
            &take(&mut m, "OATMEAL_COLLECTD_QUEUE_CAPACITY")?,
        )?;
        let metrics_hostname = non_empty(
            "OATMEAL_METRICS_HOSTNAME",
            take(&mut m, "OATMEAL_METRICS_HOSTNAME")?,
        )?;
        let metrics_plugin = non_empty(
            "OATMEAL_METRICS_PLUGIN",
            take(&mut m, "OATMEAL_METRICS_PLUGIN")?,
        )?;
        let metrics_prefix = take(&mut m, "OATMEAL_METRICS_PREFIX")?;
        let metrics_stat_interval_ms = parse_u64(
            "OATMEAL_METRICS_STAT_INTERVAL_MS",
            &take(&mut m, "OATMEAL_METRICS_STAT_INTERVAL_MS")?,
        )?;

        if let Some((k, _)) = m.iter().next() {
            return Err(ConfigError::Unknown(k.clone()));
        }

        // Cross-field validation
        if db_pool_min_size == 0 || db_pool_max_size == 0 || db_pool_min_size > db_pool_max_size {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_DB_POOL_MIN_SIZE/MAX_SIZE".into(),
                reason: "require 1 <= min <= max".into(),
            });
        }
        if db_schema_version < 1 {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_DB_SCHEMA_VERSION".into(),
                reason: "must be >= 1".into(),
            });
        }
        if worker_heartbeat_seconds == 0
            || worker_lease_seconds == 0
            || worker_heartbeat_seconds >= worker_lease_seconds
        {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_WORKER_HEARTBEAT_SECONDS".into(),
                reason: "must be > 0 and < OATMEAL_WORKER_LEASE_SECONDS".into(),
            });
        }
        if worker_concurrency == 0 || queue_max_depth == 0 {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_WORKER_CONCURRENCY".into(),
                reason: "must be > 0".into(),
            });
        }
        if job_max_attempts == 0 {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_JOB_MAX_ATTEMPTS".into(),
                reason: "must be > 0".into(),
            });
        }
        if job_timeout_seconds == 0
            || dex2oat_timeout_seconds == 0
            || http_read_timeout_seconds == 0
            || http_write_timeout_seconds == 0
        {
            return Err(ConfigError::Invalid {
                key: "timeouts".into(),
                reason: "timeouts must be > 0".into(),
            });
        }
        if upload_chunk_bytes == 0
            || http_max_connections == 0
            || http_max_header_bytes == 0
            || max_concurrent_uploads == 0
        {
            return Err(ConfigError::Invalid {
                key: "HTTP limits".into(),
                reason: "limits must be > 0".into(),
            });
        }
        if collectd_interval_ms == 0
            || collectd_timeout_ms == 0
            || metrics_stat_interval_ms == 0
            || collectd_queue_capacity == 0
        {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_COLLECTD_*".into(),
                reason: "metrics settings must be > 0".into(),
            });
        }
        if auth_mode == AuthMode::Bearer && auth_tokens_file.as_os_str().is_empty() {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_AUTH_TOKENS_FILE".into(),
                reason: "required in bearer mode".into(),
            });
        }
        if log_sink == LogSink::File && log_file.is_none() {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_LOG_FILE".into(),
                reason: "required when LOG_SINK=file".into(),
            });
        }
        if cas_backend == CasBackend::S3 {
            if s3_endpoint_url.is_empty() || s3_bucket.is_empty() || s3_region.is_empty() {
                return Err(ConfigError::Invalid {
                    key: "OATMEAL_S3_*".into(),
                    reason: "endpoint/bucket/region required for s3".into(),
                });
            }
        }
        if roles.worker && worker_id.is_empty() {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_WORKER_ID".into(),
                reason: "required for worker role".into(),
            });
        }
        if metrics_enabled {
            match collectd_mode {
                CollectdMode::Unixsock if collectd_socket.is_empty() => {
                    return Err(ConfigError::Invalid {
                        key: "OATMEAL_COLLECTD_SOCKET".into(),
                        reason: "required in unixsock mode".into(),
                    });
                }
                CollectdMode::Network if (collectd_host.is_empty() || collectd_port == 0) => {
                    return Err(ConfigError::Invalid {
                        key: "OATMEAL_COLLECTD_HOST/PORT".into(),
                        reason: "required in network mode".into(),
                    });
                }
                _ => {}
            }
        }
        if gc_interval_seconds == 0
            || worker_poll_interval_ms == 0
            || worker_reaper_interval_seconds == 0
            || runtime_discovery_interval_seconds == 0
        {
            return Err(ConfigError::Invalid {
                key: "intervals".into(),
                reason: "intervals must be > 0".into(),
            });
        }
        if runtime_ipk_max_bytes == 0
            || runtime_unpacked_max_bytes == 0
            || runtime_store_dir.as_os_str().is_empty()
        {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_RUNTIME_*".into(),
                reason: "runtime store and limits must be set".into(),
            });
        }
        if artifact_signing_enabled
            && (artifact_signing_key_file.as_os_str().is_empty()
                || artifact_signing_key_id.trim().is_empty()
                || artifact_signing_public_key.len() != 64
                || !artifact_signing_public_key
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_ARTIFACT_SIGNING_KEY_FILE/ID/PUBLIC_KEY".into(),
                reason: "key file, key id and 64-hex public key are required when artifact signing is enabled".into(),
            });
        }
        if blob_max_bytes == 0
            || profile_max_bytes == 0
            || artifact_max_bytes == 0
            || audit_max_detail_bytes == 0
            || job_log_max_bytes == 0
        {
            return Err(ConfigError::Invalid {
                key: "sizes".into(),
                reason: "sizes must be > 0".into(),
            });
        }
        if cas_fsync && cas_root.as_os_str().is_empty() {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_CAS_ROOT".into(),
                reason: "must not be empty".into(),
            });
        }
        if queue_max_depth < worker_concurrency {
            return Err(ConfigError::Invalid {
                key: "OATMEAL_QUEUE_MAX_DEPTH".into(),
                reason: "must be >= worker concurrency".into(),
            });
        }

        Ok(Config {
            env,
            roles,
            bind_addr,
            bind_port,
            public_base_path,
            trusted_proxy_cidrs,
            request_id_header,
            shutdown_grace_seconds,
            http_read_timeout_seconds,
            http_write_timeout_seconds,
            http_max_connections,
            http_max_header_bytes,
            upload_chunk_bytes,
            http_keepalive_timeout_seconds,
            auth_mode,
            auth_tokens_file,
            auth_admin_actors,
            rate_limit_requests_per_minute,
            rate_limit_burst,
            max_concurrent_uploads,
            retry_after_seconds,
            database_url,
            db_pool_min_size,
            db_pool_max_size,
            db_connect_timeout_seconds,
            db_acquire_timeout_seconds,
            db_statement_timeout_seconds,
            db_startup_timeout_seconds,
            db_retry_base_ms,
            db_retry_max_ms,
            db_schema_version,
            db_app_name,
            db_listen_channel,
            cas_backend,
            cas_root,
            cas_staging_root,
            cas_fsync,
            s3_endpoint_url,
            s3_bucket,
            s3_region,
            s3_access_key_id,
            s3_secret_access_key,
            s3_prefix,
            s3_use_path_style,
            blob_max_bytes,
            profile_max_bytes,
            artifact_max_bytes,
            artifact_cache_control,
            artifact_signing_enabled,
            artifact_signing_key_file,
            artifact_signing_key_id,
            artifact_signing_public_key,
            job_log_max_bytes,
            blob_retention_days,
            artifact_retention_days,
            gc_interval_seconds,
            gc_dry_run,
            queue_max_depth,
            worker_concurrency,
            worker_id,
            worker_poll_interval_ms,
            worker_lease_seconds,
            worker_heartbeat_seconds,
            worker_reaper_interval_seconds,
            job_timeout_seconds,
            job_max_attempts,
            job_backoff_base_seconds,
            job_backoff_max_seconds,
            work_dir,
            runtimes_dir,
            runtime_store_dir,
            runtime_discovery_interval_seconds,
            runtime_ipk_max_bytes,
            runtime_unpacked_max_bytes,
            qemu_arm,
            dex2oat_timeout_seconds,
            sandbox_mode,
            sandbox_bwrap_bin,
            runtime_logical_root,
            app_logical_root,
            worker_cpu_limit_seconds,
            worker_memory_limit_mb,
            worker_disk_quota_mb,
            worker_uid,
            worker_gid,
            compile_tmpfs_size_mb,
            dex2oat_path,
            log_level,
            log_format,
            log_sink,
            log_file,
            log_sample_info,
            audit_required,
            audit_retention_days,
            audit_partitions_ahead,
            audit_max_detail_bytes,
            metrics_enabled,
            collectd_mode,
            collectd_socket,
            collectd_host,
            collectd_port,
            collectd_transport,
            collectd_interval_ms,
            collectd_timeout_ms,
            collectd_queue_capacity,
            metrics_hostname,
            metrics_plugin,
            metrics_prefix,
            metrics_stat_interval_ms,
        })
    }
}
