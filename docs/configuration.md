# Configuration: environment-only service settings

Status: design. **No operational setting is hardcoded in the service.** Ports, bind addresses,
paths, database URL, CAS backend/root, runtime directories, compiler paths, limits, timeouts,
worker counts, poll/lease intervals, auth tokens, logging sinks, audit retention and collectd
targets all come from environment variables (12-factor style).

Code may contain protocol/format invariants only (HTTP status codes, ART profile magic/header
format, SQL schema/migration SQL, metric name suffixes, cache-key canonicalization rules). Every
value that operators might reasonably change is an env variable listed below. Sample values belong
in `.env.example` / deployment units, not in code defaults.

## Validation and secret handling

- A typed config schema is validated at process start:
  - required env keys present; unknown `OATMEAL_*` keys rejected (catches typos);
  - integers parsed with ranges (e.g., `1 <= PORT <= 65535`; positive timeouts; ports/host nonempty);
  - booleans strictly `true|false`; enums checked; URLs parsed; paths checked for existence/mode
    where applicable (runtime dir readable, token file readable/regular, CAS root writable,
    collectd socket/path/host valid when metrics enabled);
  - database URL parse + secret not logged; auth token file permissions checked (`0600`/`0640`).
- Startup failure prints a single structured error listing missing/invalid env keys (never prints
  secret values) and exits non-zero before binding a port.
- On successful start, log non-secret config summary (redacting DSN password, token hashes, S3
  secrets) once; `/health/ready` reports config validity.
- Secrets (`OATMEAL_DATABASE_URL` password, S3 credentials, token file) come from systemd
  `EnvironmentFile` / `ImportCredential`/`LoadCredential` or container secrets; never committed.
- Token file format (example, one per line): `<actor>:<sha256-hex-of-bearer-token>` (comments `#`
  allowed; multiple tokens per actor allowed for rotation). The daemon hashes presented bearer
  tokens and compares in constant time.
- `OATMEAL_ROLES=api,worker` supports independent scaling: run API-only and worker-only
  processes/units; `all` for single-host dev. All roles use the same config schema.

## Environment catalog

### Core / process

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_ENV` | `production` | Deployment name included in logs/metrics. |
| `OATMEAL_ROLES` | `api,worker` | Comma list of `api`, `worker`, `all` (and optional `admin` if split). |
| `OATMEAL_BIND_ADDR` | `127.0.0.1` | HTTP bind address (loopback behind nginx; `0.0.0.0` only in containers). |
| `OATMEAL_BIND_PORT` | `8795` | HTTP listen port. |
| `OATMEAL_PUBLIC_BASE_PATH` | `/aot` | Prefix used in returned links/redirects; nginx strips it before proxy. |
| `OATMEAL_TRUSTED_PROXY_CIDRS` | `127.0.0.1/32,::1/128` | Trusted proxy CIDRs. Only when the socket peer is in these ranges are `X-Real-IP` (preferred, overwritten by edge nginx) and `X-Forwarded-For` (right-to-left, skipping trusted hops) used for audit/log client IPs; otherwise the socket peer IP is used. |
| `OATMEAL_REQUEST_ID_HEADER` | `X-Request-Id` | Incoming header accepted/generated, propagated to logs/audit. |
| `OATMEAL_SHUTDOWN_GRACE_SECONDS` | `30` | Max graceful drain on SIGTERM/SIGINT. |
| `OATMEAL_HTTP_READ_TIMEOUT_SECONDS` | `60` | Per-request read timeout. |
| `OATMEAL_HTTP_WRITE_TIMEOUT_SECONDS` | `300` | Large upload/artifact timeout. |
| `OATMEAL_HTTP_MAX_CONNECTIONS` | `256` | Server connection cap. |
| `OATMEAL_HTTP_MAX_HEADER_BYTES` | `32768` | Header/request-line limit. |
| `OATMEAL_UPLOAD_CHUNK_BYTES` | `1048576` | Streaming read/write chunk size. |
| `OATMEAL_HTTP_KEEPALIVE_TIMEOUT_SECONDS` | `30` | Keepalive idle timeout. |

### Auth / rate limits

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_AUTH_MODE` | `bearer` | `bearer` (tokens file) or `mtls-proxy` (trust proxy client cert header/assertion). |
| `OATMEAL_AUTH_TOKENS_FILE` | `/etc/oatmeal/tokens` | Mode 0600/0640; lines `actor:sha256hex`; required unless mTLS mode. |
| `OATMEAL_AUTH_ADMIN_ACTORS` | `ops` | Comma list of actors allowed admin/audit/GC endpoints if enabled. |
| `OATMEAL_RATE_LIMIT_REQUESTS_PER_MINUTE` | `120` | Per-actor API rate limit (in-memory or Postgres-backed; see scale notes). |
| `OATMEAL_RATE_LIMIT_BURST` | `20` | Burst allowance. |
| `OATMEAL_MAX_CONCURRENT_UPLOADS` | `8` | Per-process streaming upload cap; excess 429/503 + Retry-After. |
| `OATMEAL_RETRY_AFTER_SECONDS` | `10` | Default `Retry-After` for 429/503. |

### PostgreSQL

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_DATABASE_URL` | `postgresql://oatmeal_app:***@127.0.0.1:5432/oatmeal?sslmode=require` | Required; password/secret redacted in logs. |
| `OATMEAL_DB_POOL_MIN_SIZE` | `2` | Connection pool minimum. |
| `OATMEAL_DB_POOL_MAX_SIZE` | `16` | Connection pool maximum. |
| `OATMEAL_DB_CONNECT_TIMEOUT_SECONDS` | `5` | Per-attempt connect timeout. |
| `OATMEAL_DB_ACQUIRE_TIMEOUT_SECONDS` | `5` | Pool acquire timeout. |
| `OATMEAL_DB_STATEMENT_TIMEOUT_SECONDS` | `5` | Default statement timeout. |
| `OATMEAL_DB_STARTUP_TIMEOUT_SECONDS` | `60` | Startup connection/readiness retry window. |
| `OATMEAL_DB_RETRY_BASE_MS` | `100` | Reconnect backoff base. |
| `OATMEAL_DB_RETRY_MAX_MS` | `5000` | Reconnect backoff cap. |
| `OATMEAL_DB_SCHEMA_VERSION` | `2` | Expected migration version checked at startup/readiness. |
| `OATMEAL_DB_APP_NAME` | `oatmeal` | `application_name` for Postgres observability. |
| `OATMEAL_DB_LISTEN_CHANNEL` | `oatmeal_jobs` | PostgreSQL NOTIFY/LISTEN channel for job wakeups. |

### Content-addressed storage (CAS)

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_CAS_BACKEND` | `filesystem` | `filesystem` or `s3` (S3-compatible object store). |
| `OATMEAL_CAS_ROOT` | `/var/lib/oatmeal/cas` | Filesystem backend root; must be shared across API/workers if multi-host. |
| `OATMEAL_CAS_STAGING_ROOT` | `/var/lib/oatmeal/staging` | Upload/job staging root (same filesystem as root for atomic rename if required). |
| `OATMEAL_CAS_FSYNC` | `true` | fsync on publish for filesystem backend. |
| `OATMEAL_S3_ENDPOINT_URL` | `https://s3.example` | Required if `s3`; env credentials via standard SDK env vars or explicit below. |
| `OATMEAL_S3_BUCKET` | `oatmeal` | Bucket name. |
| `OATMEAL_S3_REGION` | `us-east-1` | Region. |
| `OATMEAL_S3_ACCESS_KEY_ID` / `OATMEAL_S3_SECRET_ACCESS_KEY` | `***` | Secrets via env/credentials; never logged. Or use instance/role credentials with empty values if SDK supports. |
| `OATMEAL_S3_PREFIX` | `v1/` | Optional key prefix. |
| `OATMEAL_S3_USE_PATH_STYLE` | `false` | For MinIO/Ceph. |
| `OATMEAL_BLOB_MAX_BYTES` | `268435456` | Max APK/blob upload size (e.g. 256 MiB). |
| `OATMEAL_PROFILE_MAX_BYTES` | `16777216` | Max profile size (matches manager limit 16 MiB). |
| `OATMEAL_ARTIFACT_MAX_BYTES` | `536870912` | Max accepted/generated bundle size. |
| `OATMEAL_ARTIFACT_CACHE_CONTROL` | `private, max-age=31536000, immutable` | `Cache-Control` header for immutable artifact downloads. |
| `OATMEAL_ARTIFACT_SIGNING_ENABLED` | `false` | Enable detached Ed25519 signature (`manifest.sig`) over artifact `manifest.json`. |
| `OATMEAL_ARTIFACT_SIGNING_KEY_FILE` | (empty) | Required when signing is enabled: 32-byte Ed25519 seed as 64 hex chars (file mode 0600). |
| `OATMEAL_ARTIFACT_SIGNING_KEY_ID` | (empty) | Required when signing is enabled: key identifier included in signatures/capabilities. |
| `OATMEAL_ARTIFACT_SIGNING_PUBLIC_KEY` | (empty) | Required when signing is enabled: 64-hex Ed25519 public key advertised by API capabilities (worker validates its private key matches). |
| `OATMEAL_JOB_LOG_MAX_BYTES` | `1048576` | Max captured stdout/stderr bytes per stream per attempt retained in `job_attempts`. |
| `OATMEAL_BLOB_RETENTION_DAYS` | `30` | Unreferenced blob retention/GC threshold. |
| `OATMEAL_ARTIFACT_RETENTION_DAYS` | `90` | Artifact retention unless pinned/accessed (GC policy). |
| `OATMEAL_GC_INTERVAL_SECONDS` | `300` | GC loop interval. |
| `OATMEAL_GC_DRY_RUN` | `false` | Log candidates without deleting. |

### Queue / workers / compile sandbox

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_QUEUE_MAX_DEPTH` | `32` | Active (queued+leased+running) job cap; backpressure when full. |
| `OATMEAL_WORKER_CONCURRENCY` | `2` | Concurrent compile jobs per worker process. |
| `OATMEAL_WORKER_ID` | `worker-1` | Lease owner identity (unique per worker process/container). |
| `OATMEAL_WORKER_POLL_INTERVAL_MS` | `1000` | Fallback queue poll interval (LISTEN/NOTIFY reduces latency). |
| `OATMEAL_WORKER_LEASE_SECONDS` | `60` | Job lease duration. |
| `OATMEAL_WORKER_HEARTBEAT_SECONDS` | `10` | Heartbeat/lease extension interval; must be < lease. |
| `OATMEAL_WORKER_REAPER_INTERVAL_SECONDS` | `10` | Expired-lease reaper interval. |
| `OATMEAL_JOB_TIMEOUT_SECONDS` | `600` | Hard wall-clock timeout per compile (matches manager's 600s upper bound). |
| `OATMEAL_JOB_MAX_ATTEMPTS` | `3` | Attempts before job marked failed. |
| `OATMEAL_JOB_BACKOFF_BASE_SECONDS` | `5` | Retry backoff base. |
| `OATMEAL_JOB_BACKOFF_MAX_SECONDS` | `300` | Retry backoff cap. |
| `OATMEAL_WORK_DIR` | `/var/lib/oatmeal/work` | Per-job scratch root (fast local disk/tmpfs configured by env). |
| `OATMEAL_RUNTIMES_DIR` | `/var/lib/oatmeal/runtimes` | Static directory containing pinned runtime specs (`*.json`) to sync into the `runtimes` table. Often a read-only ConfigMap mount. |
| `OATMEAL_RUNTIME_STORE_DIR` | `/var/lib/oatmeal/runtime-store` | Writable persistent directory for runtime specs and payloads installed through `POST /v1/admin/runtimes/ipk`; discovered alongside `OATMEAL_RUNTIMES_DIR`. |
| `OATMEAL_RUNTIME_DISCOVERY_INTERVAL_SECONDS` | `30` | Periodic filesystem discovery interval for runtime specs in both directories; changes are synced to the `runtimes` table (removed specs disable their runtimes; old artifacts stay readable). |
| `OATMEAL_RUNTIME_IPK_MAX_BYTES` | `536870912` | Max WebOS-ATL IPK upload accepted by the admin runtime install endpoint. |
| `OATMEAL_RUNTIME_UNPACKED_MAX_BYTES` | `1073741824` | Max unpacked runtime payload bytes extracted from an admin-installed IPK. |
| `OATMEAL_QEMU_ARM` | `/usr/bin/qemu-arm` | qemu-arm binary path for 32-bit armel runtime. |
| `OATMEAL_DEX2OAT_TIMEOUT_SECONDS` | `600` | Child compile timeout (may be <= job timeout). |
| `OATMEAL_SANDBOX_MODE` | `bwrap` | `bwrap`, `unshare`, or `none` (only for controlled tests; production must use namespace mode). |
| `OATMEAL_SANDBOX_BWRAP_BIN` | `/usr/bin/bwrap` | Sandbox tool path (if bwrap). |
| `OATMEAL_RUNTIME_LOGICAL_ROOT` | `/tmp/atlnr/atl` | Path where runtime must appear inside worker namespace (matches boot image paths; env-configurable for runtime specs). |
| `OATMEAL_APP_LOGICAL_ROOT` | `/media/developer/apps/usr/palm/applications` | Logical TV app folder prefix for `dex_path` inside namespace. |
| `OATMEAL_WORKER_CPU_LIMIT_SECONDS` | `600` | RLIMIT_CPU for compile child. |
| `OATMEAL_WORKER_MEMORY_LIMIT_MB` | `2048` | RLIMIT_AS/cgroup memory cap for compile child/sandbox. |
| `OATMEAL_WORKER_DISK_QUOTA_MB` | `2048` | Per-job work dir quota/limit. |
| `OATMEAL_WORKER_UID` / `OATMEAL_WORKER_GID` | `900` / `900` | Optional drop privileges/identity for sandbox process (if launcher runs privileged). |
| `OATMEAL_COMPILE_TMPFS_SIZE_MB` | `512` | Optional tmpfs size inside namespace (env-defined). |
| `OATMEAL_DEX2OAT_PATH` | (from runtime spec) | Normally read from runtime spec/table; env override optional for tests. |

### Logging / audit

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_LOG_LEVEL` | `info` | `debug|info|warn|error`; debug never logs secrets/bodies. |
| `OATMEAL_LOG_FORMAT` | `json` | `json` (production) or `text` (dev); one JSON object per line. |
| `OATMEAL_LOG_SINK` | `stdout` | `stdout|stderr|file`. |
| `OATMEAL_LOG_FILE` | `/var/log/oatmeal/oatmeal.log` | Required if sink=file; rotation by external logrotate/journald (env). |
| `OATMEAL_LOG_SAMPLE_INFO` | `1.0` | Optional sampling for high-volume debug/info access logs (audit never sampled; errors never sampled). |
| `OATMEAL_AUDIT_REQUIRED` | `true` | Fail request if audit insert fails. |
| `OATMEAL_AUDIT_RETENTION_DAYS` | `180` | Audit partition retention. |
| `OATMEAL_AUDIT_PARTITIONS_AHEAD` | `3` | Monthly partitions created ahead. |
| `OATMEAL_AUDIT_MAX_DETAIL_BYTES` | `16384` | Truncate/redact `details` JSON bound. |

### Metrics / collectd

| Variable | Example | Notes |
|---|---|---|
| `OATMEAL_METRICS_ENABLED` | `true` | Disable for unit tests; enabled in integration/deploy. |
| `OATMEAL_COLLECTD_MODE` | `unixsock` | `unixsock`, `network`, or `none` (none = endpoint disabled; still records internal counters for health/logging). |
| `OATMEAL_COLLECTD_SOCKET` | `/var/run/collectd-unixsock` | unixsock transport path; collectd `unixsock` plugin socket. |
| `OATMEAL_COLLECTD_HOST` | `127.0.0.1` | Network transport host. |
| `OATMEAL_COLLECTD_PORT` | `25826` | Network transport UDP/TCP port. |
| `OATMEAL_COLLECTD_TRANSPORT` | `udp` | `udp` or `tcp` for `network` mode. |
| `OATMEAL_COLLECTD_INTERVAL_MS` | `10000` | Metric flush interval. |
| `OATMEAL_COLLECTD_TIMEOUT_MS` | `1000` | Connect/write timeout per flush. |
| `OATMEAL_COLLECTD_QUEUE_CAPACITY` | `1024` | Bounded metric event queue; drop oldest/lowest priority on overflow. |
| `OATMEAL_METRICS_HOSTNAME` | `locals` | collectd hostname component (`<hostname>/<plugin>-<plugin_instance>/...`). |
| `OATMEAL_METRICS_PLUGIN` | `oatmeal` | collectd plugin name. |
| `OATMEAL_METRICS_PREFIX` | `oatmeal` | Optional prefix used in metric naming if configured. |
| `OATMEAL_METRICS_STAT_INTERVAL_MS` | `5000` | Gauge snapshot interval (queue depth, pool, CAS usage). |

## Deployment examples (values supplied by env, not code)

`/etc/oatmeal/oatmeal.env` (mode 0600, owned by service user):

```sh
OATMEAL_ENV=production
OATMEAL_ROLES=all
OATMEAL_BIND_ADDR=127.0.0.1
OATMEAL_BIND_PORT=8795
OATMEAL_PUBLIC_BASE_PATH=/aot
OATMEAL_DATABASE_URL=postgresql://oatmeal_app:REDACTED@127.0.0.1:5432/oatmeal
OATMEAL_CAS_BACKEND=filesystem
OATMEAL_CAS_ROOT=/var/lib/oatmeal/cas
OATMEAL_CAS_STAGING_ROOT=/var/lib/oatmeal/staging
OATMEAL_WORK_DIR=/var/lib/oatmeal/work
OATMEAL_RUNTIMES_DIR=/var/lib/oatmeal/runtimes
OATMEAL_AUTH_TOKENS_FILE=/etc/oatmeal/tokens
OATMEAL_METRICS_ENABLED=true
OATMEAL_COLLECTD_MODE=unixsock
OATMEAL_COLLECTD_SOCKET=/var/run/collectd-unixsock
OATMEAL_METRICS_HOSTNAME=locals
OATMEAL_LOG_FORMAT=json
OATMEAL_AUDIT_REQUIRED=true
```

Systemd unit (hardening env-driven; paths/ports are from the EnvironmentFile):

```ini
[Service]
User=oatmeal
Group=oatmeal
EnvironmentFile=/etc/oatmeal/oatmeal.env
ExecStart=/opt/oatmeal/bin/oatmeal serve
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
PrivateUsers=false
ReadWritePaths=/var/lib/oatmeal
# Runtime namespace/worker settings come from env; ensure permissions allow configured paths.
KillMode=mixed
TimeoutStopSec=60
```

Nginx variables (`server_name`, listen/TLS, upstream port) come from deployment templates; the
location snippet in [`aot-compile-service.md`](aot-compile-service.md) reads the upstream port from
the deployment template, not a code constant. If the daemon runs multiple API replicas on one host,
the upstream is a `upstream` block with all replicas; across hosts use the shared LB/DNS name.

Integration tests start the daemon with an explicit test-purpose env set (no code defaults) and
assert that missing/invalid keys fail startup and that changing env values (ports, limits,
collectd target, worker concurrency, retention) actually changes behavior.
