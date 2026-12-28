# Observability: logging, audit, collectd metrics, health

Status: design. Goals: audit-complete mutations/accesses, structured logs correlatable across
API/worker/request/job, collectd metrics for operations and capacity planning, and failures of
observability sinks never break the compile service (except required audit writes, which must be
atomic/visible).

All sinks are configured by environment; see [`configuration.md`](configuration.md).

## 1. Structured logging

- Every process (API and worker) emits **one JSON object per line** to stdout/journald (or configured
  file sink) with UTF-8 timestamps in UTC (RFC3339Nano), e.g.:

  ```json
  {"ts":"2026-12-27T09:15:00.123456Z","level":"info","service":"oatmeal","env":"production",
   "role":"api","event":"compile.submit","request_id":"4f8c...","actor":"tv-livingroom",
   "job_id":"0194...","cache_key":"ab12...","runtime":"runtime32 2026-12-26T17:39:21Z",
   "appid":"io.github...","outcome":"accepted","duration_ms":3.2,"http_status":202,
   "remote_addr":"192.0.2.10","user_agent":"..."}
  ```

- Common fields: `ts`, `level` (`debug|info|warn|error`), `service`, `env`, `role`, `version`,
  `event`, `request_id`, `actor` (if authenticated), `outcome`, `duration_ms`, `error_code`, `err`
  (sanitized message; no stack traces by default on TV-facing errors, stack only at debug for
  internals), optional `job_id`, `cache_key`, `blob_sha256`, `appid`, `runtime_fingerprint`.
- Log events cover: server start/config summary (secrets redacted), HTTP request access
  (method/path/status/duration/bytes with sampling config), auth failure, validation error,
  blob upload/commit, compile submit/cache hit/enqueue, job claim/heartbeat? (heartbeat at debug to
  avoid noise), job start/finish/retry/fail/cancel, lease reaper actions, artifact publish/download,
  GC/retention actions, config errors, shutdown/drain, collectd flush failures (rate-limited).
- Worker logs inherit/carry `request_id` from the job row and always include `job_id`, `attempt`,
  `worker_id`; child dex2oat stdout/stderr is captured (bounded tail) and logged on failure, never
  logged wholesale on success; no APK/profile contents.
- **Never log**: bearer tokens, Authorization headers, `OATMEAL_DATABASE_URL` credentials, S3
  secrets, raw APK/profile bytes, private request payloads; paths sanitized where needed.
- `OATMEAL_LOG_LEVEL`, `OATMEAL_LOG_FORMAT`, `OATMEAL_LOG_SINK`, `OATMEAL_LOG_FILE`,
  `OATMEAL_LOG_SAMPLE_INFO` control behavior. Request logging and error logging are never sampled
  below the level selected; audit records are never sampled.

## 2. Audit log

Audit is stored in PostgreSQL `audit_log` (append-only, partitioned monthly; see
[`data-model.md`](data-model.md)) and is the compliance/forensics source of truth; structured log
lines provide immediate/streaming visibility and correlation via `request_id`.

### Covered actions

| Action | Trigger | Details / notes |
|---|---|---|
| `auth.failure` | invalid/missing bearer token | actor `anonymous`, source IP, reason code (no token value). |
| `blob.put` | successful blob commit | sha256, size, media type, outcome; actor/request id. |
| `blob.delete` / `gc.blob_delete` | explicit/admin/GC deletion | sha256, reason, actor or `system`. |
| `compile.submit` | new compile job / duplicate join | cache key, appid, runtime fingerprint, apk/profile digests, job id, outcome (`queued`/`cached`/`joined`). |
| `compile.cancel` | `DELETE /jobs/{id}` | job id, previous/new state, outcome. |
| `job.claim` / `job.start` | worker lease | worker id, attempt (optional: claim metrics; audit claim/start for job lifecycle completeness). |
| `job.succeed` / `job.fail` / `job.retry` / `job.cancel` | state transition | job id, attempts, outcome, error code, duration, artifact key. |
| `artifact.get` | artifact download (including 304?) | cache key, bundle sha, actor, request id, bytes if sent. |
| `runtime.refresh` / `runtime.install` / `config.reload` / `gc.run` | admin/system | runtime fingerprints added/disabled; admin IPK install details (image, prep_stamp, created, bytes); GC counts, actor/system. |
| `admin.*` | any configured admin endpoint | actor, target, outcome. |

- Mutations insert their audit row in the **same transaction** as the state change (blob commit,
  compile submit/job state transition, artifact delete/GC; artifact download inserts audit before
  streaming / or after successful response start per config). `OATMEAL_AUDIT_REQUIRED=true` makes
  audit failure fail the request; with false, failures are logged/alerted (should be rare; DB
  outage already makes readiness fail).
- Audit rows include `request_id`, `actor`, `action`, `resource_type`, `resource_id`, `outcome`,
  `source_ip`, `user_agent`, `details` JSONB (bounded/redacted to env max; no secrets or raw
  content). API and worker share request_id propagation.
- DB role `oatmeal_app` has only `INSERT, SELECT` on `audit_log`; no `UPDATE/DELETE`; partition
  drops require migrator owner role. Optional hash-chain/export/streaming to external WORM/SIEM is
  deployment extension; retention via env with partition drop (archive before drop if configured).
- Audit querying initially via ops SQL/`psql` or an admin-only `oatmeal-admin audit` CLI; no public
  audit API by default. Integration tests assert every action above yields rows with matching
  request_id/actor/outcome and that secrets never appear.

## 3. collectd metrics

### Internal metrics layer

- All code calls a `Metrics` interface: `inc_counter(name, labels?)`, `set_gauge(name, value)`,
  `observe_duration(name, ms)`; metric definitions are a fixed, bounded set (no appid/jobid/runtime
  in metric names — those live in logs/audit/DB; high-cardinality identifiers would explode
  collectd RRD files).
- A background flusher snapshots counters/gauges/periodic stats (every
  `OATMEAL_COLLECTD_INTERVAL_MS`, default from env) and emits to collectd. Emission is
  asynchronous from a bounded queue (`OATMEAL_COLLECTD_QUEUE_CAPACITY`); if full, drop oldest
  low-priority samples and increment dropped counter; request/worker paths never block on
  collectd. On collectd failure: log rate-limited warning, retain latest gauge snapshot, increment
  `collectd_send_errors_total`, reconnect with backoff; service continues.

### Metric naming / collectd mapping

Use collectd's standard `gauge` and `counter` types (already in stock `types.db`; no custom types
required). Identifiers follow:

```
PUTVAL <hostname>/<plugin>-<plugin_instance>/<type>-<type_instance> <interval>:<timestamp>:<value>
```

with `hostname = OATMEAL_METRICS_HOSTNAME`, `plugin = OATMEAL_METRICS_PLUGIN` (default `oatmeal`
from env), `type = gauge|counter`. Example `locals/oatmeal-jobs/counter-submitted`.

| Metric (`plugin_instance / type-type_instance`) | Type | Description |
|---|---|---|
| `http / counter-requests` | counter | HTTP requests handled (all routes). |
| `http / counter-errors` | counter | HTTP 5xx responses. |
| `http / counter-auth_failures` | counter | 401/403 auth failures. |
| `http / gauge-request_duration_ms` | gauge | Last request duration or interval avg/max (documented; emit avg + max as `-avg`/`-max`). |
| `blobs / counter-uploads` | counter | Blob uploads committed. |
| `blobs / counter-upload_bytes` | counter | Bytes accepted into CAS. |
| `blobs / counter-upload_rejected` | counter | Rejections (size/checksum/auth). |
| `artifacts / counter-downloads` | counter | Artifact bundle downloads. |
| `artifacts / counter-download_bytes` | counter | Bytes served to clients. |
| `jobs / counter-submitted` | counter | New compile jobs enqueued. |
| `jobs / counter-cache_hits` | counter | Compile requests served from cache. |
| `jobs / counter-cache_misses` | counter | Compile misses enqueued. |
| `jobs / counter-completed` | counter | Jobs succeeded. |
| `jobs / counter-failed` | counter | Jobs terminally failed. |
| `jobs / counter-canceled` | counter | Jobs canceled. |
| `jobs / counter-retried` | counter | Requeues after lease expiry/error. |
| `jobs / gauge-queued` | gauge | Current queued jobs. |
| `jobs / gauge-running` | gauge | Current leased/running jobs. |
| `jobs / gauge-oldest_queued_age_ms` | gauge | Age of oldest queued job. |
| `jobs / gauge-compile_duration_ms-avg` / `-max` | gauge | Compile duration stats per interval (no histogram type dependency). |
| `workers / gauge-busy` | gauge | Worker concurrency slots currently active. |
| `workers / gauge-capacity` | gauge | Configured total slots (`OATMEAL_WORKER_CONCURRENCY` × live workers). |
| `workers / counter-sandbox_timeouts` | counter | Compile timeouts killed. |
| `db / gauge-pool_in_use` / `pool_size` | gauge | Pool connections in use / configured size. |
| `db / counter-errors` | counter | DB errors. |
| `cas / gauge-bytes_used` | gauge | CAS size (periodic inventory/GC). |
| `cas / gauge-blobs` / `artifacts` | gauge | Counts. |
| `cas / counter-gc_deleted_bytes` | counter | GC reclaimed. |
| `collectd / gauge-queue_depth` / `counter-dropped` / `counter-send_errors` | gauge/counter | Self-observability of metrics pipeline. |
| `audit / counter-write_failures` | counter | Audit insert failures. |
| `reaper / counter-requeues` / `counter-expired_failures` | counter | Lease recovery behavior. |

Metric definitions are fixed in code (protocol-like constants); naming prefix/plugin/hostname/
interval/transport/targets are env. Counters reset on process restart; collectd treats counter
resets as expected; if monotonic across restarts is needed, tests/ops can use gauges or a
documented reset. High-cardinality per-app/runtime reporting is via audit/logs/DB, not collectd.

### Transports

- **unixsock** (`OATMEAL_COLLECTD_MODE=unixsock`, recommended same host): connect to
  `OATMEAL_COLLECTD_SOCKET`; send `PUTVAL` command lines, read status/response; pipeline batches
  per flush; reconnect on error. Requires collectd `unixsock` plugin enabled; no custom types.db.
- **network** (`OATMEAL_COLLECTD_MODE=network`, for multi-host/containers): implement collectd
  binary network protocol (version 5) over UDP or TCP (`OATMEAL_COLLECTD_TRANSPORT`), sending
  `VALUES` parts of types `gauge`/`counter` with hostname/plugin/plugin_instance/type/type_instance;
  standard types only. Tested against a real/fake collectd protocol receiver; packet encoding unit
  tests + integration parser.
- `OATMEAL_COLLECTD_MODE=none` disables network/socket emission but keeps internal counters for
  logs/health/tests; `OATMEAL_METRICS_ENABLED=false` disables the metrics subsystem entirely.

## 3a. Job diagnostics

Captured worker sandbox stdout and stderr (bounded per stream by `OATMEAL_JOB_LOG_MAX_BYTES`, with
`stdout_truncated`/`stderr_truncated` flags and original byte counts) and resource usage are stored
per attempt in `job_attempts`: exit code/signal, wall time, CPU user/sys time, max RSS and error
code/message. Rows are inserted in the same transaction as the job state transition and are
available to the submitting actor/admin at `GET /aot/v1/jobs/{id}/attempts` and in PostgreSQL for
analysis.

## 4. Health / readiness and graceful behavior

- `GET /health/live` — 200 if process/event loop alive; not tied to DB/CAS/collectd.
- `GET /health/ready` — 200 only when (response includes `version` as well):
  - PostgreSQL `SELECT 1` succeeds within env timeout and schema version matches
    `OATMEAL_DB_SCHEMA_VERSION`;
  - CAS backend read/write probe succeeds (create/read/delete a small probe object or stat root);
  - runtime catalog loaded/non-empty and worker role has valid runtime dir/qemu path (API role:
    catalog query works);
  - service not in shutdown.
  Returns JSON checks (no secrets) with 503 if any required dependency fails. collectd health and
  audit failures are reported as degraded/counters (readiness does not require collectd).
- Metrics/audit/log flush on graceful shutdown (env grace); in-flight requests drained; workers
  release/complete leases; shutdown events logged and audited where relevant.
- Alerts/runbooks rely on collectd series (queue depth/age, failure rate, worker busy, DB pool,
  CAS capacity) plus `/health/ready`; log/audit retention configured by env.
