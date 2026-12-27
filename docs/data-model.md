# PostgreSQL data model, queue and crash consistency

Status: design. PostgreSQL replaces SQLite from the start: it is the single source of truth for
runtime catalog, blobs, compile jobs/leases, artifacts, idempotency and audit. No service state is
kept in process memory or local SQLite.

Target: PostgreSQL 15+ (env-configured `OATMEAL_DATABASE_URL`, TLS/ssl options via URL or env).
Dedicated roles:

- `oatmeal_migrator` (deployment only) — owns schema, runs migrations; not used by runtime.
- `oatmeal_app` — runtime role: `SELECT/INSERT/UPDATE/DELETE` on operational tables, only
  `INSERT/SELECT` on `audit_log` (no UPDATE/DELETE), no DDL, no superuser.
- `oatmeal_audit_reader` (optional) — read-only audit/ops queries.

Migrations are versioned SQL files with an `oatmeal.schema_migrations` table; deploy runs
`oatmeal-admin migrate` or a one-shot migration job before new service instances start (env
`OATMEAL_DB_MIGRATE=off` by default in service). Service startup verifies expected schema version
and fails readiness if mismatched. `pgcrypto`/`gen_random_uuid` is not assumed: UUIDs are generated
by the service (UUIDv7) and stored as `uuid`.

## Tables (sketch)

```sql
CREATE TABLE runtimes (
  fingerprint        text PRIMARY KEY,              -- sha256 of runtime manifest / runtimes row
  image              text NOT NULL,                 -- rt/atl/IMAGE
  abi                text NOT NULL,                 -- e.g. armeabi-v7a
  instruction_set    text NOT NULL,                 -- arm
  instruction_features text NOT NULL,               -- -div,-atomic_ldrd_strd,-armv8a
  prep_stamp         text NOT NULL,                 -- IMAGE + boot.art/oat sizes
  boot_art_sha256    text NOT NULL,
  boot_oat_sha256    text NOT NULL,
  dex2oat_sha256     text NOT NULL,
  runtime_jars       jsonb NOT NULL,                -- [{name, sha256, size}]
  filters            text[] NOT NULL,               -- allowed compiler filters
  status             text NOT NULL CHECK (status IN ('active','disabled')),
  source_path        text NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  verified_at        timestamptz
);

CREATE TABLE blobs (
  sha256             char(64) PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size               bigint NOT NULL CHECK (size >= 0),
  media_type         text NOT NULL,                 -- apk / profile / other
  state              text NOT NULL CHECK (state IN ('staging','committed','deleting')),
  storage_key        text NOT NULL,                 -- CAS key/path, e.g. blobs/ab/cd/<sha>
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  committed_at       timestamptz,
  last_access_at     timestamptz,
  created_by         text NOT NULL,                 -- actor
  request_id         text
);
CREATE INDEX ON blobs (state, last_access_at);

CREATE TABLE compile_jobs (
  id                 uuid PRIMARY KEY,              -- app UUIDv7
  cache_key          char(64) NOT NULL,
  runtime_fingerprint text NOT NULL REFERENCES runtimes(fingerprint),
  appid              text NOT NULL,
  dex_path           text NOT NULL,
  apk_sha256         char(64) NOT NULL REFERENCES blobs(sha256),
  profile_sha256     char(64) NOT NULL REFERENCES blobs(sha256),
  compiler_filter    text NOT NULL,
  manifest           jsonb NOT NULL,                -- canonical validated request manifest
  idempotency_actor  text,
  idempotency_key    text,
  state              text NOT NULL CHECK (state IN
                       ('queued','leased','running','succeeded','failed','canceled')),
  priority           int NOT NULL DEFAULT 0,
  attempts           int NOT NULL DEFAULT 0,
  max_attempts       int NOT NULL,
  run_after          timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease_owner        text,
  lease_expires_at   timestamptz,
  heartbeat_at       timestamptz,
  cancel_requested   boolean NOT NULL DEFAULT false,
  result_artifact_key char(64),
  error_code         text,
  error_message      text,
  requested_by       text NOT NULL,
  request_id         text,
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  started_at         timestamptz,
  finished_at        timestamptz,
  updated_at         timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Deduplicate active work per cache key
CREATE UNIQUE INDEX compile_jobs_active_key
  ON compile_jobs (cache_key)
  WHERE state IN ('queued','leased','running');
CREATE INDEX compile_jobs_claim
  ON compile_jobs (state, run_after, priority DESC, created_at)
  WHERE state = 'queued';
CREATE INDEX compile_jobs_lease
  ON compile_jobs (state, lease_expires_at)
  WHERE state IN ('leased','running');
-- optional idempotency mapping: same actor+key returns same job id/response
CREATE UNIQUE INDEX compile_jobs_idempotency
  ON compile_jobs (idempotency_actor, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE artifacts (
  cache_key          char(64) PRIMARY KEY,          -- same canonical key
  runtime_fingerprint text NOT NULL REFERENCES runtimes(fingerprint),
  manifest           jsonb NOT NULL,                -- bundle manifest
  manifest_sha256    char(64) NOT NULL,
  bundle_sha256      char(64) NOT NULL,
  bundle_size        bigint NOT NULL,
  bundle_storage_key text NOT NULL,
  files              jsonb NOT NULL,                -- [{name, sha256, size}]
  created_by_job     uuid REFERENCES compile_jobs(id),
  created_at         timestamptz NOT NULL DEFAULT clock_timestamp(),
  last_access_at     timestamptz,
  state              text NOT NULL CHECK (state IN ('committed','deleting')),
  signature          text                          -- optional Ed25519 signature (env)
);
CREATE INDEX artifacts_last_access ON artifacts (last_access_at);

CREATE TABLE job_attempts (
    job_id uuid NOT NULL REFERENCES compile_jobs(id) ON DELETE CASCADE,
    attempt integer NOT NULL,
    worker_id text NOT NULL,
    state text NOT NULL,                 -- succeeded|failed|canceled
    error_code text,
    error_message text,
    exit_code integer,
    signal integer,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    wall_ms bigint NOT NULL,
    cpu_user_ms bigint NOT NULL DEFAULT 0,
    cpu_sys_ms bigint NOT NULL DEFAULT 0,
    max_rss_kb bigint NOT NULL DEFAULT 0,
    stdout_bytes bigint NOT NULL DEFAULT 0,
    stderr_bytes bigint NOT NULL DEFAULT 0,
    stdout text NOT NULL DEFAULT '',
    stderr text NOT NULL DEFAULT '',
    stdout_truncated boolean NOT NULL DEFAULT false,
    stderr_truncated boolean NOT NULL DEFAULT false,
    PRIMARY KEY (job_id, attempt)
);

CREATE TABLE audit_log (
  occurred_at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  id                 bigint GENERATED ALWAYS AS IDENTITY,
  request_id         text,
  actor              text NOT NULL,                 -- token id or 'anonymous'
  action             text NOT NULL,                 -- e.g. compile.submit, blob.put, artifact.get
  resource_type      text NOT NULL,
  resource_id        text,
  outcome            text NOT NULL CHECK (outcome IN ('ok','denied','error')),
  source_ip          inet,
  user_agent         text,
  details            jsonb NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (occurred_at, id)
) PARTITION BY RANGE (occurred_at);
-- monthly partitions created ahead by migration/admin job (env ahead/retention)
CREATE INDEX audit_actor_time ON audit_log (actor, occurred_at DESC);
CREATE INDEX audit_resource ON audit_log (resource_type, resource_id, occurred_at DESC);
-- runtime role: GRANT INSERT, SELECT ON audit_log; no UPDATE/DELETE.
```

`audit_log` has no foreign keys and is not updated/deleted by the application role; retention is
enforced by dropping old partitions (owner/migrator role) according to
`OATMEAL_AUDIT_RETENTION_DAYS`, with partition-ahead creation. For strong completeness, mutations
insert their audit row in the **same database transaction** as the state change; if the audit insert
fails, the request fails (no unaudited successful mutation). Read-only artifact downloads insert
their audit row (separate transaction) before streaming/responding; failures are logged and surface
as 500 if audit is required (`OATMEAL_AUDIT_REQUIRED` env).

`compile_jobs.idempotency_actor/key` can alternatively live in a dedicated `idempotency_keys`
table if request-response replay for non-identical payloads is needed:

```sql
CREATE TABLE idempotency_keys (
  actor text NOT NULL,
  key text NOT NULL,
  request_hash char(64) NOT NULL,
  job_id uuid,
  artifact_key char(64),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (actor, key)
);
```

API behavior: same actor+key+same request hash returns the original job/artifact; same key with a
different request hash is `409 Conflict`; rows expire by env TTL.

## Job state machine

```
queued ──claim──► leased ──worker starts──► running ──success──► succeeded
  │                 │                         │
  │                 │ lease expired           │ lease expired / fail
  │                 ▼                         ▼
  │           queued (retry, if attempts < max) else failed
  │
  ├── cancel_requested (queued) ──► canceled
  └── cancel_requested while leased/running ──► worker stops → canceled (or canceled flag observed by reaper)
```

- `claim`: short transaction, `SELECT ... FOR UPDATE SKIP LOCKED LIMIT 1`, sets `state='leased'`,
  `lease_owner`, `lease_expires_at = now() + OATMEAL_WORKER_LEASE_SECONDS`, `attempts += 1`,
  `started_at`, `heartbeat_at = now()`. Commit before compile.
- `heartbeat`: worker updates `heartbeat_at` and extends `lease_expires_at` while compile runs;
  also checks `cancel_requested` (and PG `NOTIFY`/`LISTEN` can wake waiters). Heartbeats are short
  updates on the job row by `id` + `lease_owner` (prevents a stolen/duplicate worker mutating).
- `lease reaper`: periodically requeues `leased/running` rows with `lease_expires_at < now()`:
  if `attempts < max_attempts` and not canceled → `queued`, `run_after = now() + backoff(attempts)`,
  clear lease; else `failed` with `error_code='lease_expired'`. Backoff base/max from env. Reaper
  runs in every worker/API process or a dedicated role; `SKIP LOCKED` makes it safe concurrently.
- `cancel`: `DELETE /jobs/{id}` sets `cancel_requested=true`; if still queued, transition directly
  to `canceled`; if running/leased, worker aborts within heartbeat interval and clears lease to
  `canceled`; reaper handles workers that died.
- `finish`: after bundle successfully stored in CAS, one transaction updates `artifacts` (insert if
  not exists; conflict -> check identical hashes) and `compile_jobs` to `succeeded` with
  `result_artifact_key`, `finished_at`, metrics/audit. On error, transaction updates job
  `failed`/`queued` (retry) with sanitized `error_code/message`; no partial artifact visible.
- Cancellation/retry safety: workers write only in per-job scratch dir; CAS publish uses unique
  staging key then atomic rename/put; DB conditional update includes `lease_owner` + state check so
  a stale worker cannot overwrite a newer attempt's result.

## Queue implementation with PostgreSQL

Claim query (pseudo-SQL):

```sql
WITH next AS (
  SELECT id FROM compile_jobs
  WHERE state = 'queued'
    AND run_after <= clock_timestamp()
    AND NOT cancel_requested
  ORDER BY priority DESC, created_at
  FOR UPDATE SKIP LOCKED
  LIMIT 1
)
UPDATE compile_jobs j
SET state = 'leased',
    lease_owner = $1,
    lease_expires_at = clock_timestamp() + ($2::double precision * interval '1 second'),
    attempts = j.attempts + 1,
    started_at = COALESCE(j.started_at, clock_timestamp()),
    heartbeat_at = clock_timestamp(),
    updated_at = clock_timestamp()
FROM next
WHERE j.id = next.id
RETURNING j.*;
```

After inserting a queued job or requeueing, call `SELECT pg_notify('oatmeal_jobs', ...)` (channel
env-configurable) and/or rely on a poll interval (`OATMEAL_WORKER_POLL_INTERVAL_MS`); workers use
`LISTEN` with timeout so wakeups are fast without busy loops. Multiple workers/replicas compete
safely via `SKIP LOCKED`; no distributed lock service required.

API compile submission transaction:

1. Validate manifest/blobs/profile; compute `cache_key`.
2. `SELECT` artifact by `cache_key`; if exists (and not deleting), return 200 cached (audit cache
   hit/metric).
3. Insert job if no active row exists for `cache_key`; on unique conflict fetch active job and
   return it (idempotent). If `attempts/max` not applicable at creation; `max_attempts` from env at
   creation time stored with job (so config changes do not mutate in-flight job semantics).
4. Enqueue + `pg_notify`; return 202 for new, 200/202 for duplicate depending on state/artifact.
5. Backpressure: before insert, count active jobs in same transaction (or cached gauge refreshed);
   if `>= OATMEAL_QUEUE_MAX_DEPTH`, return `429`/`503` with `Retry-After` (env) and audit/metric.

All writes use READ COMMITTED with explicit row locks/unique constraints; no long transactions
across compile. DB pool min/max/acquire/statement timeouts from env; startup retries DB connect
with exponential backoff until `OATMEAL_DB_STARTUP_TIMEOUT_SECONDS`; readiness fails while DB is
unavailable.

## CAS layout and crash consistency

CAS is content-addressed and immutable:

```
<root>/blobs/<sha[0:2]>/<sha[2:4]>/<sha>             # uploaded APKs/profiles
<root>/artifacts/<key[0:2]>/<key[2:4]>/<key>.tar.zst # bundle
<root>/staging/<uuid>                                # in-progress writes, per-process/job
```

- **Blob upload**: stream to `<root>/staging/<uuid>`, hash/size limit while writing; fsync/close
  per backend; verify digest; atomically publish to final path (filesystem rename same FS; S3 PUT
  to final key is atomic); then DB transaction upserts `blobs` with `state='committed'` (if row
  exists with same size -> success; same sha different size impossible but reject). If DB commit
  fails after CAS publish → orphan file, cleaned by GC. Never insert committed row before bytes are
  in CAS. Concurrent uploads same sha: one publishes, other sees existing/identical and returns 204.
- **Artifact publish**: worker writes bundle in job scratch -> stream/put to CAS final key -> DB
  transaction inserts `artifacts` (`committed`) + updates job `succeeded` -> delete scratch. If
  crash after CAS put before DB commit → orphan artifact cleaned by GC; if DB artifact exists, CAS
  bytes are present. On DB conflict (another worker/artifact same key): verify bundle sha matches
  existing; if identical delete/keep same object and mark job succeeded; if mismatch mark job
  failed/alert (should be deterministic).
- **GC** runs as periodic admin/worker task (interval/quotas from env):
  - mark candidates `state='deleting'` in a short transaction with `FOR UPDATE SKIP LOCKED`,
    delete CAS object (idempotent), then delete row; crash leaves `deleting` row, GC retries.
  - Delete order avoids deleting a blob referenced by an active job/artifact or referenced by a
    committed artifact bundle manifest (`apk_sha256`, `profile_sha256`); query refs from
    `compile_jobs` (all states? keep succeeded/failed retaining refs? explicit retention query) and
    `artifacts.manifest`/columns. Use `NOT EXISTS` subqueries; never cascade-delete active rows.
  - Artifact retention: max age/size env quota; `last_access_at` updated (throttled) on download.
  - Orphan scan for staging dirs older than env timeout (process crash leftovers); only remove
    dirs not currently owned/leased by live workers (staging paths include job/attempt/owner; live
    worker renews lease; conservative age threshold).
  - Audit retention: create monthly partitions ahead; detach/drop partitions older than env days
    (migrator role), optionally archive to compressed JSON/S3 before drop if configured.
- **Backups/ops**: Postgres backups + CAS volume snapshots; restore integration test; DB and CAS
  consistency check command (`oatmeal-admin verify`) compares rows/storage, reports
  missing/orphan entries; readiness reports DB/CAS health.
