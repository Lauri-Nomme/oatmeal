CREATE TABLE runtimes (
    fingerprint text PRIMARY KEY,
    image text NOT NULL,
    abi text NOT NULL,
    instruction_set text NOT NULL,
    instruction_features text NOT NULL,
    prep_stamp text NOT NULL,
    boot_art_sha256 text NOT NULL,
    boot_oat_sha256 text NOT NULL,
    dex2oat_sha256 text NOT NULL,
    runtime_jars jsonb NOT NULL,
    filters text[] NOT NULL,
    class_loader_context text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    source_path text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    verified_at timestamptz
);

CREATE TABLE blobs (
    sha256 char(64) PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size >= 0),
    media_type text NOT NULL,
    state text NOT NULL CHECK (state IN ('staging', 'committed', 'deleting')),
    storage_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    committed_at timestamptz,
    last_access_at timestamptz,
    created_by text NOT NULL,
    request_id text
);
CREATE INDEX blobs_state_last_access ON blobs (state, last_access_at);

CREATE TABLE compile_jobs (
    id uuid PRIMARY KEY,
    cache_key char(64) NOT NULL,
    runtime_fingerprint text NOT NULL REFERENCES runtimes(fingerprint),
    appid text NOT NULL,
    dex_path text NOT NULL,
    apk_sha256 char(64) NOT NULL REFERENCES blobs(sha256),
    profile_sha256 char(64) NOT NULL REFERENCES blobs(sha256),
    compiler_filter text NOT NULL,
    manifest jsonb NOT NULL,
    idempotency_actor text,
    idempotency_key text,
    state text NOT NULL CHECK (state IN ('queued', 'leased', 'running', 'succeeded', 'failed', 'canceled')),
    priority integer NOT NULL DEFAULT 0,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL,
    run_after timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner text,
    lease_expires_at timestamptz,
    heartbeat_at timestamptz,
    cancel_requested boolean NOT NULL DEFAULT false,
    result_artifact_key char(64),
    error_code text,
    error_message text,
    requested_by text NOT NULL,
    request_id text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX compile_jobs_active_key
    ON compile_jobs (cache_key)
    WHERE state IN ('queued', 'leased', 'running');
CREATE UNIQUE INDEX compile_jobs_idempotency
    ON compile_jobs (idempotency_actor, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX compile_jobs_claim
    ON compile_jobs (state, run_after, priority DESC, created_at)
    WHERE state = 'queued';
CREATE INDEX compile_jobs_lease
    ON compile_jobs (state, lease_expires_at)
    WHERE state IN ('leased', 'running');

CREATE TABLE artifacts (
    cache_key char(64) PRIMARY KEY,
    runtime_fingerprint text NOT NULL REFERENCES runtimes(fingerprint),
    manifest jsonb NOT NULL,
    manifest_sha256 char(64) NOT NULL,
    bundle_sha256 char(64) NOT NULL,
    bundle_size bigint NOT NULL,
    bundle_storage_key text NOT NULL,
    files jsonb NOT NULL,
    created_by_job uuid REFERENCES compile_jobs(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_access_at timestamptz,
    state text NOT NULL DEFAULT 'committed' CHECK (state IN ('committed', 'deleting')),
    signature text
);
CREATE INDEX artifacts_last_access ON artifacts (last_access_at);

CREATE TABLE audit_log (
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text,
    actor text NOT NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text,
    outcome text NOT NULL CHECK (outcome IN ('ok', 'denied', 'error')),
    source_ip inet,
    user_agent text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (occurred_at, id)
) PARTITION BY RANGE (occurred_at);

CREATE TABLE audit_log_default PARTITION OF audit_log DEFAULT;
CREATE INDEX audit_actor_time ON audit_log (actor, occurred_at DESC);
CREATE INDEX audit_resource ON audit_log (resource_type, resource_id, occurred_at DESC);
