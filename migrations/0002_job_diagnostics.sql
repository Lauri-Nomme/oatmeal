CREATE TABLE job_attempts (
    job_id uuid NOT NULL REFERENCES compile_jobs(id) ON DELETE CASCADE,
    attempt integer NOT NULL CHECK (attempt >= 1),
    worker_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('succeeded', 'failed', 'canceled')),
    error_code text,
    error_message text,
    exit_code integer,
    signal integer,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    wall_ms bigint NOT NULL CHECK (wall_ms >= 0),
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

CREATE INDEX job_attempts_finished_at ON job_attempts (finished_at DESC);
CREATE INDEX job_attempts_worker ON job_attempts (worker_id, finished_at DESC);
