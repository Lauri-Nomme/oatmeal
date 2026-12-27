# Testing strategy: unit tests supporting, integration tests proving

Status: design. **Integration tests are the primary correctness gate** for `oatmeal`. Unit tests
protect pure logic and make failures quick to localize; no feature is considered done because unit
tests pass. Integration tests run the real Rust binary against real PostgreSQL, real CAS storage,
real nginx (for the proxy path), real sandboxed `qemu-arm` + `dex2oat-nr` runtime, and a collectd
receiver, exercising the same environment-only configuration used in production.

## Test layout (Rust workspace)

```
crates/
  oatmeal-core/        # pure library: config schema, canonical manifest/cache key, ART profile parser,
                       # path rules, artifact manifest verify, collectd encoding, error types
  oatmeal/             # binary: axum API, sqlx Postgres, CAS, worker/sandbox, metrics, audit, CLI
tests/                 # integration tests (top-level; real processes/services)
  common/              # harness: launch binary with explicit env, temp CAS, test PG, fake collectd,
                       # wait_until/poll helpers, fixture loaders, HTTP client
  api_contract.rs
  blobs_streaming.rs
  compile_e2e.rs
  queue_leases_recovery.rs
  audit_logging.rs
  metrics_collectd.rs
  multi_instance_scale.rs
  config_startup.rs
  security_sandbox.rs
  migrations_gc.rs
  nginx_proxy.rs      # optional/required proxy-path test
fixtures/
  golden/              # canonical manifests + cache keys + profile transformations (shared with TV client)
  profiles/            # valid/invalid ART profile fixtures (small synthetic + real baseline.prof)
  apks/                # tiny test APK fixture (and optionally a real app fixture via env path)
  collectd/            # packet/PUTVAL expectations
  runtime/             # fetched at test setup from pinned runtime IPK (not committed)
scripts/
  test-unit.sh
  test-integration.sh  # brings up PG/nginx/collectd (containers or local services) and runs cargo test --test
  fetch-test-runtime.sh
```

Unit tests live beside the pure modules (`cargo test -p oatmeal-core --lib`) and test no I/O/DB/
network/process. Integration tests use `#[tokio::test]` or spawn the compiled binary via
`env!("CARGO_BIN_EXE_oatmeal")` with a **full explicit env block** (no code defaults; test config
values like ephemeral ports/paths/timeouts are chosen by the harness and passed via env; tests also
assert missing/invalid env fails startup).

Recommended integration harness:

- **PostgreSQL**: real PostgreSQL 15+ per test run (`testcontainers` crate or a compose/CI service,
  or ephemeral `initdb` cluster); each test/suite gets a fresh database/schema or template; run
  migrations via the real migration path; never SQLite/mocks. Tests may restart/stop PG to test
  readiness/failure.
- **Binary/service**: run the real `oatmeal` binary (API-only, worker-only, or `all` roles) in
  child processes, listening on ephemeral loopback ports; HTTP client uses real requests through
  nginx for at least the proxy contract tests (nginx config generated from env/template, prefix
  `/aot/`).
- **CAS**: real filesystem CAS in temp dirs for most tests; optional S3-compatible MinIO container
  suite for the `s3` backend trait paths if configured in CI.
- **Worker compile**: real pinned runtime extracted by `scripts/fetch-test-runtime.sh` (from
  `OATMEAL_TEST_RUNTIME_IPK` env or cached download) + real `qemu-arm` + tiny APK fixture with a
  valid baseline profile. No fake compiler in the primary E2E tests; a tiny fixture keeps compile
  in seconds. Sandbox mode uses real namespace isolation (`bwrap`/`unshare`) in CI; a controlled
  `none` mode may be used only for fast/unitish integration cases and is explicitly not sufficient
  for sandbox acceptance.
- **collectd**: two layers — (a) a fake receiver capturing raw unixsock `PUTVAL` lines and/or
  decoding collectd network packets, used to assert exact metrics/counters; (b) one real collectd
  instance (container) with unixsock/network plugin and RRD/write_log or CSV output to prove real
  collectd accepts the metrics and types. Both run in CI where possible.
- **Time/robustness**: no fixed sleeps for synchronization; poll/`wait_until` with deadlines;
  configurable short test timeouts via env to test lease expiry/reaper/backoff quickly; each test
  has cleanup and leaves no processes/temp dirs/DBs behind.

## Unit test coverage (fast, `cargo test -p oatmeal-core --lib`)

- Config parser/validation (`Config::from_env`): all required env keys, unknown `OATMEAL_*` rejected,
  bad integers/ranges/enums/URLs/booleans/paths, secret redaction in formatted summary, token file
  parse/hash/constant-time compare semantics (with fixed vectors), mTLS/actor parsing.
- Canonical manifest validation + cache-key serialization: key stable across map ordering/JSON
  whitespace; known golden vectors; every field (runtime, ISA, appid/path, APK sha, dex CRCs,
  profile sha/format, filter, classloader context) changes the key; rejects unsafe appid/path.
- ART profile parser/rewriter: valid `pro\0 010\0` fixtures, bare dex→ATL `app.apk!classesN.dex`
  rewrite, CRC mismatch rejection, truncated/malformed/decompression bomb/too-large profiles,
  unchanged already-qualified names, no partial rewrite.
- Artifact bundle manifest parse/verify: schema, per-file sha/size, runtime fingerprint/prep_stamp,
  path traversal in tar entries, missing/extra files, signature verification (if enabled).
- Error mapping: domain errors → HTTP status + RFC 7807 problem JSON; no secret fields.
- Collectd encoding: unixsock `PUTVAL` line format/escaping/interval/timestamp; network protocol
  packet encoding (header, string/numbers parts, hostname/plugin/type/value) and metric name mapping;
  bounded queue drop behavior/drop counter (time-independent model).
- State machine pure rules: backoff computation, retry eligibility, cancellation precedence,
  lease expiry decision; log redaction helpers; byte/range parser/ETag.

## Integration test suites (primary gate)

| Suite | Scenarios (all with real dependencies unless noted) |
|---|---|
| **config_startup** | Missing/invalid env fails startup with nonzero + clear structured error; unknown `OATMEAL_*` rejected; every path/port/limit is taken from env (e.g., start on env-chosen port/temp CAS/runtimes dir, verify bound/listening and behavior); token file permission validation; secret values never in startup logs; `OATMEAL_ROLES=api` does not claim jobs, `worker` does not serve HTTP (or binds only configured), `all` does both. |
| **api_contract** | `/health/live` 200 even when dependencies down; `/health/ready` 503 on DB/CAS/runtime/migration failure and 200 when restored; `/capabilities` reflects env runtime catalog; auth missing/invalid/expired/rotated tokens (401/403 + audit); request ID generation/propagation/trusted proxy CIDR; RFC 7807 errors; unsupported runtime 409; invalid appid/path/profile/CRCs 422/400; rate limits and `Retry-After`. |
| **blobs_streaming** | Streaming upload of large blob (multi-MB; verify bounded memory/RSS if practical) succeeds with hash; wrong sha/size → 422 and no visible blob; size limit → 413 early during stream; `HEAD` 204/404; idempotent re-upload; concurrent uploads of same digest one storage object/no corruption; aborted client disconnect leaves staging cleaned (or GC reclaims); staging temp files not visible via GET; optional S3 backend suite. |
| **compile_e2e** | Real tiny APK + baseline profile → upload blobs → `POST /compile` → run worker with real qemu-arm `dex2oat-nr` → poll job succeeded → download artifact bundle → verify manifest/hashes/runtime fingerprint/file names → extract and inspect `.vdex`/`.dex` non-empty; repeat `POST` yields cached response with no new job/compile; changed profile or runtime yields new key; artifact is byte-identical on repeated download and correct `ETag`/304/Range response. |
| **queue_leases_recovery** | Concurrent duplicate `POST /compile` same key/Idempotency-Key returns one job, one compile; different key queues separately; worker killed (`SIGKILL`) mid-job → lease expires → reaper requeues → second attempt succeeds and audits `job.retry`; repeated failures reach max attempts → failed with error code and no artifact; cancel queued and running job (worker observes flag/SIGTERM) → canceled, no artifact; stale worker cannot overwrite new attempt's result; graceful SIGTERM worker finishes/releases lease and exits; API restart during job does not lose job; worker restart resumes from DB. |
| **audit_logging** | Every action in the audit table (auth failure, blob.put, compile submit/cache hit/join, job claim/start/succeed/fail/retry/cancel, artifact.get, admin/GC) produces matching rows with actor/request_id/resource/outcome/details; mutation+audit atomic (force audit insert failure via DB permission/constraint/trigger → request fails and state unchanged when `OATMEAL_AUDIT_REQUIRED=true`); app DB role cannot UPDATE/DELETE audit_log; JSON logs parse and correlate request_id/job_id across API and worker; secrets/tokens/APK bytes never appear in logs/audit; log sink/level env behavior. |
| **metrics_collectd** | With fake collectd unixsock receiver, execute requests/jobs/cache hit/failure/retry/download/GC and assert exact `PUTVAL` metric names/types/values/counters/gauges; with network mode assert decoded collectd packets; with real collectd container verify accepted metrics/RRDs; collectd stopped/unreachable → requests/jobs still succeed, send error/drop metrics increment, reconnect succeeds when collectd returns; queue capacity overflow drops bounded and counts; metrics disabled/none modes; bounded cardinality (no appid/jobid in names). |
| **multi_instance_scale** | Start 2 API processes + 2 worker processes (each concurrency 2) behind real nginx `/aot/`; submit many concurrent requests (unique + duplicate keys) and uploads; assert every job compiled once (unique result/attempts), all complete, audit/metrics counts consistent, DB pool healthy; stop one API/worker during load → graceful drain/recovery; queue depth limit causes 429/503 with Retry-After when workers paused and recovers; nginx path stripping/upload streaming/proxy headers/request id work; DB unavailable → readiness 503 and API errors cleanly, recover. |
| **security_sandbox** | Worker process runs as configured UID; inside sandbox `/proc`/network blocked (no sockets/network), runtime read-only, only job app.apk/profile/work writable; path traversal appid/zip entries rejected; malicious/oversized/corrupt APK/profile (zip bomb, truncated zlib, wrong CRC) rejected without running/sandbox error and no crash/leak; runaway compile killed at configured timeout/CPU/memory limit; temp dirs/leases cleaned; no shell interpolation (metacharacters in appid rejected); optional signed-manifest verification and tamper rejection. |
| **migrations_gc** | Apply migrations from empty DB twice (idempotent); schema version check/ready; upload/compile artifacts, drop references/expire retention with short env thresholds, run GC → unreferenced blobs/artifacts removed from DB and CAS, referenced blobs/artifacts kept; crash simulation between CAS publish and DB commit leaves orphan cleaned by GC; `deleting` tombstone retried after restart; staging orphan cleanup; audit partitions created ahead/old partitions retention/drop; backups/verify command reports missing/orphan mismatch. |
| **nginx_proxy** | Real nginx with generated config → `/aot/v1/capabilities`, large streaming PUT, compile POST, artifact GET; verify path prefix stripping, request id forwarding, client max body, proxy buffering off behavior, timeout behavior, no access leak. |

Every integration test also asserts no leaked temp dirs/processes and that collectd/log assertions
do not itself fail service behavior. Tests are independent (fresh DB/schema + temp CAS per suite or
test) and can run in parallel where resources allow; multi-instance tests coordinate ports/paths via
env.

## CI and workflow

- `scripts/test-unit.sh`: fast, no external services; run on every commit/PR.
- `scripts/test-integration.sh`: required in CI; brings up PostgreSQL, collectd, nginx (containers
  or local services via env), fetches/caches pinned ATL runtime via `scripts/fetch-test-runtime.sh`,
  builds the Rust binary, runs `cargo test --tests` with `RUST_LOG`/test env; uploads logs/metrics
  capture on failure; fails on flaky cleanup.
- `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`; sanitizers/fuzz optional later.
- Property/fuzz tests for ART profile parser and manifest/cache-key; load test (optional separate
  job, not PR gate) measuring streaming memory/throughput and queue behavior under concurrency.
- Fixtures: tiny APK + profiles + golden cache-key/profile vectors are committed; the full pinned
  runtime is fetched from its controlled artifact location by env (`OATMEAL_TEST_RUNTIME_IPK` or
  download URL/hash env) and cached; no large binaries in git. A TV-side Python client test runs the
  same golden vectors against its profile rewriter/cache-key implementation.

## Definition of done per implementation commit

1. Unit + integration tests added/updated; integration suite covering new failure modes passes
   against real Postgres/CAS/worker/collectd (no mocks for primary paths).
2. Logs/audit/metrics added for new actions and asserted by integration tests.
3. Config keys documented in `configuration.md` and validated; no hardcoded settings introduced.
4. Coherent commit(s) with no secrets/artifacts; observed metrics/SQL migration docs updated if
   schema changed.


## Current implementation test coverage

`crates/oatmeal/tests/integration.rs` starts the real `oatmeal` binary against a throwaway
PostgreSQL database per test (created via `OATMEAL_TEST_ADMIN_URL`) and covers:

- health live/ready, bearer auth failure, capabilities, manifest validation and error statuses;
- streaming blob upload (checksum mismatch, dedupe `204`, HEAD, size limits via config);
- profile CRC validation and full compile with lease claim/heartbeat/backoff, artifact bundle
  inspection (tar+zstd `manifest.json`, `.vdex` and `.dex` names), cache hit, Idempotency-Key;
- job ownership/admin access, artifact `ETag`/`If-None-Match`/`Range`, audit rows;
- API-only role, queue backpressure (`429` + `Retry-After`) and queued cancellation;
- both `OATMEAL_SANDBOX_MODE=bwrap` and `OATMEAL_SANDBOX_MODE=unshare` isolated compilation;
- GC/retention of expired unreferenced blobs, audit `gc.blob_delete` and monthly audit partitions;
- collectd unixsock `PUTVAL` and network UDP protocol emission through fake receivers.

Fixtures are supplied by `OATMEAL_TEST_RUNTIME_ROOT` (extracted armel ATL runtime),
`OATMEAL_TEST_QEMU_ARM`, and `OATMEAL_TEST_APK`; when unset, integration tests skip rather than
fail on machines without the runtime. `OATMEAL_TEST_ADMIN_URL` creates/drops per-test databases.

Additional implemented checks: attempt diagnostics (`GET /v1/jobs/{id}/attempts`, `job_attempts`
stdout/stderr/resource fields) and Ed25519 artifact signing (detached `manifest.sig`, pinned public
key verification, tamper rejection, cache-hit signature propagation, DB persistence).
