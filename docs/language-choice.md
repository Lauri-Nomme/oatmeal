# Language decision: Rust for the oatmeal daemon

Status: decided (2026-12-27). The service daemon (API + worker orchestrator) is implemented in
**Rust**. The TV-side ATL manager/client remains Python (it uses the manager's bundled Python 3.13
and talks HTTP to the daemon); protocol/cache-key/profile golden test vectors keep both sides
compatible.

## Why Rust for this design

The service is deliberately designed for robustness and horizontal scale from day one:
stateless API replicas behind nginx, PostgreSQL job queue/leases, streaming 256 MB blob uploads,
untrusted APK/profile parsing, sandboxed child compilation, audit/metrics, and integration-heavy
testing. That profile fits Rust well:

- **Memory safety under untrusted input**: HTTP headers/JSON manifests, compressed ART profile
  parsing, zip/SHA/zstd/tar handling are memory-safe without depending on GC; the remaining C++
  parser (`dex2oat`) runs in a separate sandboxed process.
- **Strong types for the contracts that must match the TV**: manifest schema, canonical cache key,
  job state machine, blob/artifact identifiers, metric names, config schema, RFC 7807 errors.
  Type-safe state transitions reduce the risk of illegal SQL/queue states.
- **Predictable streaming/memory behavior**: `axum`/`hyper` + `tokio` streams request/response
  bodies with bounded buffers; no risk of accidentally loading the 141 MB APK into RAM.
- **Concurrency and reliability**: `tokio` handles many concurrent uploads/polls/worker loops;
  `sqlx` async PostgreSQL pool + LISTEN/NOTIFY; `tokio::process` supervises sandboxed `dex2oat`
  with timeouts, signals and heartbeats; graceful shutdown is explicit.
- **Deployment**: a single static (musl or glibc-matched) binary for systemd/containers, no Python
  venv/runtime drift on the host, predictable startup/shutdown.
- **Observability ecosystem**: `tracing` + `tracing-subscriber` JSON logs with span fields
  (`request_id`, `job_id`, `actor`); `metrics` facade/custom recorder exported to collectd;
  structured error types.
- **This is an explicit learning exercise** in robust/scale systems design; Rust's compiler
  catches many protocol/lifecycle mistakes while the architecture is still small.

## Why not Python for the daemon now

Python would have been the faster MVP (and remains useful for the TV client/manager and quick
prototypes), but the chosen requirements shift the balance toward Rust:

- A public-ish, long-lived, multi-instance service parsing untrusted files benefits from memory
  safety and stronger types.
- Streaming large uploads/downloads and concurrent workers are more naturally expressed in
  `axum`/`tokio` with backpressure.
- The early Python advantage of sharing profile-rewrite/cache-key code with the TV client is
  reduced by writing the wire format and golden vectors down explicitly; those vectors are tested
  on both sides.
- Dependency/ops simplicity: one daemon binary rather than a pinned Python venv + C extension
  versions.

The ART/compiler behavior still dominates compile latency, so Rust is not chosen for raw CPU
speed; it is chosen for correctness, predictability, and maintainability at scale.

## Reference Rust stack (all choices justified in design docs)

| Concern | Choice |
|---|---|
| Async runtime | `tokio` |
| HTTP server / middleware | `axum` (or `hyper` directly), `tower` middleware for request IDs, auth, body limits, tracing |
| PostgreSQL | `sqlx` (async pool, runtime-checked queries or checked offline metadata, `sqlx::migrate!`); `PgListener` for LISTEN/NOTIFY |
| Config | custom `Config::from_env()` with `serde` validation; strict required allowlist, unknown `OATMEAL_*` rejected, **no code defaults for operational settings** |
| Logging | `tracing` + `tracing-subscriber` JSON formatter to stdout/file; request/job spans |
| Metrics | `metrics` facade + custom collectd exporter (unixsock `PUTVAL` / collectd network protocol; bounded queue, no request-path blocking) |
| Crypto/hashes | `sha2`, `hex`, constant-time comparison (`subtle`) for token hashes; optional `ed25519-dalek` for artifact manifest signatures |
| Compression/archive | `zstd`, `tar` (streaming) |
| IDs | `uuid` v7 feature (time-ordered UUIDs for jobs/requests) |
| JSON | `serde`, `serde_json` (canonical cache-key serialization via explicit `CanonicalManifest` serializer, not map iteration order) |
| Filesystem/CAS | `tokio::fs` + atomic rename/publish; S3 via `aws-sdk-s3` (or `object_store` crate) behind a `Cas` trait |
| Sandbox/worker | `tokio::process::Command` invoking `bwrap`/`unshare`; `nix`/`rustix` for rlimits/signals; no shell interpolation |
| Testing | built-in `#[test]` / `#[tokio::test]`; integration tests under `tests/` spawning the real binary against real PostgreSQL/sandbox/collectd fixtures (see [`testing.md`](testing.md)) |

## Tradeoffs / guardrails

- **Compile-time / iteration cost**: use a modular workspace (`oatmeal-core` for config/protocol/
  cache-key/profile logic, `oatmeal` binary for API/worker) so unit tests stay fast; integration
  tests carry the real confidence.
- **No shared Rust/Python code with the TV client**: define the manifest/cache-key/profile/protocol
  spec and commit golden test vectors (`tests/fixtures/golden/`) consumed by both the Rust daemon
  tests and the Python TV client tests. The TV client must not guess canonicalization.
- **`sqlx` compile-time macros** require a database or `.sqlx` offline cache; either commit the
  offline query metadata after migration changes, or use runtime `sqlx::query` for queries whose
  SQL is verified by integration tests against real PostgreSQL.
- **Async pitfalls**: never block Tokio worker threads with synchronous hashing/compression/epoll
  work; use `spawn_blocking` or async streaming APIs; enforce bounded channels/buffers.
- **TV runtime compatibility remains the hard part**: Rust makes the service robust, not the ART
  quirks; integration tests with the real `qemu-arm` + `dex2oat-nr` runtime are mandatory.
