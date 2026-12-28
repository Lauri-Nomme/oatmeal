# Design: oatmeal — off-device AOT compile service

Status: design (2026-12-27). See also:

- [`data-model.md`](data-model.md) — PostgreSQL schema, queue/leases, crash consistency, garbage collection
- [`configuration.md`](configuration.md) — environment-only configuration catalog and systemd/nginx examples
- [`observability.md`](observability.md) — collectd metrics, structured logging, audit log, health checks
- [`testing.md`](testing.md) — unit and (primary) integration test architecture, scenarios, fixtures
- [`language-choice.md`](language-choice.md) — Rust daemon language decision and stack

Goal: let an ATL WebOS TV (or a host-side tool acting for it) submit an **ART profile / trace** for
an Android app; `oatmeal` runs the TV runtime's `dex2oat` in a sandbox on the service host and returns
precompiled ART artifacts (`.vdex` + `.dex`/oat) that the TV installs into its ART cache. The TV gets
`speed-profile` compiled code without burning its own CPU, p53 flash or thermal budget.

This is designed **for robustness and horizontal scale from day one** rather than as a single-process
SQLite hack:

- stateless API replicas behind nginx, separate worker pool, PostgreSQL as the single source of
  truth, content-addressed blob/artifact storage (filesystem or S3-compatible), explicit job leases,
  idempotency, backpressure, crash-safe publishing, audit logging and collectd metrics;
- all operational settings come from **environment variables** (validated at startup, fail-fast, no
  hardcoded ports/paths/limits/tokens/timeouts);
- integration tests are the primary correctness gate; unit tests cover pure logic.

Because the exercise is deliberately scaled up, Postgres is assumed to be available for all service
state. There is no SQLite path and no in-process-only queue.

## 1. What is actually compiled and keyed

ART AOT artifacts are **not portable across runtime/compiler changes**. An artifact is valid only for
the exact combination of:

| Input | Source on TV | Why it matters |
|---|---|---|
| Runtime image | `rt/atl/IMAGE` (`runtime32 2026-12-26T17:39:21Z`) | Manager's `.atl-prep` stamp and `run.sh` reject caches from another runtime. |
| Boot image + boot classpath | hashes of `lib/java/dex/art/oat/arm/boot.art` and `boot.oat`; runtime jars (`api-impl.jar`, `ghax.jar`, `gstub.jar`) | `dex2oat` verifies boot image / boot classpath. |
| Compiler | hash of `bin/dex2oat-nr` / `bin/.elf/dex2oat` and `libart-compiler.so` | Different ART compiler produces incompatible/incorrect oat. |
| ISA + features | `--instruction-set=arm`, `--instruction-set-features=-div,-atomic_ldrd_strd,-armv8a`, `--host` | Same contract as `DEX2OAT_ARGS` in the ATL manager. |
| App dex location + content | logical path `/media/developer/apps/usr/palm/applications/<appid>/app.apk`, sha256 of `app.apk`, each `classes*.dex` CRC32 | ART cache name is `path.lstrip('/').replace('/', '@') + '@classes.<ext>'`; dex path and checksum are embedded/checked. |
| Profile | sha256 + format of `.prof` | Selects hot methods; must match dex names and CRCs. |
| Compile options | `--compiler-filter=speed-profile`, class loader context `PCL[ghax.jar];PCL[api-impl.jar]`, no debug info | Part of the `dex2oat-nr` contract. |

All of these are canonicalized into a **content key**:

```
key = sha256(canonical_json({
  schema: "atl-aot/1",
  runtime: {image, boot_art_sha256, boot_oat_sha256, runtime_jars_sha256, dex2oat_sha256},
  isa: {instruction_set: "arm", features: "-div,-atomic_ldrd_strd,-armv8a"},
  app: {appid, dex_path, apk_sha256, dex_crc32: [...], native_libs: [...]?},
  profile: {sha256, format: "art-profile-010"},
  compiler: {filter: "speed-profile", class_loader_context, debug_info: false}
}))
```

The server never trusts a client-supplied cache key or output filename; it recomputes both. A runtime
change on the TV yields a new key; old entries remain cached until GC.

## 2. Profiles / traces: what the client submits

The compile input that matters is the **ART profile** (`*.prof`, `pro\0 010\0` binary format), not a
raw CPU trace; `dex2oat --profile-file=` consumes it directly. APK baseline profiles
(`assets/dexopt/baseline.prof`) are the same family and already supported by the manager
(`_baseline_profile` / `_profile_for_app`).

- For ATL's `app.apk`, bare dex names (`classes.dex`, `classes2.dex`) must be rewritten to
  `app.apk`, `app.apk!classes2.dex`; the manager's `_profile_for_app` logic and CRC32 check are the
  reference. The service either accepts `kind: "baseline"` and rewrites centrally or accepts an
  already-translated `kind: "profile"` and validates it.
- **Capturing a real runtime profile on the TV** (phase 2): `libart.so` includes ART's
  `ProfileSaver` and runtime options `-Xprofile:<path>` / `-Xjitprofile` are present in the binary.
  The clean route is a small ATL/manager change to pass a profile output path and flush on clean
  exit, then upload that `.prof`. Until validated, phase 1 compiles the APK's bundled baseline
  profile or an externally supplied `.prof`. Raw perfetto/simpleperf traces can be archived but are
  not directly consumed by `dex2oat`; converting sampled Java frames into an ART profile is a
  separate offline tool.
- **Standards:** there is no open standard HTTP protocol for off-device ART AOT delivery. Google
  Play Cloud Profiles is the analogous production system but proprietary. ART `.prof` +
  `dex2oat --profile-file` is the standard compiler interface. The transport uses content-addressed
  storage ideas from Bazel REAPI CAS/ActionCache/ccache HTTP storage (SHA-256 keys, immutable blobs,
  ETag) without requiring gRPC on the TV; a REAPI adapter can be added later.

## 3. Architecture for robustness and scale

The design is a small set of cooperating roles, each horizontally scalable and each configurable by
environment. Nothing in the API process keeps job/blob/artifact state in memory or on local disk
(except transient request buffers).

```
                         nginx (TLS, /aot/)
                                  │  /aot/
                                  ▼
                  ┌───────────────────────────────┐
                  │ oatmeal API replicas (N)      │  stateless HTTP
                  │ auth, validation, blob/compile│  no job state in RAM
                  └───────┬───────────────┬───────┘
                          │ SQL           │ CAS I/O
                          ▼               ▼
             ┌─────────────────────┐   ┌─────────────────────────────┐
             │ PostgreSQL          │   │ Content-addressed storage   │
             │ runtimes, blobs,    │   │ filesystem (shared/PV) or  │
             │ jobs/leases,        │   │ S3-compatible object store  │
             │ artifacts, audit    │   └──────────────┬──────────────┘
             └─────────┬───────────┘                  │
                       │ SELECT … FOR UPDATE SKIP LOCKED + LISTEN/NOTIFY
                       ▼
             ┌─────────────────────┐
             │ oatmeal workers (M) │  lease job, sandboxed qemu-arm dex2oat, publish artifact
             └─────────────────────┘
                       │
                       ▼
             collectd (unixsock or network binary protocol)  ◄── metrics from API + workers
```

- **API (`OATMEAL_ROLES` includes `api`)**: stateless; authenticates tokens, validates manifests,
  streams blobs, enqueues compile jobs/deduplicates, serves job status and immutable artifacts,
  emits audit records and metrics. Multiple replicas can sit behind nginx without sticky sessions.
- **Workers (`OATMEAL_ROLES` includes `worker`, or `all` for the single-host development setup)**:
  claim jobs from PostgreSQL with leases (`FOR UPDATE SKIP LOCKED`), run the pinned runtime's
  `dex2oat` inside a sandbox with the job APK bound at the exact logical TV path, heartbeat the
  lease, publish artifacts atomically and mark the job done/failed. Workers are interchangeable and
  can run on other hosts sharing Postgres + CAS, as long as the pinned runtime and `qemu-arm` are
  installed.
- **PostgreSQL**: authoritative store for runtime catalog, blob/artifact metadata, job queue and
  leases, idempotency keys and append-only audit log. See [`data-model.md`](data-model.md).
- **CAS**: immutable blobs and artifacts keyed by SHA-256. Backend is configured by env
  (`filesystem` on a shared volume initially, `s3` for multi-host scale). Database rows never point
  at missing storage (publish storage first, then DB row; GC cleans orphans) — see data-model.
- **nginx**: TLS termination, request buffering disabled for streamed uploads/downloads, optional
  per-token rate limit, path prefix `/aot/`.
- **collectd**: observability backend. The service pushes bounded-cardinality metrics over collectd's
  unixsock `PUTVAL` interface (recommended same-host) or its network binary protocol (UDP/TCP, for
  multi-host), configured by env; collectd outages never fail requests. See
  [`observability.md`](observability.md).
- **Logs/audit**: structured JSON logs to stdout/journald with request/job correlation; append-only
  PostgreSQL audit records for every mutation and artifact access, with insert-only DB privileges
  for the service role and retention configured by env.

### Robustness properties

- **Idempotency/dedupe:** `POST /compile` accepts `Idempotency-Key` (per actor) and also dedupes on
  cache key; concurrent submissions for the same key return the same active job/artifact.
- **Leases, heartbeats, retries:** workers hold time-limited leases; heartbeats extend them. A
  crashed worker's lease expires, a reaper requeues the job with backoff up to `max_attempts`, then
  marks it failed. Client cancellation sets a flag; workers check it during heartbeat and receive
  SIGTERM if local.
- **Backpressure:** queue depth limit from env returns `429`/`503` with `Retry-After`; nginx and
  service limits cap request/header/upload sizes.
- **Crash consistency:** uploads and compile outputs are staged then published; storage is written
  before DB rows; GC tombstone states recover interrupted deletes; all transitions are explicit SQL
  transactions. See data-model.
- **Graceful shutdown:** API stops accepting new requests, drains in-flight requests and flushes
  audit/metrics; workers stop claiming, finish or release current leases cleanly within env grace
  period.
- **Config:** environment variables only; startup validates all required settings and fails with a
  list of missing/invalid keys. No hardcoded host/port/path/token/timeout/limit values in service
  code; see [`configuration.md`](configuration.md).
- **Security:** bearer tokens with per-device actors (hashed token file via env), TLS through nginx,
  strict `appid`/manifest validation, no client-supplied paths/flags, sandboxed/limited worker
  processes, bounded blobs/profiles, audit of auth failures and mutations, no secrets in logs.

### Scale path

1. **Single host (today)**: nginx + one API + one worker (`OATMEAL_ROLES=all` or two systemd units)
   + PostgreSQL + filesystem CAS under `/var/lib/oatmeal` + local collectd. All roles are already
   separate logically; scaling later does not change data model or protocol.
2. **Multi-process on one host**: multiple API workers/replicas behind nginx, separate worker pool
   sized by `OATMEAL_WORKER_CONCURRENCY`, PostgreSQL `SKIP LOCKED` queue.
3. **Multiple hosts**: API replicas stateless behind nginx/LB; workers on hosts with pinned runtime
   versions and `qemu-arm` installed (or runtime mounted); PostgreSQL shared; CAS switched to
   S3-compatible object storage (same SHA-256 key layout); collectd network transport to central
   collectd. Audit/logs centralizable via journald/Postgres.
4. **Capacity controls**: bounded Postgres pool, queue maximum, worker count, compile timeouts,
   GC quotas, audit partition retention; metrics expose queue/running/oldest-age/pool/CAS usage so
   autoscaling/alerts can be added without code changes.

## 4. API over HTTPS under `/aot/v1/`

Auth: `Authorization: Bearer <token>`; token file configured by env maps hashed tokens to actor
identities (e.g., `tv-livingroom`), multiple active tokens for rotation. All responses include
`X-Request-Id` (client may supply one; validated) and errors are `application/problem+json`.

### `GET /aot/v1/capabilities`

Returns supported runtime fingerprints (synced from `OATMEAL_RUNTIMES_DIR` and
`OATMEAL_RUNTIME_STORE_DIR`, discovered periodically and after admin installs), allowed ISA/filter
values, limits and supported features. Includes `prep_stamp` per runtime (the exact string the TV
writes to `run/home/.cache/art/arm/.atl-prep`: `IMAGE` + boot.art/boot.oat sizes). Multiple
runtimes can be active concurrently; cache keys and artifacts are scoped by runtime fingerprint.

### Blobs

- `PUT /aot/v1/blobs/{sha256}` — streaming upload, idempotent, SHA-256 verified; returns `201` or
  `204` if already committed; `Content-Length` required or chunked with configured hard limit;
  `400` malformed digest, `413` too large, `422` checksum/size mismatch.
- `HEAD /aot/v1/blobs/{sha256}` — `204`/`404` so clients skip re-uploading the APK.
- Optional `GET /aot/v1/blobs/{sha256}` (restricted to admin/read scope if configured) for
  diagnostics.
- Uploads are written to staging and committed atomically; aborted uploads leave no visible blob.

### `POST /aot/v1/compile`

Header `Idempotency-Key` optional. JSON manifest references blob digests (no embedded bytes), e.g.:

```json
{
  "schema": "atl-aot/1",
  "runtime": {"image": "runtime32 2026-12-26T17:39:21Z", "fingerprint": "sha256:..."},
  "app": {
    "appid": "io.github.sarahahzub.webosatl.app.comfutoplatformplayer",
    "dex_path": "/media/developer/apps/usr/palm/applications/io.github.sarahahzub.webosatl.app.comfutoplatformplayer/app.apk",
    "apk_sha256": "sha256:...",
    "dex_crc32": [{"entry": "classes.dex", "crc32": 123}, {"entry": "classes2.dex", "crc32": 456}]
  },
  "profile": {"sha256": "sha256:...", "format": "art-profile-010", "kind": "baseline"},
  "compiler": {"filter": "speed-profile"}
}
```

Server validates schema, runtime fingerprint, appid/path (server reconstructs logical `dex_path`
from `appid`; rejects mismatch), blob existence/hash, dex CRCs and profile structure against the
APK before enqueueing. Responses:

- `200` cache hit: `{"status":"cached","key":"...","artifact":"/aot/v1/artifacts/...","artifact_sha256":"sha256:...","size":123,"files":[...]}`
- `202` queued/running: `{"status":"queued","key":"...","job":"<uuid>","poll":"/aot/v1/jobs/<uuid>","estimated_seconds":...}`
  (or same job id for duplicate requests). `Prefer: wait=<s>` optional bounded long-poll.
- `409` unsupported runtime fingerprint (with supported list), `422` invalid profile/dex CRC,
  `429` queue/rate limit with `Retry-After`.

### Jobs

`GET /aot/v1/jobs/{uuid}` — JSON state (`queued|leased|running|succeeded|failed|canceled`), key,
attempt, progress, timestamps, error/problem+json on done; `DELETE` requests cancel (sets
`cancel_requested`, worker terminates when observed; already-finished jobs return conflict/current
state). Only the submitting actor (or an admin token) may cancel/read; artifacts are readable by
authenticated actors with access to the app/runtime (initial policy: all valid tokens, audit logged).

### Artifacts

`GET /aot/v1/artifacts/{key}` — immutable zstd tar bundle with `ETag`/`If-None-Match` (304),
`Accept-Ranges`/`Range`, `Content-Length`, `Cache-Control` from env. Contents:

```
manifest.json
<dex_location_without_leading_slash_@_replaced>@classes.vdex
<dex_location_without_leading_slash_@_replaced>@classes.dex
```

`manifest.json` contains schema, cache key, runtime fingerprint + `prep_stamp`, appid/dex_path/APK
sha, profile sha/format, compiler filter/dex2oat hash, per-file sha256/size, `created_at`.

### Admin runtime install

`POST /aot/v1/admin/runtimes/ipk` (admin actor only) — upload a WebOS-ATL IPK as the raw request
body (`Content-Type: application/octet-stream`) to install its runtime without redeploying or
editing a ConfigMap. The upload is streamed to `OATMEAL_RUNTIME_STORE_DIR/staging` with limit
`OATMEAL_RUNTIME_IPK_MAX_BYTES`; the endpoint validates the Debian ar/IPK structure and package id,
extracts only `usr/palm/applications/io.github.sarahahzub.webosatl/rt/` with path/symlink/size
checks (limit `OATMEAL_RUNTIME_UNPACKED_MAX_BYTES`), converts `rt/atl/sys/lib/ld-linux.so.3` into the
qemu-arm loader wrapper expected by the worker, computes the runtime fingerprint, atomically writes
the payload and spec under `OATMEAL_RUNTIME_STORE_DIR`, and immediately refreshes the runtime
catalog. Response `201` with `{"status":"added","runtime":{fingerprint,image,prep_stamp,...}}`, or
`200` `{"status":"already_supported",...}` if that fingerprint is already active. Errors: `413`
too large, `422 invalid_runtime_ipk`, `403` non-admin, `429` upload concurrency. Audited as
`runtime.install`.

Example:

```sh
curl -sS -X POST https://host/aot/v1/admin/runtimes/ipk \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @io.github.sarahahzub.webosatl_0.2.261_arm.ipk
```

### Health/readiness and metadata

- `GET /` — public landing page with the pixel-art oatmeal logo and service version.
- `GET /assets/logo.png` / `GET /assets/logo.svg` — public logo assets (embedded in the API binary).
- `GET /health/live` — process/event loop alive; no DB dependency; `200`.
- `GET /health/ready` — checks DB (`SELECT 1` within timeout), migration version, CAS
  read/write probe, runtime catalog non-empty/loaded, metrics sink state (does not fail if collectd
  is down; reports degraded); `200` or `503` with JSON checks; no secrets.
- Optional `GET /aot/v1/audit` / admin endpoints only if configured with an admin token (initial
  design keeps audit in PostgreSQL and emits structured logs; no public admin API by default).

All API actions emit structured logs and audit records with actor/request id/outcome; see
[`observability.md`](observability.md).

## 5. Nginx reverse proxy

```nginx
location /aot/ {
    client_max_body_size 300m;        # env/nginx config, matched to service limits
    proxy_request_buffering off;      # stream uploads to daemon (no temp disk double-copy)
    proxy_buffering off;              # stream artifact downloads
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    proxy_pass http://127.0.0.1:8795/;  # trailing slash strips /aot/; port comes from deployment env/template
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Request-Id $request_id;
    # optional: limit_req / auth_request; daemon also enforces bearer auth + limits
}
```

Nginx values (port, body size, timeouts) are deployment configuration from env/templates, not
hardcoded service defaults. The daemon binds loopback/configured address only; TLS terminates at
nginx.

## 6. Worker sandbox and compile contract

Workers are configured entirely by env (runtime catalog dir, qemu binary, sandbox mode, work dir,
limits, timeouts; see configuration doc). For each claimed job:

1. Recompute/verify cache key and manifest; load runtime definition from the `runtimes` table
   (pinned fingerprint, compiler hashes, logical paths).
2. Create a fresh per-job work dir with cleanup on exit; create a mount/network namespace (`bwrap`
   or `unshare`, configured by env; tests can use a controlled sandbox mode but integration suite
   also tests real namespace isolation) with:
   - read-only runtime mounted at the configured logical root (`OATMEAL_RUNTIME_LOGICAL_ROOT`, the
     path recorded in the boot image, e.g. `/tmp/atlnr/atl` on TV),
   - APK bound at the exact logical dex path under
     `OATMEAL_APP_LOGICAL_ROOT/<appid>/app.apk` (server rejects unsafe appids),
   - validated profile + scratch dir writable, no network, unprivileged worker UID,
   - CPU/memory/disk/time rlimits from env.
3. Run the runtime's `dex2oat-nr` exactly like the ATL manager (`--dex-file=<logical app.apk>`,
   `--oat-file=<work>/<encoded>@classes.dex`, `--profile-file=<work>/profile.prof`,
   `--instruction-set=arm`, `--instruction-set-features=-div,-atomic_ldrd_strd,-armv8a`, `--host`,
   `--boot-image=<runtime>/lib/art/../java/dex/art/oat/boot.art`, plus the manager's boot
   classpath/class-loader context). No shell interpolation of client strings.
4. Verify both outputs exist/nonempty; build `manifest.json`; tar+zstd bundle; publish to CAS then
   insert artifact + mark job succeeded transactionally; update metrics/audit; delete work dir.
5. On failure/timeouts/cancel: record sanitized error code/message, increment attempt; requeue
   with backoff if attempts remain and not canceled; otherwise mark failed; ensure are no partial
   artifacts/rows visible. Lease heartbeat loop updates `heartbeat_at`/`lease_expires_at`; worker
   exits promptly on SIGTERM/cancel.

Security: APK/profile are untrusted parsers; run dex2oat in a networkless unprivileged sandbox with
caps; validate zip/profile limits before enqueue; reject path traversal/duplicate zip entries/zip
bombs; never pass client-specified compiler flags/paths; per-actor rate limits; audit auth failures.
Optional artifact-manifest Ed25519 signature (daemon key configured by env) for TV verification in
addition to TLS + SHA-256.

## 7. TV client flow (ATL manager integration)

TV-side client (Python, using the manager's bundled Python 3.13, or wired into `nrmgr.py` as an
"Optimize from server" action; the daemon is Rust):

1. Read local runtime fingerprint (`rt/atl/IMAGE`, boot.art/oat hashes, runtime jars/dex2oat hash,
   manager's `prep_stamp()`), appid, APK sha256, `classes*.dex` CRC32s; refuse while app runs or
   free storage is below env-configurable threshold.
2. Select profile: APK `assets/dexopt/baseline.prof` transformed like `_baseline_profile(..., True)`,
   or a captured `.prof`; compute sha256.
3. `GET /capabilities`; if runtime unsupported/network unavailable/token absent, fall back to
   existing local manager `Startup: Optimize` or verify-only behavior.
4. Compute cache key locally with the shared canonicalization module/golden vectors; `GET
   /artifacts/<key>`; on 404 upload missing blobs (`HEAD` then streaming `PUT`), `POST /compile`
   with `Idempotency-Key`, poll/await job (bounded timeout/backoff).
5. Download bundle to staging dir; verify manifest schema/runtime fingerprint/prep_stamp/app APK
   sha/profile sha/per-file sha/size; extract exact `_art_name(app.apk, "vdex"/"dex")` names with
   mode 0644; keep existing cache as rollback.
6. Atomic install like `nrmgr.set_startup`: replace inodes (`os.replace`, never truncate mapped
   files), write `.atl-prep` with runtime `prep_stamp`, symlink/keep shared runtime jars as
   manager does. On failure/ART rejection delete/restore old cache and let local ART compile/verify.
7. Record result in app run state/report (key, profile digest, fetched_at, server), optionally
   clear/age uploaded profile; emit client-side logs for audit/report. Phase 2 adds opt-in runtime
   profile capture via ART `ProfileSaver` options verified on this build.

## 8. Standards / prior art

- ART profile format v010 / APK baseline profiles; `dex2oat --profile-file/--compiler-filter`.
- Google Play Cloud Profiles (proprietary analogue).
- Bazel REAPI CAS/ActionCache, ccache HTTP remote storage (content-addressed transport).
- HTTP semantics (ETag, Range, `Retry-After`, RFC 7807 problem+json, `Idempotency-Key` header),
  SHA-256 digests, zstd tar bundles, collectd unixsock/network protocol.

## 9. Implementation roadmap (test-first / coherent commits)

Detailed test strategy is in [`testing.md`](testing.md); integration tests are the primary gate.
Suggested coherent commit sequence for the implementation:

1. Repo scaffolding, env config schema + validation, structured JSON logging, health/live;
   unit config tests.
2. PostgreSQL schema + migrations + DB pool/readiness; unit/integration migration tests.
3. CAS abstraction (filesystem first), blob upload/head API, auth tokens, audit log skeleton;
   integration tests for streaming/headers/hashes/limits/audit.
4. Job queue (PostgreSQL leases/reaper/LISTEN/NOTIFY), manifest validation, ART profile
   normalization, cache-key library; integration tests for queue/leases/idempotency.
5. Sandboxed worker + qemu-arm/dex2oat pipeline, artifact bundle publish/download; full
   end-to-end integration test with real runtime/APK fixture.
6. collectd metrics emitter + instrumentation; observability integration tests (fake collectd
   unixsock/network, outage behavior).
7. Multi-instance robustness tests (2 API + 2 workers behind nginx, crash/restart/cancel/retry,
   backpressure), GC/retention jobs, signed manifests if enabled.
8. TV client CLI/manager integration, phase 1 baseline compile; phase 2 runtime profile capture;
   TV verification and measurements.

## 10. Risks / open questions

- ART cache compatibility (`.vdex` + `.dex` name, `.atl-prep`, dex checksum/oat version):
  integration tests verify artifact generation; final acceptance needs a real TV test. Server must
  be pinned to exact runtime and TV must verify before install + fall back cleanly.
- Profile capture may need a small ATL/ART/manager patch if `-Xprofile` semantics differ; phase 1
  does not depend on it.
- APK upload size/privacy/security; sandboxing dex2oat and resource limits are mandatory.
- Service-host reachability/TLS/token provisioning from TV; no anonymous compile endpoint.
- Postgres/CAS operational requirements (backups, credentials, disk quotas) must be configured via
  env; service fails fast if they are absent/invalid.
- Language choice: the daemon is implemented in Rust (see [`language-choice.md`](language-choice.md));
  the TV-side client remains Python, synchronized by protocol/profile/cache-key golden vectors.
