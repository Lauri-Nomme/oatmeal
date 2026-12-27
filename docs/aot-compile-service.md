# Design: ATL off-device AOT compile service

Status: design / not implemented (2026-12-27).

Goal: let an ATL WebOS TV (or a host-side tool acting for it) submit a **profile / trace** for an
Android app, have a daemon on the service host run the TV runtime's `dex2oat` accelerated on the host, and
receive the resulting ART artifacts (`.vdex` + `.odex`/oat) that the TV installs into its ART cache.
The TV then starts with `speed-profile` compiled code without spending its own CPU / p53 I/O or
fighting its memory and thermal limits.

This fits what ATL WebOS already does locally: `manager/build/manager/nrmgr.py` has
`_dex2oat()` / `prepare_app()` / `set_startup(app, "speed")` that run `dex2oat-nr --compiler-filter=
speed-profile` with the app's baseline profile and atomically swap the two ART cache files. The
service moves exactly that compile step to `the service host`, while the TV remains the owner of the cache
and the fallback.

## 1. What is actually compiled and keyed

ART AOT artifacts are **not portable across runtime/compiler changes**. An artifact is valid only for
the exact combination of:

| Input | Source on TV | Why it matters |
|---|---|---|
| Runtime image | `rt/atl/IMAGE` (`runtime32 2026-12-26T17:39:21Z`) | Manager's `.atl-prep` stamp and `run.sh` reject caches from another runtime. |
| Boot image + boot classpath | sizes/hashes of `lib/java/dex/art/oat/arm/boot.art` and `boot.oat`; `RT_JARS` (`api-impl.jar`, `ghax.jar`, `gstub.jar`) | `dex2oat` verifies boot image / boot classpath. |
| Compiler | hash of `bin/dex2oat-nr` / `bin/.elf/dex2oat` and `libart-compiler.so` | Different ART compiler produces incompatible/incorrect oat. |
| ISA + features | `--instruction-set=arm`, `--instruction-set-features=-div,-atomic_ldrd_strd,-armv8a`, `--host` | `DEX2OAT_ARGS` in `nrmgr.py`. |
| App dex location + content | logical path `/media/developer/apps/usr/palm/applications/<appid>/app.apk`, sha256 of `app.apk`, each `classes*.dex` CRC32 | The ART cache filename is `path.lstrip('/').replace('/', '@') + '@classes.<ext>'`; the dex path is recorded in the oat and checked against the dex checksum. |
| Profile | sha256 + format of the `.prof` file | Determines which methods get compiled; profile is matched to dex files/CRCs. |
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

The server never trusts a client-supplied cache key or filename; it recomputes the key and derives
output names from `appid`. A runtime change on the TV simply yields a new key (and the old entries
stay cached until GC).

## 2. Profiles / traces: what the client submits

The compile input that matters is the **ART profile file**, not a raw CPU trace:

- ART profile format is the Android standard binary `pro\0 010\0` format (zlib-compressed dex records
  with classes/method hotness). `dex2oat --profile-file=` consumes it directly. APK baseline profiles
  (`assets/dexopt/baseline.prof`, AGP 7+) are the same family and already supported by the manager
  (`_baseline_profile` / `_profile_for_app`).
- For ATL's `app.apk`, bare dex names (`classes.dex`, `classes2.dex`) must be rewritten to
  `app.apk`, `app.apk!classes2.dex` (the manager's `_profile_for_app` already does this and checks
  each dex CRC32). The service should accept either `kind: "baseline"` and rewrite centrally, or an
  already-translated `kind: "profile"` and validate the dex names/CRCs against the APK.
- **Capturing a real runtime profile on the TV** (phase 2): the TV's `libart.so` includes ART's
  `ProfileSaver` and runtime options `-Xprofile:<path>` / `-Xjitprofile` are present in the strings;
  the clean route is a small ATL/manager change to pass a profile output path and flush on clean exit,
  then upload that `.prof` (normalized the same way). Until that is validated, phase 1 can already
  compile the APK's bundled baseline profile or a `.prof` supplied from another device/emulator.
  A raw perfetto/simpleperf trace is not directly usable by `dex2oat`; converting sampled Java
  frames into an ART profile is a separate offline tool, so keep the wire format as ART `.prof` and
  optionally archive raw traces separately for analysis.

**Standard protocols:** there is no open standard HTTP protocol for off-device ART AOT delivery.
Google Play's "Cloud Profiles" is the analogous production system but proprietary and unavailable to
ATL TV apps. ART's `.prof` format and `dex2oat --profile-file` are the standard compiler interface.
For artifact transport, the closest standard patterns are content-addressed CAS (Bazel Remote
Execution API `ContentAddressableStorage` / `ActionCache`) or ccache's HTTP remote storage. The API
below deliberately uses the same principles (SHA-256 content keys, `ETag`, immutable blobs) without
requiring gRPC/REAPI tooling on a TV; a REAPI-compatible front-end can be added later if desired.

## 3. API (HTTP + JSON, versioned under `/aot/v1/`)

Suggested daemon listener: `127.0.0.1:8795`; nginx exposes `https://the service host/aot/` and strips the
prefix. Auth: per-device bearer token in `Authorization: Bearer <token>` (or `X-ATL-Token`); TLS only.
JSON bodies are small; blobs/artifacts are streamed binary.

### `GET /aot/v1/capabilities`

Returns supported runtime fingerprints, allowed ISA/compiler filters, limits and auth status:

```json
{
  "schema": "atl-aot/1",
  "runtimes": [{
    "image": "runtime32 2026-12-26T17:39:21Z",
    "fingerprint": "sha256:...",
    "abi": "armeabi-v7a",
    "instruction_set": "arm",
    "features": "-div,-atomic_ldrd_strd,-armv8a",
    "filters": ["verify", "speed-profile"],
    "prep_stamp": "runtime32 2026-12-26T17:39:21Z 19922944 9814484"
  }],
  "limits": {"apk_bytes": 268435456, "profile_bytes": 16777216, "max_queue": 8}
}
```

`prep_stamp` is exactly what the TV writes to `run/home/.cache/art/arm/.atl-prep` (runtime `IMAGE` +
boot.art/boot.oat sizes). The TV should reject a bundle whose runtime fingerprint/stamp does not
match its local `/tmp/atlnr/atl`.

### Content blobs

`PUT /aot/v1/blobs/{sha256}` — upload raw bytes, idempotent, streaming (`Content-Length` or chunked),
size checked before/while accepting, SHA-256 verified; returns `201 Created` or `204 Already exists`.
`HEAD /aot/v1/blobs/{sha256}` lets a client skip re-uploading the APK when the server already has it.
`GET /aot/v1/blobs/{sha256}` is optional (diagnostics / server-side copy, restricted).

The APK is usually the largest upload (Grayjay's is 141 MB; already ZIP-compressed). Because blobs are
content-addressed, a second compile for the same APK only uploads the tiny `.prof` file. No need to
upload native `.so` libs: they are not inputs to `dex2oat`.

### `POST /aot/v1/compile`

Request manifest references blobs instead of embedding them:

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

Server validates the manifest (throws away any client-provided paths/options), computes the cache
key, and:

- Cache hit: returns `200`:
  ```json
  {"status":"cached","key":"<key>","artifact":"/aot/v1/artifacts/<key>",
   "artifact_sha256":"sha256:...","size":123456,"files":[...]}
  ```
- Miss: returns `202`:
  ```json
  {"status":"queued","key":"<key>","job":"<uuid>",
   "poll":"/aot/v1/jobs/<uuid>","estimated_seconds":20}
  ```
  The daemon may optionally support `Prefer: wait=30` to hold the response (long poll) until done,
  avoiding polling for fast compiles.

### `GET /aot/v1/jobs/{job}`

`{"state":"queued|running|done|failed","key":"...","progress":0.6,"error":null}`; on done returns
artifact URL/sha. `DELETE` cancels a queued/running job (worker gets SIGTERM, temp dir removed).

### `GET /aot/v1/artifacts/{key}`

Returns an immutable bundle, `Content-Type: application/zstd` (or `application/octet-stream`; zstd
tar) with `ETag: "<artifact_sha256>"`, `Cache-Control: private, max-age=2592000`. Bundle contents:

```
manifest.json
<dex_location_without_leading_slash_@_replaced>@classes.vdex
<dex_location_without_leading_slash_@_replaced>@classes.dex     # dex2oat oat output name used by ATL cache
```

`manifest.json`:

```json
{
  "schema": "atl-aot/1",
  "key": "<cache key>",
  "runtime": {"image": "...", "fingerprint": "sha256:...", "prep_stamp": "..."},
  "app": {"appid": "...", "dex_path": "...", "apk_sha256": "sha256:..."},
  "profile": {"sha256": "sha256:...", "format": "art-profile-010"},
  "compiler": {"filter": "speed-profile", "dex2oat_sha256": "sha256:..."},
  "files": [{"name": "...@classes.vdex", "sha256": "sha256:...", "size": 123},
            {"name": "...@classes.dex", "sha256": "sha256:...", "size": 456}],
  "created_at": "2026-12-27T..."
}
```

The bundle is cached forever (until GC). `GET` may support `Range` for downloads.

### Errors

`400` invalid manifest/profile, `401` bad token, `404` missing blob/job/artifact, `409` runtime
fingerprint unsupported (returns supported list), `413` too large, `422` profile/dex CRC mismatch,
`429` rate/queue full, `500` worker failure (with sanitized error).

## 4. Nginx reverse proxy

Under the existing server block for `the service host`:

```nginx
location /aot/ {
    # Optional extra gate: allow only LAN/auth proxy; the daemon also checksbearer.
    # auth_request /_aot_auth;

    client_max_body_size 300m;
    proxy_request_buffering off;      # stream APK/PUT blobs straight to the daemon
    proxy_buffering off;              # stream artifact downloads
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    proxy_pass http://127.0.0.1:8795/;  # trailing slash strips /aot/
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

- TLS is terminated by nginx; tokens must not travel over plain HTTP.
- Consider a separate `limit_req_zone` for `/aot/v1/compile` (e.g., 2/min per token) and IP allowlist
  for initial testing (`10.222.0.0/16`), but the TV is on the LAN and `the service host` may be public.
- Do not expose worker logs/management endpoints; daemon binds loopback only.

## 5. Daemon architecture (on the build host / the service host)

Recommended MVP: Python 3.13 (`aiohttp` or FastAPI + uvicorn) + SQLite + filesystem content store,
systemd service `atl-aotd.service` as unprivileged user `atl-aot`, listening on `127.0.0.1:8795`.

```
/nvdata/atl-aot/
  runtime/<runtime-fingerprint>/    # pinned copy of the TV runtime (extracted from IPK / releases)
  blobs/sha256/<2>/<sha256>         # immutable uploaded APK/profile bytes
  artifacts/<cache-key>/            # manifest.json + files + bundle.tar.zst
  work/<job-uuid>/                  # per-job scratch, deleted after compile
  jobs.sqlite                       # jobs, key dedupe, GC metadata, token hashes
```

Runtime preparation: extract the same `rt/atl` image from the ATL manager IPK (or a release) that the
TV uses; record the fingerprint at startup; do not silently update it — a new runtime creates a new
fingerprint entry (capabilities lists all active ones, old artifacts keep working for old TVs).

Worker compile (reuses the proven local qemu-arm harness):

1. Create per-job sandbox mount namespace (`bwrap` / `unshare -m`; or a dedicated container/user)
   with no network, read-only runtime bound at `/tmp/atlnr/atl`, the job APK bound to the exact
   logical `dex_path` (e.g., `/media/developer/apps/usr/palm/applications/<appid>/app.apk`), the
   validated profile and scratch directory writable. This makes the boot-classpath/path/checksums
   match the TV exactly. Run as an unprivileged worker with CPU/RAM/disk/time limits
   (`RLIMIT_CPU`/`RLIMIT_AS`, timeout from `nrmgr._dex2oat` ~600 s, wall timeout shorter in practice).
2. Normalize profile (if `kind: "baseline"`, apply the same rewrite as `_profile_for_app`, verifying
   every `classes*.dex` CRC against the APK; reject invalid profiles before spawning the compiler).
3. Run the runtime's wrapper exactly like `nrmgr._dex2oat`:

   ```sh
   qemu-arm -L /tmp/atlnr/atl/sys /tmp/atlnr/atl/sys/lib/ld-linux.so.3.real \
     --library-path ... /tmp/atlnr/atl/bin/dex2oat-nr \
     --dex-file=<logical app.apk> --oat-file=<work>/<encoded>@classes.dex \
     --profile-file=<work>/profile.prof \
     --instruction-set=arm --instruction-set-features=-div,-atomic_ldrd_strd,-armv8a \
     --host --boot-image=/tmp/atlnr/atl/lib/art/../java/dex/art/oat/boot.art
   ```

   (Use the same `dex2oat-nr` wrapper / boot classpath / class-loader-context as the manager; root
   never constructs a shell command from client strings.)
4. Verify both outputs exist and are non-empty, compute hashes, build `manifest.json`, tar.zst the
   bundle, atomically publish under `artifacts/<key>/`, mark job done, remove `work/<job>`.
5. Queue/dedupe: one active job per cache key; duplicate `POST /compile` for the same key returns the
   same job/artifact. Worker pool size (e.g., 2; host has 28 cores) limits parallel dex2oat memory/CPU.
   GC: LRU by size/age, keep referenced blobs as long as an artifact references them (or blobs keyed
   directly; profile blobs can be small).

Security notes: treat APK and profile as untrusted input; `dex2oat` is a parser. Keep the sandbox
networkless and non-root; validate `appid` with `^[A-Za-z0-9._-]+$`; reject path traversal in zip
entries; cap APK/profile/decompressed dex sizes; never let the client set `dex_path`, compiler flags,
boot image, or output paths; authenticate and rate-limit; log only digests/appid; consider signing
`manifest.json` with an Ed25519 daemon key and pinning its public key in the TV client for defense in
depth (TLS + hash verification already protect transport/storage). APKs may contain proprietary
code; keep the blob store on loki-private storage and document retention.

## 6. TV client flow (ATL manager integration)

A small client (Python using the manager's bundled Python 3.13 initially, or wired into
`nrmgr.py` as an `/api/aot/...` action / "Server optimize" button):

1. Read local runtime fingerprint:
   - `rt/atl/IMAGE`, sizes/sha of `boot.art`/`boot.oat`, hash of dex2oat/libart-compiler if cheap
     (or use manager's precomputed `prep_stamp()` + runtime fingerprint helper).
2. Identify app: `appid`, `app.apk` path, APK sha256, `classes*.dex` CRC32 list; refuse if app running
   (`_app_running`) or storage too low.
3. Select profile: APK `assets/dexopt/baseline.prof` transformed like `_baseline_profile(..., True)`,
   or a captured `.prof` from `run/profiles/`; compute sha256.
4. `GET /capabilities`; fail cleanly to local compile/verify if runtime unsupported or network down.
5. Compute cache key identically to server; `GET /artifacts/<key>`; on 404:
   - `HEAD`/`PUT /blobs/<apk_sha>` (stream APK; skip if server has it),
   - `PUT /blobs/<profile_sha>`,
   - `POST /compile`; poll `jobs/<id>` (or long-poll) with timeouts/backoff.
6. Download bundle to a temp directory under the app cache parent; verify manifest (schema, runtime
   fingerprint/prep_stamp, app APK sha, profile sha, each file sha256/size) and extract to a staging
   cache dir with the exact `_art_name(app.apk, "vdex"/"dex")` names and modes 0644.
7. Atomic install matching `nrmgr.set_startup`: currently mapped files are replaced with `os.replace`
   (new inodes), write `.atl-prep` with `prep_stamp()`, keep the old cache until the swap is complete.
   If anything fails or the app later rejects the cache, delete/restore and let ART's normal
   verify/speed-profile path run; log the key/reason.
8. Optionally keep a small local record (`run/aot.json`: key, profile digest, fetched_at, server) for
   reports; optionally clear/age captured profiles after upload.

Phase 2 client capture: add an opt-in setting to launch an app with ART's profile saver writing to
`run/profiles/<pkg>.prof` via runtime options (`-Xprofile:<file>` / `-Xjitprofile` must be verified on
this ART build; profile saver flushes periodically and on clean exit). The manager then submits that
profile on the next "Optimize from server" action; profiles are tied to the APK's dex CRC list so a
profile for an older APK is rejected (`422`).

## 7. Standards / prior art

- **ART profile format v010** (`pro\0 010\0`, zlib-compressed dex records) and APK **baseline
  profiles**: the standard compiler input; `dex2oat --profile-file` / `--compiler-filter=speed-profile`
  is the standard ART interface. No new profile format needed.
- **Google Play Cloud Profiles**: conceptually the same server-side PGO flow, but proprietary;
  not usable by ATL apps/TVs.
- **Bazel Remote Execution API (REAPI)** (`ContentAddressableStorage`, `ActionCache`) and **ccache
  HTTP remote storage**: standard, proven content-addressed artifact cache protocols. This design
  uses the same CAS ideas (SHA-256 blob/artifact keys, immutable GET/HEAD/PUT, ETags) with a compact
  HTTP+JSON API friendly to a TV Python client; a REAPI adapter can be added later if tooling wants
  to share the store.
- **HTTP**: standard methods/status codes, streaming `PUT`, optional resumable uploads (tus/Content-
  Range) can be added if APK uploads over Wi-Fi are unreliable; **zstd** tar bundles, SHA-256 digests.

## 8. MVP roadmap and open questions

1. **MVP**: daemon + nginx `/aot/` + pinned runtime; `capabilities`, `HEAD/PUT blobs`, `POST compile`,
   `jobs`, `artifacts`; compile Grayjay's dex with its `assets/dexopt/baseline.prof`; host client
   script; install into Grayjay cache on TV and verify startup/measure. Compare host compile time,
   artifact size, TV install/startup vs local `Startup: Optimize`.
2. **Trace capture**: verify ART runtime profile saver options on this build (`-Xprofile`,
   `-Xjitprofile`), add manager launch hook + upload; compare cloud-optimized vs baseline vs local.
3. **Integrate** into manager UI/API ("Optimize from server"/status), auth tokens, GC/metrics, hashes.
4. **Risks/open**:
   - Exact ART cache compatibility (`vdex` + `.dex`/oat naming, `.atl-prep`) must be tested on TV;
     ART checks dex checksum/oat version and may reject mismatch. Server must be pinned to the exact
     runtime, and TV must verify before install and fall back cleanly.
   - Profile capture may need an ATL/ART/manager patch if `-Xprofile` semantics differ or profile
     saver isn't enabled in standalone ART; phase 1 does not depend on it.
   - APK upload size/privacy/security; sandbox `dex2oat` against untrusted APKs; keep loops and
     memory bounded on both TV and server.
   - `the service host` reachability from TV and TLS/auth setup; no public anonymous compile endpoint.
