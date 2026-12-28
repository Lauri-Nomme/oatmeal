# Adversarial security evaluation — oatmeal k3s / bubblewrap

**Scope:** live namespace `oatmeal` on `the build host`, deployed image `registry.example.test/oatmeal:85762a2` (version `85762a2`). Code references are anchored to commit `85762a2`; the repo working tree advanced to `6d37af2` (artifact signing/job-log work) during testing, which is **not deployed** and not in the live ConfigMap/manifests.

**Test setup:** temporary namespace `oatmeal-sec-test` with pod `sec-probe` using the same image, nodeSelector, uid/gid/fsGroup `10001`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `drop: ALL`, `seccompProfile: Unconfined`, `appArmorProfile: Unconfined`, no SA token, service links disabled. Only a dummy test secret was mounted; production secrets/tokens were not read. All test resources were removed.

---

## Findings (ranked)

### 1. HIGH — Sandbox escape to worker-container file read via workdir symlinks

**Where:** `worker.rs::build_artifact_bundle` (`85762a2`), following `run_compile` output validation.

`run_compile` validates output only with `tokio::fs::metadata(&oat_host/vdex_host)` and rejects zero length; it does not reject symlinks or verify the file is a regular file under the workdir. Then:

```rust
let vdex = std::fs::read(vdex_path)?;
let oat = std::fs::read(oat_path)?;
```

`std::fs::read` follows symlinks in the **worker process's mount namespace**, where `/etc/oatmeal/auth/tokens`, `/var/lib/oatmeal/cas/...`, `/var/lib/oatmeal/work/...`, and the container root exist. `workdir` is rw-bind-mounted at `/work` inside bwrap, so the sandbox can create the expected output filenames as symlinks.

**Repro (same image/securityContext, dummy secret):**

Inside sandbox:
```sh
cd /work
ln -sf /etc/oatmeal/auth/tokens \
  "media@developer@apps@usr@palm@applications@com.test.app@app.apk@classes.dex"
ln -sf /tmp/host-sentinel \
  "media@developer@apps@usr@palm@applications@com.test.app@app.apk@classes.vdex"
```

Worker-context read outside bwrap (same uid 10001):
```text
followed dex-symlink (dummy secret mount):
dummyactor:0000000000000000000000000000000000000000000000000000000000000000
followed vdex-symlink (outside-sandbox file):
HOST_OUTSIDE_SANDBOX_SENTINEL
stat -L on dummy secret via symlink: size=75 type=regular file
```

Inside the sandbox the same symlink target `/etc/oatmeal/auth/tokens` is **not present** (`cat: No such file or directory`), proving the read happens on the host/worker side after sandbox exit. The resulting bytes are embedded in the artifact tar/zstd bundle under the vdex/dex filenames and downloadable via `/v1/artifacts/{key}` (the attacker normally knows the cache key from its own manifest/capabilities).

**Impact:** Breaks the sandbox filesystem boundary for arbitrary **worker-readable regular files with non-zero `st_size`**. In production this includes:
- `/etc/oatmeal/auth/tokens` — secret volume (contains `actor:sha256hex` token **hashes**, not raw bearer tokens).
- CAS blobs/artifacts and runtime/config/image files whose paths/sha/cache-key are known.
- Other job workdirs if their UUID path is known.
- `/proc/self/environ` and `/proc/1/environ` are **not** exfiltratable via this path because procfs reports `st_size=0` and `run_compile` rejects zero-length metadata (`stat -L ... environ-link: size=0`). Raw DB URL is therefore not directly exposed by this primitive, though the token-hash secret file is.

**Mitigation:** Do not follow symlinks when reading sandbox outputs. Use `openat2(..., RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` or `O_NOFOLLOW` relative to the workdir fd; require `S_ISREG`, same filesystem/device as workdir, `nlink == 1`; cap size to `artifact_max_bytes` before reading; reject any unexpected entry types. Optionally stage outputs into a separate trusted collector rather than reading the shared workdir directly.

---

### 2. HIGH — Sandbox resource exhaustion: host/PVC disk fill and worker OOM

**Disk (`/work`):** `OATMEAL_WORKER_DISK_QUOTA_MB=2048` is implemented only as `RLIMIT_FSIZE` per process/file (`worker.rs` pre_exec lines ~635-639), not a total directory/cgroup quota.

Verified with equivalent `prlimit` inside sandbox:
```text
cpu=600 as_kb=10485760 fsize=4194304 nofile=1024
```
(`fsize` = 2 GiB per file; `stat -f /work` showed ~560 GiB available on the host filesystem; the PVC’s 100 GiB capacity is not enforced on hostPath). The sandbox can create arbitrarily many 2 GiB files in `/work` (or files with many names) until the 600 s timeout; 2 concurrent jobs can fill the shared hostPath filesystem backing CAS/API/DB and host services.

**Worker memory:** `build_artifact_bundle` reads both output files unbounded via `std::fs::read` into `Vec` before checking `artifact_max_bytes`; a single ~2 GiB regular output file (allowed by `RLIMIT_FSIZE`) will OOM the 2 GiB worker pod. Symlinking outputs to large worker-readable files has the same effect.

**`/tmp` tmpfs:** `OATMEAL_COMPILE_TMPFS_SIZE_MB=""` so bwrap runs `--tmpfs /tmp` without `--size`. Observed `stat -f /tmp` ≈ 50 GB (host tmpfs default), bounded operationally only by the worker’s 2 GiB memory cgroup; filling it OOM-kills the worker pod.

**Impact:** DoS of worker (OOM/restart), queue disruption, and potentially host-wide disk exhaustion affecting unrelated services. CPU/memory are partially bounded by pod limits (2 CPU / 2 GiB) and 600 s timeout, but aggregate disk is not bounded.

**Mitigation:** Enforce aggregate per-job scratch quota (project quota/cgroup `ephemeral-storage`/sized emptyDir/loopback), set `OATMEAL_COMPILE_TMPFS_SIZE_MB`, cap and validate output file sizes **before** reading, reject `> artifact_max_bytes`, set container `pids.max`, and clean orphaned workdirs on startup. Consider lower per-job limits or separate scratch volume.

---

### 3. MEDIUM — API/queue/auth DoS and missing limits

- `OATMEAL_RATE_LIMIT_*` is parsed but **never used** anywhere outside `config.rs`. `http_max_connections`/`http_max_header_bytes` are likewise unused by the Axum server in `main.rs`.
- Every failed authentication writes a synchronous `audit_log` row (`api.rs::require_actor`); no rate limit means unauthenticated internet traffic can amplify DB/disk writes. Only one benign 401 was sent during testing.
- Any authenticated actor can upload blobs up to 256 MiB indefinitely (30-day retention) with **no per-actor quota**, and queue up to 32 jobs (each up to 600 s).
- `/v1/compile` calls `state.cas.read_blob()` for the full APK (≤256 MiB) and profile before checking queue depth; `/v1/artifacts/{key}` reads the entire artifact (≤512 MiB) into memory (`tokio::fs::read`). Concurrent requests can OOM the 2 GiB API pod; there is no global request/download concurrency limit.
- `trusted_proxy_cidrs` is unused; `client_ip` records the proxy peer IP, not `X-Forwarded-For`, weakening audit attribution.
- Health endpoints are unauthenticated; `/health/ready` exposes internal paths/runtime image/metrics/version (`{"version":"85762a2"...}`), minor info disclosure.

**Mitigation:** Implement the configured rate limiter/concurrency caps, per-actor blob/queue quotas, stream downloads/ranges instead of full-buffer reads, bound APK memory processing with concurrency semaphores, rate-limit/queue auth-failure audits, and check queue depth before heavy parsing.

---

### 4. MEDIUM — Artifact/API authorization and signing

- `artifact_get` requires any valid bearer token but has **no ownership/authorization check** beyond cache key validation; any actor holding a cache key can fetch another actor’s artifact. `blob_head` similarly exposes existence/size to any actor; `blob_put` is open to any actor. (`blob_get` correctly requires admin.)
- Deployed `85762a2` has **no artifact signing**. Combined with finding #1 (worker output symlink tampering / attacker-controlled output), the API will serve attacker-chosen artifact content and the TV has no cryptographic provenance check. Newer repo HEAD adds Ed25519 signing, but live deployment/config does not enable it.

**Mitigation:** Deploy and require artifact signatures (and verify on TV); scope artifact/job access to actor or admin; restrict blob metadata endpoints; add tenant/actor quotas.

---

### 5. MEDIUM/LOW — Worker container `seccomp`/`AppArmor` Unconfined and pod hardening gaps

- Pod-level `seccompProfile: Unconfined` and `appArmorProfile: Unconfined` apply to **both the worker container and the `migrate` initContainer**. The init container inherits Unconfined unnecessarily. API remains `RuntimeDefault`.
- No `NetworkPolicy` exists in namespace `oatmeal`. Both roles start the full Axum router on `0.0.0.0:8795` (`main.rs`), so the worker pod exposes `/v1/*` internally too (no Service selector, but pod IP reachable cluster-wide). NodePort `30089` was reachable over plain HTTP on internal node IP `192.0.2.10:30089` (`200`), while public IP `192.0.2.20:30089` was refused; nginx terminates TLS/HSTS on the public vhost.
- HostPath `/var/lib/oatmeal` directories are mode `2755` (world-readable/traversable on host); local host users may read CAS blobs/artifacts/work data. PV capacity is nominal, not enforced.
- Namespace has no Pod Security Admission labels; image tagged `85762a2` with `imagePullPolicy: IfNotPresent` rather than digest-pinned; base image/apt packages unpinned.
- Positive: no hostPath for secrets, no SA token, service links disabled, nodeSelector restriction, read-only runtime config/auth mounts, secret mode `0440`, readOnlyRootFS, non-root 10001.

**Mitigation:** Dedicated narrow seccomp profile allowing only bwrap-required syscalls (clone/unshare/mount/pivot_root, etc.; deny `io_uring`, `bpf`, keyctl/perf, etc.), custom AppArmor profile instead of Unconfined, override initContainer to `RuntimeDefault`/`Localhost`, add default-deny NetworkPolicy, restrict API ingress to nginx, avoid exposing full router on worker, chmod hostPath data to `0700`/`10001:10001`, pin images by digest, add PSA labels.

---

## Verified secure / negative results

- **Sandbox filesystem isolation:** Inside production-equivalent bwrap (`--unshare-all`, ro `/usr`, rw `/work`, tmpfs `/tmp`, empty `/proc`, minimal `/dev`, ro runtime and APK):
  - `/etc/oatmeal/auth` → `No such file or directory`; `/etc/passwd` absent; `/var/lib/oatmeal/cas` absent; `/sys` absent; `/proc` empty.
  - `/usr` write failed `Read-only file system`; root tmpfs writable only inside sandbox; `/work` and `/tmp` writable only inside sandbox.
  - In-sandbox symlink `/work/escape-link -> /etc/oatmeal/auth/tokens` failed `open: No such file or directory` (target resolved in sandbox namespace). The escape is specifically the **host-side** worker read (finding #1).
  - `/dev` contains only null/zero/full/random/urandom/tty/std fds/pts/shm; no `/dev/mem`/block devices.
- **Network:** `connect(192.0.2.10:80)` → `Network is unreachable`; `/etc/resolv.conf` absent; `socket(AF_PACKET, SOCK_RAW)` → `Operation not permitted`; loopback bind in the isolated netns succeeds but has no host route. No metadata/DNS/loopback access to host.
- **Capabilities/namespaces:** Inside sandbox `uid=10001`, `CapEff=CapPrm=CapInh=0000000000000000`, `NoNewPrivs=1`, `Seccomp=0`, `AppArmor=runc (unconfined)`. `unshare(CLONE_NEWNS)`/direct `mount` → EPERM (“must be superuser”); nested bwrap failed (`Can't read /proc/sys/kernel/overflowuid`); nested `unshare --user --map-root-user` failed (`cannot open /proc/self/uid_map`). Nested `unshare(USER|NS|NET|IPC|UTS)` succeeded and could mount tmpfs with caps only in the new child namespace, but could not mount `proc`/`sysfs`, could not reach host paths, and did not provide container/host escape. Setuid binaries (`/usr/bin/mount`, `su`, `passwd`, etc.) present in `/usr` did not elevate because `NoNewPrivs=1` and uid mapping isolates root.
- **K8s baseline:** non-root 10001, `allowPrivilegeEscalation:false`, all caps dropped, readOnlyRootFS, no service-account token automount, service links off, API RuntimeDefault seccomp, secret files 0440, hostPath confined to `/var/lib/oatmeal`, nodeSelector `the build host`.

## Does worker Unconfined enable meaningful escape from inside bwrap?

**Not directly.** Under the stated assumption (attacker code inside bwrap), the sandbox process has no caps, `NoNewPrivs=1`, uid 10001, no `/proc`/`/sys`/secrets/CAS, isolated net/pid/ipc/mount/uts/user namespaces, and cannot mount or nest bwrap to escape; the real sandbox-to-container leak is finding #1's symlink design flaw, not seccomp/AppArmor itself. However, Unconfined is still meaningful **defense-in-depth loss**: it allows all syscalls and nested user/mount/network namespaces, widening kernel attack surface; if a kernel/userns bug does break out, the worker container is also Unconfined and has DB URL in env, auth secret hashes, rw hostPath CAS/work, and internal network reachability (including `192.0.2.10:5432`). It should be replaced with a minimal seccomp/AppArmor profile, and the unnecessary Unconfined setting on the init container removed.

**Cleanup:** `oatmeal-sec-test` namespace and all test pods/secrets deleted; local probe binaries removed; no production code/manifests modified; no production secrets read. One unauth HTTPS `GET /v1/capabilities` returned `401` and may have added a single audit row.


---

## Post-review mitigation status

Applied after this review (see repository history / deployed revision):

- **Finding 1 (symlink output read):** fixed. Sandbox outputs are validated with `symlink_metadata`,
  rejected unless regular single-link files under `artifact_max_bytes`, and opened with
  `O_NOFOLLOW` before reading; regression unit test covers symlinks, hard links and oversize.
- **Finding 2 (resource exhaustion):** mitigated. Output sizes are bounded before reading, `/tmp`
  tmpfs is sized (explicit env or fallback to the memory limit), and the per-job workdir size is
  monitored during compilation and kills jobs exceeding `worker_disk_quota_mb`. Aggregate disk
  quota still relies on monitoring rather than filesystem project quotas/cgroups.
- **Finding 3 (API/queue/auth DoS):** partially open. Rate-limit/concurrency env values and
  streaming artifact downloads remain future work; `trusted_proxy_cidrs` client-IP resolution is
  implemented separately.
- **Finding 4 (artifact/API authorization + signing):** artifact signing is implemented and enabled
  in production (Ed25519 detached `manifest.sig`, pinned public key in capabilities, legacy
  unsigned artifacts recompiled/re-signed). Cross-actor artifact access policy remains
  any-valid-token-by-cache-key.
- **Finding 5 (worker Unconfined):** partially mitigated. Worker container now serves health
  routes only; `migrate` initContainers use `RuntimeDefault` seccomp/AppArmor; hostPath data is
  owned by uid `10001` and not world-readable. Dedicated narrow seccomp/AppArmor profiles and a
  NetworkPolicy remain open.

---

## Re-review status (after mitigation deployment)

A second adversarial pass verified the deployed `b763417` build and the follow-up fixes:

- **Symlink output exfiltration:** fixed and verified (O_NOFOLLOW + fd metadata/nlink/size checks;
  unit regression test).
- **Resource exhaustion:** `/tmp` tmpfs bound verified at configured 512 MiB; output sizes bounded
  before reading; per-job disk monitor and CPU/RSS sampling live. Remaining bypasses found in the
  re-review (unlinked open files, unreadable dirs, combined output memory) were addressed in
  follow-up commits: unlinked open fds are included in workdir usage via `/proc/<pid>/fd`, unreadable
  directories count as over-quota, and combined output size is checked against `artifact_max_bytes`.
  Aggregate disk enforcement still relies on monitoring rather than filesystem project quotas.
- **Legacy unsigned artifacts:** direct `GET /v1/artifacts/{key}` now rejects unsigned rows while
  signing is enabled (404 + audit); idempotency replay of an unsigned artifact returns 409; existing
  unsigned cache keys are recompiled/re-signed on the compile path. Covered by integration test.
- **API private signing key:** API pods no longer mount or load the private key; only the worker
  role loads it and validates it against `OATMEAL_ARTIFACT_SIGNING_PUBLIC_KEY`. The API receives
  only the public key via capabilities.
- **Pod hardening:** worker HTTP serves health routes only; migrate initContainers use
  `RuntimeDefault` seccomp/AppArmor; `/data/oatmeal` is `2700` owned by uid `10001`; worker still
  requires `Unconfined` seccomp/AppArmor for nested bubblewrap namespaces.
- **Real client IPs:** `trusted_proxy_cidrs` is now parsed/validated at startup and used to resolve
  client IPs from `X-Real-IP` (preferred, set by edge nginx) and `X-Forwarded-For` (right-to-left,
  skipping trusted hops) only when the socket peer is trusted; direct/untrusted peers cannot spoof
  headers. Integration test asserts audit `source_ip`.
- **Still open:** API rate-limit/concurrency enforcement and streaming artifact downloads; per-actor
  quotas; NetworkPolicy/PSA and digest-pinned images; narrow custom seccomp/AppArmor profiles.
