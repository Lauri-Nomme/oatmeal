<p align="center">
  <img src="assets/logo.png" alt="Pixel-art bowl of oat porridge with steam" width="192" height="192">
</p>

# oatmeal

**oatmeal** — a little kitchen that bakes **OAT** files for ATL WebOS TV apps.

The TV sends an ART profile (a recording of hot methods) for an app; `oatmeal` runs the TV
runtime's `dex2oat` in a sandbox on the host and returns the precompiled `.vdex`/`.odex` artifacts
for the TV to install into its ART cache. No more chewing CPU and slow eMMC on the TV for AOT
compilation.

- Design: [`docs/aot-compile-service.md`](docs/aot-compile-service.md)
- Data model / PostgreSQL: [`docs/data-model.md`](docs/data-model.md)
- Runtime catalog spec: [`docs/runtime-spec.md`](docs/runtime-spec.md)
- Configuration: [`docs/configuration.md`](docs/configuration.md)
- Observability (logs/audit/collectd): [`docs/observability.md`](docs/observability.md)
- Testing (integration-first): [`docs/testing.md`](docs/testing.md)
- Language decision (Rust): [`docs/language-choice.md`](docs/language-choice.md)
- Security review: [`docs/security-review.md`](docs/security-review.md)
- TV-side Python client: [`client/README.md`](client/README.md)

Status: stage-1 daemon implemented (Rust workspace, PostgreSQL migrations/queue, filesystem CAS,
streaming blob API, compile jobs with leases/heartbeats/reaper/backoff, sandboxed `bwrap`/`unshare`
workers running `qemu-arm` + `dex2oat-nr`, artifact bundles with range/ETag downloads, audit log
with monthly partitions, collectd unixsock/network metrics, GC/retention, integration tests).

## Quick start

```sh
cargo build --release
cp .env.example /etc/oatmeal/oatmeal.env   # edit paths, DB URL, token file (0600), runtime catalog
set -a; . /etc/oatmeal/oatmeal.env; set +a
./target/release/oatmeal migrate
./target/release/oatmeal serve
```

All operational settings come from `OATMEAL_*` environment variables (strict validation; unknown
or missing variables fail startup). `GET /health/live` and `GET /health/ready` are served under the
configured bind address; the `/v1/...` API is mounted at the root and intended to be exposed under
`OATMEAL_PUBLIC_BASE_PATH` (e.g. nginx `/aot/`). See [`docs/runtime-spec.md`](docs/runtime-spec.md)
for the runtime catalog format and [`docs/aot-compile-service.md`](docs/aot-compile-service.md) for
the API contract. Runtime specs are discovered periodically from both `OATMEAL_RUNTIMES_DIR` and
the writable `OATMEAL_RUNTIME_STORE_DIR`; admins can also install a WebOS-ATL IPK directly with
`POST /v1/admin/runtimes/ipk`, and multiple runtimes can be active concurrently.

## Container image

```sh
docker build -t oatmeal:local .
# include a git revision when building outside a git checkout:
docker build --build-arg OATMEAL_VERSION="$(git rev-parse --short=12 HEAD)" -t oatmeal:local .
```

The runtime stage is Debian slim with `bubblewrap`, `qemu-user`, and `util-linux`; the daemon runs
as non-root uid/gid `10001` with `serve` as the default command. `/var/lib/oatmeal` holds CAS,
staging and work directories; mount the runtime catalog and token file read-only via configuration.

## Tests

```sh
cargo test                     # unit tests always run; integration tests skip without fixtures
```

Integration tests are the primary gate and exercise real PostgreSQL, real `bwrap`/`unshare`
sandboxes, real `qemu-arm` + `dex2oat-nr`, fake collectd receivers, GC, cancellation and caching.
Set `OATMEAL_TEST_ADMIN_URL` (default local `postgresql://oatmeal:oatmeal_test@127.0.0.1:5432/postgres`)
and point `OATMEAL_TEST_RUNTIME_ROOT`, `OATMEAL_TEST_QEMU_ARM`, `OATMEAL_TEST_APK` at an extracted
armel ATL runtime, `qemu-arm` binary and a test APK to enable them; otherwise those tests skip.
