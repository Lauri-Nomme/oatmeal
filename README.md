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

Status: design stage (no daemon implemented yet).
