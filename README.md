# oatmeal

**oatmeal** — a little kitchen on the service host that bakes **OAT** files for ATL WebOS TV apps.

The TV sends an ART profile (a recording of hot methods) for an app; `oatmeal` runs the TV
runtime's `dex2oat` in a sandbox on the host and returns the precompiled `.vdex`/`.odex` artifacts
for the TV to install into its ART cache. No more chewing CPU and slow eMMC on the TV for AOT
compilation.

- Design: [`docs/aot-compile-service.md`](docs/aot-compile-service.md)
- Language analysis: [`docs/language-choice.md`](docs/language-choice.md)

Status: design stage (no daemon implemented yet).
