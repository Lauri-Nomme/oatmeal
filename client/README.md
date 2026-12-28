# oatmeal TV client

`oatmeal_client.py` is the ATL WebOS TV-side client for `oatmeal`. It uses only Python 3 standard
library (plus the TV runtime's `libzstd.so.1` through ctypes and a small pure-Python Ed25519
verifier), computes the shared runtime fingerprint/cache key, downloads/builds signed AOT bundles,
verifies them, and atomically installs the ART cache files into an ATL wrapper app.

## Usage

```sh
python3 oatmeal_client.py --config /path/to/config.json --json optimize \
  --app-id io.github.sarahahzub.webosatl.app.<slug> --mode baseline
```

Modes:
- `baseline` reads `assets/dexopt/baseline.prof` from the app APK, validates CRC32s, rewrites bare
  dex names to ATL `app.apk`/`app.apk!classesN.dex`, compiles/downloads/installs with
  `speed-profile`.
- `profile --profile-file PATH` normalizes an ART v010 profile captured from a TV run (ProfileSaver)
  and uses it as the profile input for generation.

Config JSON fields (all operational values are configurable):
- `server`: oatmeal API base URL under the public prefix (e.g. `https://host/aot`)
- `token` or `token_file`: bearer token (file mode 0600 preferred)
- `expected_public_key`: hex Ed25519 public key pinned for artifact signature verification
  (required when the server advertises signing; `allow_unpinned_signing: true` can bypass only for
  controlled testing)
- `manager_root`, `apps_root`, `runtime_logical_root`, `zstd_lib`, `ca_file`, `insecure_tls`
- `filter` (default `speed-profile`), `class_loader_context`, `poll_timeout_seconds`,
  `poll_interval_seconds`, `min_free_mb`

The client refuses to run if the app is currently running, verifies the local runtime fingerprint
against `/v1/capabilities`, verifies bundle `manifest.json` fields/per-file sha256+size and the
detached Ed25519 `manifest.sig` (when enabled), keeps backups for rollback, writes `.atl-prep`, links
the manager's shared runtime jar ART outputs, sets `STARTUP=speed`, and records
`run/oatmeal.json`.

## Tests

```sh
python3 -m unittest discover -s client -p 'test_*.py'
```
