# Runtime catalog specs

The daemon loads one `*.json` file per runtime from two filesystem locations:

- `OATMEAL_RUNTIMES_DIR`: static, operator-managed specs (often a read-only ConfigMap mount).
- `OATMEAL_RUNTIME_STORE_DIR`: writable persistent store used by the admin runtime installer
  (`POST /v1/admin/runtimes/ipk`). Installed payloads live under `payload/` and generated specs
  are written atomically to the store root.

Both directories are scanned at startup and periodically every
`OATMEAL_RUNTIME_DISCOVERY_INTERVAL_SECONDS`; adding, replacing, or removing a spec takes effect
without a restart. Specs removed from both directories mark their runtime rows `disabled` (new
compiles are rejected; existing artifacts remain readable). Specs with the same runtime fingerprint
are de-duplicated.

The daemon derives hashes, `prep_stamp` and the runtime fingerprint by reading the actual runtime
files; specs are trusted server-side configuration (not uploaded by clients). Relative paths in a
spec are resolved against the spec directory, while absolute `root` paths let the static and
installed payloads live in different persistent directories.

Example (paths relative to `OATMEAL_RUNTIMES_DIR` or absolute):

```json
{
  "image": "runtime32 2026-12-26T17:39:21Z",
  "abi": "armeabi-v7a",
  "instruction_set": "arm",
  "instruction_features": "-div,-atomic_ldrd_strd,-armv8a",
  "root": "atl",
  "boot_art_rel": "lib/java/dex/art/oat/arm/boot.art",
  "boot_oat_rel": "lib/java/dex/art/oat/arm/boot.oat",
  "dex2oat_rel": "bin/dex2oat-nr",
  "runtime_jars": [
    {"name": "api-impl.jar", "path": "lib/java/dex/android_translation_layer/api-impl.jar"},
    {"name": "ghax.jar", "path": "lib/java/dex/android_translation_layer/ghax.jar"},
    {"name": "gstub.jar", "path": "lib/java/dex/android_translation_layer/gstub.jar"}
  ],
  "filters": ["verify", "speed-profile"],
  "class_loader_context": "PCL[ghax.jar];PCL[api-impl.jar]"
}
```

At startup/refresh:

- `prep_stamp` = `<image> <boot.art size> <boot.oat size>` (matches ATL manager `.atl-prep`).
- `dex2oat_sha256` hashes the `dex2oat_rel` wrapper plus `bin/.elf/dex2oat` if present.
- `fingerprint` = SHA-256 of canonical JSON `{image, abi, instruction_set,
  instruction_features, prep_stamp, boot_art_sha256, boot_oat_sha256, dex2oat_sha256,
  runtime_jars (sorted by name)}` (see `oatmeal_core::cache_key::compute_runtime_fingerprint`).
- Rows for specs removed from the directory are marked `disabled`; old artifacts remain readable.
