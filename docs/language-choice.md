# Daemon language: Python vs Rust

Decision for the `oatmeal` daemon (the host-side HTTP service + worker orchestrator behind
the service `/aot/`). Both toolchains are available on the build host: Python 3.13/3.14 (with `aiohttp`,
`flask`, `tornado`) and Rust (`cargo`/`rustc`).

## What the daemon actually does

- Serves a handful of HTTP endpoints: capability JSON, streaming content-addressed blob
  `HEAD`/`PUT`/`GET` (APK up to ~250 MB, profile up to 16 MB), artifact bundle downloads,
  compile job submission/polling.
- Validates a JSON manifest, hashes streams (SHA-256), checks a compressed ART profile format
  (`pro\0 010\0`, zlib, dex names/CRCs) against the APK, builds/reads tar+zstd bundles.
- Uses SQLite for jobs/dedupe/GC metadata and a filesystem CAS under `/nvdata/atl-aot/`.
- Spawns and monitors **out-of-process** workers: `qemu-arm` + the TV runtime's `dex2oat-nr`
  inside a mount/network namespace with rlimits/timeouts. The real CPU work (dex2oat under TCG)
  happens in those child processes, not in the daemon's runtime.
- Serves one TV today (maybe a few TVs later); concurrent compile jobs are intentionally small
  (1–2) because compile RAM/CPU is the bottleneck.

## Comparison

| Dimension | Python | Rust |
|---|---|---|
| **Time to MVP** | Very fast: `aiohttp`/`flask` (already installed), stdlib `hashlib`, `zlib`, `tarfile`, `sqlite3`, `subprocess`; manager already has profile rewrite/validation logic to copy or share. | Slower: `axum`/`hyper`, `tokio`, `serde`, `sha2`, `zstd`, `tar`, `rusqlite`/`sqlx`; must hand-port the ART profile binary parser and cache-key canonicalization carefully. |
| **Code reuse with TV/client/manager** | High: ATL manager (`nrmgr.py`) and the TV-side Python client use the same Python; share `_profile_for_app`, `_art_name`, `prep_stamp`, canonical JSON/cache-key tests directly. | Low on the TV (client must stay Python or a C/armel helper); protocol/canonicalization duplicated unless generated from a schema and checked with shared vectors. |
| **HTTP / large streaming I/O** | Fine at home scale; with `aiohttp`/streaming or sync worker threads; nginx terminates TLS and uses `proxy_request_buffering off`. Care needed not to read whole APK into memory; `hashlib`/zlib are C-speed. | Excellent: predictable memory, zero-copy/tokio streaming, mature single-binary server, easy high concurrency if it ever becomes public/multi-tenant. |
| **CPU-bound parsing/hashing** | SHA-256/zlib in C; Python overhead per chunk is small compared with qemu-arm `dex2oat` runtime (seconds–minutes). Fine for 250 MB upload with 1 MB chunks. | Faster and lower overhead, but not the bottleneck unless upload throughput or many concurrent clients dominates. |
| **Reliability / safety on untrusted input** | Memory-safe interpreter, but C extensions and custom parsing mistakes; sandboxing of `dex2oat` is the primary defense either way. | Memory safety by construction for HTTP/JSON/profile parsing; still must sandbox `dex2oat` (a C++ parser) identically. Security gain is incremental, not a substitute for the sandbox. |
| **Deployment / ops** | Needs a venv + Python version pin (host already has 3.13/3.14; can run in venv/systemd); easy to inspect/patch. | Single static binary, clean systemd unit, no runtime deps; harder to tweak in a hurry unless toolchain/build kept current. |
| **Maintainability** | Concise, easy to script/debug, huge ecosystem; dynamic typing needs tests for protocol/cache-key stability. | Strong types catch manifest/protocol bugs early and refactors are safer; more upfront structure/boilerplate and we need Rust familiarity for `bwrap`/process supervision (`Command`, `pre_exec` rlimits). |
| **Fit for future scale** | Adequate for LAN/1–few TVs. If service becomes a public multi-tenant compiler or handles thousands of jobs/uploads, revisit. | Best fit if it becomes a durable public service, needs high concurrency/large uploads, or you want one audited binary. |

## Recommendation

**Start with Python for the daemon MVP**, especially because:

1. The design's complexity is in protocol, profile validation, sandbox orchestration and ART
   compatibility — not Python-level throughput. `dex2oat` under `qemu-arm` (and disk I/O) dominates
   latency by orders of magnitude.
2. The TV-side client and ATL manager are Python; sharing the ART profile rewriting, cache-key
   canonicalization and test vectors between daemon and client avoids subtle mismatches (a
   mismatched key simply causes cache misses, but a mismatched profile rewrite causes compile
   rejection).
3. `aiohttp` + SQLite + filesystem CAS + `subprocess` + `bubblewrap`/`unshare` is a small amount of
   code; `aiohttp` is already installed on the build host, and systemd + venv deployment is routine.
4. Iterating on ART quirks (`.vdex`/`.odex` names, `.atl-prep`, profile formats, runtime
   fingerprints) will involve frequent small changes and TV tests; Python's edit-test loop is faster.

**Guardrails if choosing Python**: stream blobs in chunks (never load the 141 MB APK in RAM),
offload blocking file/hash work to a thread pool (or run a small threaded worker), keep job state
in SQLite with atomic renames, enforce upload/profile limits before parsing, and keep all
`dex2oat` execution out-of-process in the sandbox. Put the protocol/cache-key logic in a shared
module with a golden-vector test that the TV client can also run.

**When to switch or choose Rust up front**:

- The service becomes public/internet-facing with multiple untrusted users, high upload volume, or
  strict concurrency/availability requirements.
- You need a single static binary for deployment or want memory-safety for the HTTP/JSON/profile
  parsing layer under a formal threat model.
- You want long-lived WebSocket/streaming connections, resumable uploads at scale, or tight
  latency/memory bounds measured under load.
- The team is comfortable maintaining Rust and the protocol is frozen enough that the lack of
  shared Python code with the TV client no longer matters.

**Possible hybrid/path**: implement the MVP in Python, define the protocol + cache-key/profile
golden vectors first, and if load or scope grows, rewrite only the HTTP/CAS front-end in Rust while
keeping the same artifacts/runtime/worker contract (or keep the Rust daemon calling the same
sandbox helper). Do not rewrite prematurely: on one TV the bottleneck is `dex2oat`/sandbox/eMMC, not
the daemon language.
