# Feature: fsqlite Polyglot SQLite and Hybrid Blob Toolkit

**Date:** 2026-12-15

**Author:** Joshua Levy (with LLM assistance)

**Status:** Draft

## Overview

`fsqlite` is a server-free SQLite and hybrid blob storage toolkit implementing the
language-neutral `f2.0` directory contract across Python (`packages/python`), TypeScript
(`packages/typescript`), and Rust (`crates/fsqlite-core` and `crates/fsqlite`), backed
by one shared black-box conformance suite (`conformance/`).

Every implementation exposes the same store layout (`fsqlite.json` with
`format: "f2.0"`), two filesystem-aware storage engines (`wal` for verified local
persistent POSIX disks and `snapshot` for qualified shared mounts or immutable versioned
exports), read-only OS mount-locality detection (`local_locks` and `persistent`) with
automatic cache relocation, hybrid plain and content-addressed blob storage (`blobs/`
separated into `blobs/cas/` and `blobs/cache/`), advisory coarse directory locking
(`DirLock`), an optional append-only burst `inbox/`, and a thin schema-agnostic operator
CLI (`fsqlite`). Multi-language runtime support, multi-host network mount qualification,
and latency figures in this plan are **design targets until measured** and verified
against `conformance/`.

## Goals

- **Polyglot on-disk observable parity:** Target Python, TypeScript, and Rust reading,
  writing, validating, compacting, sealing, and garbage-collecting the same `f2.0` store
  directory interchangeably, verified by `conformance/` raw-byte fixtures, strict JSON
  acceptance rules, normalized CLI goldens, and cross-language interoperability tests.
- **SQLite feature parity within guarded transactions (without the Session extension):**
  Both `wal` and `snapshot` execute standard SQLite SQL so FTS5, triggers, transactional
  `ALTER TABLE` migrations, `AUTOINCREMENT`, `ON CONFLICT`, virtual tables, and
  `ANALYZE` work natively.
  Query builders and ORMs integrate strictly through the guarded `Tx` and `ReadTx`
  single-transaction API (compiling SQL statements and executing each single guarded
  statement inside `store.write(fn)` or `store.read(fn)` while `fsqlite` owns
  `BEGIN`/`COMMIT`/`ROLLBACK` and rejects caller-issued nested `SAVEPOINT`,
  `ROLLBACK TO`, and `RELEASE` before execution; guarded nested savepoints are deferred
  out of `f2.0`).
- **Zero BSD `flock` anywhere:** Avoid `flock` in runtime code, tests, and mount probes.
  Coordinate local `wal` stores through hardened SQLite locking (requiring patched
  SQLite `>= 3.51.3` by default), shared-mount `snapshot` stores through local private
  SQLite staging (with base checksum verification, predecessor durability via
  `sync_dir(commits/)` after validating observed parent head `N` before linking
  `commits/<N+1>.json` while keeping the post-link barrier across ordinary writes and
  `inbox/` coalescing, exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename
  binding on all reconciliation, validation, and GC preflight paths, and publication
  gated on recorded `COMMIT` success) plus irrevocable `link(2)` compare-and-swap (CAS)
  manifests and 100% read-only reads (zero lease files; `leases/` reserved for future
  online GC; bounded `read_latest` revalidation on stale-cached-head `ENOENT` after
  offline GC before reporting `corrupt`), and directory maintenance through advisory
  `DirLock`, running all destructive GC in `f2.0` as one unified ordered procedure under
  `locks/gc.lock/` requiring BOTH explicit quiescence AND apply intent (Python
  keyword-only `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`
  invoked with `dry_run=False, quiescent=True`, named options in TypeScript and Rust, or
  CLI `fsqlite gc --apply --quiescent`) plus `read_latest` freshness and complete `1..H`
  receipt verification (bare `gc`, `--dry-run`, and `--quiescent` alone preview;
  `--apply` alone returns `QuiescenceRequiredError`; `--dry-run --apply` returns
  `InvalidArgumentError`; online concurrent destructive `snapshot` GC and online `wal`
  `CasBlobs` GC are deferred out of `f2.0`).
- **Safe multi-process local and cloud-agent concurrency:** Support concurrent web or
  RPC servers, desktop shells, CLIs, background workers, and coding agents on one store
  without `BEGIN DEFERRED` lock-upgrade deadlocks, raw-FD or dual-library Unix `fcntl`
  close-drops-lock corruption, post-`fork()` registry/handle reuse
  (`HandleOwnershipError` checked before locks or SQLite at every path-based entry
  point), post-rollback statement escapes or wrapper bypasses (single-statement guarded
  `Tx` rejecting `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`,
  `RELEASE`, raw DB handles, and Python `executescript()` before execution without
  requiring `setAuthorizer` on Node 22, raising `TransactionAbortedError` on implicit
  rollback, and rolling back active transactions on failed revision bump or `COMMIT`
  such as deferred FK `SQLITE_CONSTRAINT_FOREIGNKEY` while retiring unconfirmed
  connections, preserving constraint errors without retry, and skipping snapshot
  publication), accidental writes, attachments, or mixed snapshots inside `read()`
  (single-statement guarded read-only `ReadTx` enforcing `PRAGMA query_only = ON`, the
  same pre-execution rejection list including `ATTACH`, and permanent invalidation on
  automatic SQLite rollback via `!sqlite3_get_autocommit` / `in_transaction`), silent
  callback replay on write conflicts, or live WAL on non-local or volatile authoritative
  mounts.
- **Automatic cache safety on network `$HOME` mounts:** Detect mount locality read-only
  through OS metadata separating `local_locks` from `persistent` (Linux `STATX_MNT_ID`
  for `/proc/self/mountinfo` field 1, `STATX_MNT_ID_UNIQUE` strictly for `statmount(2)`,
  or visible parent-ID topology; macOS `statfs` `MNT_LOCAL` in Python/Rust and read-only
  `/sbin/mount` cached per `st_dev` in Node), relocate disposable `durability="cache"`
  stores onto verified `0700` local storage (`FSQLITE_LOCAL_CACHE_ROOT`,
  `$XDG_RUNTIME_DIR`, `$XDG_CACHE_HOME/fsqlite-cache`, or `$TMPDIR`/`/tmp` keyed by
  `sha256(utf8(canonical_path))[:32]`), fail closed on rejected cache roots by default,
  surface `effective_path` and `sharing_scope`, and keep both private local-disk
  fallback (`allow_private_fallback=True`, `"process-private-disk"`) and process-local
  `:memory:` fallback (`allow_memory_fallback=True`, `"process-memory"`) strictly
  opt-in.
- **Explicit durability barriers and fail-closed safety:** Enforce strict Apple/Darwin
  `fcntl(F_FULLFSYNC)` -> `F_BARRIERFSYNC (85)` -> `fsync` falling through ONLY on
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` (never masking `EIO`; Node/macOS error
  handling gated by an explicit feasibility probe before Phase 3 freeze), separate
  structural `recognize()` (`O(1)` in database byte size; `O(H)` in permanent receipt
  count on `snapshot`) from deep `validate(deep=True)` across all six recognition states
  (`not-a-store`, `invalid`, `unsupported`, `corrupt`, `in-flight`, `healthy`), disallow
  `durability="cache"` paired with `blobs_mode="cas"` (`InvalidArgumentError` on
  `init()`, `invalid` in `recognize()`), strictly separate `IoError` (`exit 1`) from
  `corrupt` (`exit 3`), emit complete normalized JSON envelopes across exits `0`-`4`
  (including strictly mount-only `fsinspect` with `store: null` always and
  `mount.resolution_method` normalized to `<RESOLUTION_METHOD>`), enforce
  per-transaction `user_version <= handle.schema_version` ceilings before callback
  entry, and fail closed on destructive maintenance.
- **First-class hybrid blob storage:** Standardize the three-tier storage split
  (`Tier 0` flat atomic JSON `<= 512 KiB to 1 MiB` and `<= ~1,000` rows, `Tier 1`
  compact SQLite for `> 1,000` rows and tiny `< 2 to 4 KiB` metadata, `Tier 2` plain or
  CAS disk files for `>= 4 to 16 KiB` payloads) across separated `blobs/cas/` and
  `blobs/cache/` subtrees with persisted `blobs_mode` (disallowing `durability="cache"`
  + `blobs_mode="cas"` in `f2.0`), transactional `fsqlite_blob_refs`, and explicit
    authority models (`CacheBlobs`, `CasBlobs` with the `blobs/.tmp-<uuid>`
    same-filesystem staging exception, and `ProjectionManifest` with lossless 5-field
    `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage using 8-byte
    big-endian unsigned `BLOB`s for `dev`/`ino` and exact 64-bit / Node `BigInt` values
    for sizes and timestamps plus a verified pre-read source-clock lower bound for
    `racy` excluding arbitrary neighbor `mtime`s).
- **Minimal runtime footprint and thin CLI:** Ship zero-runtime-dependency packages in
  Python (stdlib `sqlite3`, `py3-none-any` wheel) and TypeScript (Node `node:sqlite`),
  keep CLI dependencies strictly outside `crates/fsqlite-core`, and enforce
  [SUPPLY-CHAIN-SECURITY.md](../../../../SUPPLY-CHAIN-SECURITY.md) across all
  ecosystems.

## Non-Goals

- **Tiny single-file state (`<= 512 KiB to 1 MiB` and `<= ~1,000` rows):** A single
  atomically replaced JSON file is simpler and Git-diffable without a store directory or
  SQLite engine.
- **Client/server OLTP or distributed consensus:** Workloads requiring multi-host write
  throughput, wire SQL protocols, or cross-region replication belong on PostgreSQL or a
  managed database server.
- **Live stores inside consumer cloud-sync folders:** Dropbox, iCloud Drive, OneDrive,
  and Google Drive break atomic rename and `link(2)` invariants; keep live stores local
  and export immutable copies via `seal()`.
- **Adversarial multi-tenant isolation:** `fsqlite` defends against crashes, races, and
  misconfigured mounts among cooperative local processes under OS permissions rather
  than hostile writers with directory write access.
- **ORM, query builder, or schema migration DSL:** Callers own their SQL schemas,
  queries, and `user_version` upgrade logic; `fsqlite` manages transactions,
  concurrency, durability, and store lifecycle around caller SQL.
- **General-purpose object store or filesystem sync daemon:** `blobs` pairs per-entity
  payloads with a local SQLite catalog rather than replacing cloud object storage or
  bi-directional file sync.
- **Live SQLite WAL over non-local filesystems:** `fsqlite` refuses to open live WAL on
  non-local mounts rather than masking broken network POSIX locking; authoritative
  network-mount workloads use `snapshot`.
- **Optional SQLite C extensions:** Neither Python nor TypeScript requires native
  compilation or `SQLITE_ENABLE_SESSION`.

## Background

Local-first developer tools and coding-agent runtimes routinely share one data directory
across several simultaneous processes: multiple local HTTP or RPC servers, a native
desktop shell, short-lived CLI commands, background sync workers, and automated agents.
Typical workloads hold 1,000 to 50,000+ catalog rows (commits, diffs, symbols, reviews,
artifacts) paired with per-entity payloads ranging from a few kilobytes to megabytes.
Storing multi-kilobyte blobs inside SQLite rows causes overflow-page bloat and slow WAL
checkpoints, while writing thousands of 100-byte JSON sidecar files wastes roughly 40x
disk space on 4 KiB filesystem blocks.

Plain multi-process SQLite breaks under six recurring operational failure modes:

1. **`BEGIN DEFERRED` upgrade deadlocks:** Two readers upgrading to writers fail
   immediately with `SQLITE_BUSY` instead of honoring `busy_timeout`.
2. **Rollback-journal writer starvation:** Long analytical reads or exports stall
   concurrent writers.
3. **Unix `fcntl` close-drops-lock hazard:** Opening and closing a raw file descriptor
   on `data.sqlite` or loading separately linked SQLite libraries in one process
   bypasses SQLite’s internal inode tracking and silently drops active POSIX byte-range
   locks.
4. **Network-backed `$HOME` in cloud-agent sandboxes:** NFS, 9p, SMB, and FUSE mounts
   break `flock`, `fcntl`, and WAL `-shm` shared memory, causing hangs or silent
   corruption.
5. **Backfill fragmentation and WAL growth:** Bulk descending-key API backfills fragment
   B-trees, leave large freelists, and grow WAL files unless compacted under coordinated
   directory locking.
6. **Crash wedges (`SIGKILL` and `os._exit()`):** Abrupt termination mid-write or
   mid-maintenance leaves stale lockfiles, torn manifests, or orphaned blobs unless
   publication is atomic and locks support instant dead-PID reclamation.

`fsqlite` encapsulates these mechanics once behind the `f2.0` specification
([docs/design-principles.md](../../../design-principles.md),
[docs/architecture.md](../../../architecture.md), and
[docs/format-spec.md](../../../format-spec.md)).

## Design

### Approach

Implementation proceeds in sequenced milestones with explicit verification gates before
freezing the full cross-language `f2.0` contract:

1. **Specification and conformance first (`conformance/`):** Encode the `f2.0`
   recognition states, observable CLI golden contract (`A23`, `C14`, `D6`, `D7`, `E7`,
   `E11`, `F2`), and all numbered Review A, C, D, E, and F concurrency, crash, mount,
   validation, and GC schedules (`A1`-`A18`, `A20`-`A23`, `A26`-`A27`, `C1`-`C17`,
   `D1`-`D8`, `E1`-`E14`, `F1`-`F10`) before implementing runtimes.
2. **Phase 2A (Narrow Local WAL Slice in Python) + Parallel Pre-Freeze Gates:** Deliver
   and dogfood the narrow Local `wal` + structural/deep Recognition + advisory `DirLock`
   + `seal()` + core CLI slice in pure Python first on real multi-server
     repository-cache workloads and cloud-agent NFS `$HOME` sandboxes.
     In parallel, before freezing Phase 2B and Phase 3:
   - build a small executable **state-machine protocol model** separating
     **visibility**, **durability**, and **acknowledgement** events to verify `A1`-`A2`,
     `A4`-`A8`, `C1` (all three durable-receipt-before-cleanup crash cuts),
     `C4`/`D1`/`D2`/`E1`/`E3`/`F9` (unified `sync_dir`-before-`unlink` publication
     preserving evidence on failure across `init.intent.json`, WAL baseline, and
     descriptor, adoption `sync_dir`, generation-1 `EEXIST` reconciliation, Branch B
     fresh-UUID rebuild with zero foreign cleanup, pre-/post-link adoption barriers, and
     the `blobs/.tmp-<uuid>` same-filesystem staging exception), `F1` (predecessor
     durability `sync_dir(commits/)` after validating observed parent head `N` before
     linking `commits/<N+1>.json` in ordinary writers and `inbox/` coalescing, keeping
     the post-link barrier, asserting a failed parent barrier leaves no child receipt
     and crash cuts preserve a complete surviving prefix), `F4` (exact
     `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding on
     reconciliation, validation, and GC preflight), `F6` (bounded `read_latest`
     revalidation on stale-cached-head `ENOENT` after offline GC before declaring
     `corrupt`), `E4`/`E6`/`E8` (unified ordered destructive `gc` under `locks/gc.lock/`
     with `read_latest` freshness, complete `1..H` receipt verification, and protected
     still-present retained history), `E5` (fast-path `inbox/` observed-snapshot length
     and SHA-256 verification), and `C10`/`D5` (`DirLock` post-rename sync recovery and
     staging protection), while keeping online concurrent destructive `snapshot` GC
     (`C6`, `D3`, `D4`) and online `wal` `CasBlobs` GC (`C2`, `D8`) explicitly deferred
     out of `f2.0`;
   - settle the **Node/macOS authoritative durability scope (`A17`/`D4`)** via the
     standalone feasibility probe (validating read-only `/sbin/mount` cached per
     `st_dev` and bundled libuv `fs.fsyncSync` error handling on injected `EIO` vs.
     `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`) or an explicitly recorded source-based
     scope narrowing prior to Phase 3 freeze.
3. **Phase 2B (Hybrid `blobs`, Lock-Free `snapshot`, and `inbox/` in Python):** Complete
   `blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`), `SnapshotStore`, `inbox/`,
   and unified ordered quiescent `gc` (`--apply --quiescent`) once the protocol model
   validates all `f2.0` invariants.
4. **Phase 3 (TypeScript, `packages/typescript`):** Implement the `f2.0` contract over
   Node built-in `node:sqlite` with zero runtime dependencies (scoped honestly by the
   `A17` macOS feasibility gate result) and verify bidirectional on-disk
   interoperability with Python.
5. **Phase 4 (Rust, `crates/fsqlite-core` and `crates/fsqlite`):** Deliver the native
   core library over `rusqlite` (`bundled` SQLite) and thin native CLI, verifying
   three-way interoperability across Python, TypeScript, and Rust.

Every operational capability lives in the core library first; the CLI only parses flags,
invokes library calls, formats output (`--json` or human text), and maps errors to exit
codes.

### Components

- `conformance/`: Language-neutral `f2.0` fixture trees for all six store recognition
  states, non-root `EACCES` permission probes, CLI golden vectors and `--json` schemas,
  and cross-process stress, crash-injection, `DirLock`, `CasBlobs`, and `seal()` harness
  specifications.
- `packages/python/`: Pure-Python `fsqlite` library (`src/fsqlite/`) and `fsqlite` CLI
  over stdlib `sqlite3`, managed with `uv`, `ruff`, `basedpyright`, and `pytest` (zero
  runtime dependencies, `py3-none-any` wheel).
  Modules split cleanly into `durability`, `mount`, `dirlock`, `wal` (`LocalStore`),
  `snapshot` (`SnapshotStore`), `blobs` (`CacheBlobs`, `CasBlobs`,
  `ProjectionManifest`), `inbox`, and `cli`.
- `packages/typescript/`: Pure-TypeScript `fsqlite` library and `fsqlite` CLI over Node
  `node:sqlite` (`>= 22.18.0 < 23 || ^24.0.0 || >= 26.0.0`), managed with `pnpm`,
  ESLint, Prettier, `tsc`, `tsdown`, `publint`, and `node:test` (zero runtime
  dependencies). Mirrors the Python module layout and `f2.0` semantics.
- `crates/fsqlite-core/`: Minimal Rust library crate over `rusqlite` (`bundled` SQLite)
  providing the full `f2.0` engine, Darwin `F_FULLFSYNC` durability helper, mount
  detection, `DirLock`, `blobs`, and `inbox`, with zero CLI dependencies (enforced in CI
  and audited with `cargo-deny`).
- `crates/fsqlite/`: Thin Rust CLI crate with a `[lib]` target exporting `run_process`
  and re-exporting `fsqlite-core`, plus a minimal binary entry point.

### Public API Surface

All three libraries expose the same conceptual operations using idiomatic language
naming and error types (detailed language conventions live in
[docs/polyglot-guidelines.md](../../../polyglot-guidelines.md)):

| Shared Operation | Python (`fsqlite`) | TypeScript (`fsqlite`) | Rust (`fsqlite_core`) |
| --- | --- | --- | --- |
| Open or create store (rejects `durability="cache"` + `blobs_mode="cas"` with `InvalidArgumentError`; fail closed on rejected cache roots by default; opt-in `allow_private_fallback` / `allow_memory_fallback`; exposes `effective_path`/`sharing_scope`) | `open_store(path, ..., allow_private_fallback=False, allow_memory_fallback=False)` | `openStore(path, { allowPrivateFallback?: boolean, allowMemoryFallback?: boolean, ... })` | `open_store(path, options)` |
| Single-invocation write (passes single-statement guarded `Tx` checking `!sqlite3_get_autocommit` / `in_transaction`, rejecting `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`, raw DB handles, and Python `executescript()` before execution without requiring `setAuthorizer` on Node 22; rolls back active transactions on failed revision bump or `COMMIT`, retiring unconfirmed connections, preserving constraint errors without retry, and skipping publication; validates `snapshot` parent `N` with exact filename binding + predecessor `sync_dir(commits/)` before `link(N+1)` + post-link `sync_dir(commits/)`, verifies base SHA-256 before `fn`, gates publication on recorded `COMMIT` success; retries lock acquisition only) | `store.write(fn)` | `store.write(fn)` | `store.write(\|tx\| ...)` |
| Opt-in replay-safe write (single-statement guarded `Tx`, predecessor `sync_dir(commits/)`, recorded-`COMMIT` gate, base checksum check, exact receipt filename binding; never retries constraint errors from failed bump/`COMMIT`; caller guarantees idempotency) | `store.write_retryable(fn)` | `store.writeRetryable(fn)` | `store.write_retryable(\|tx\| ...)` |
| Consistent read / freshness-probed latest read (passes single-statement guarded read-only `ReadTx` with `PRAGMA query_only = ON`, the same pre-execution rejection list including `ATTACH` and `SAVEPOINT`, and `!sqlite3_get_autocommit` / `in_transaction` invalidation across statements, errors, and callback return; 100% read-only on `snapshot`, zero lease writes; bounded `read_latest` revalidation on stale-cached-head `ENOENT` after offline GC before reporting `corrupt`) | `store.read(fn)` / `store.read_latest(fn)` | `store.read(fn)` / `store.readLatest(fn)` | `store.read(\|tx\| ...)` / `store.read_latest(\|tx\| ...)` |
| Warm RAM cache hook (single-tx snapshot over vacuum-invariant columns; reads `(epoch, revision, vacuum_state)` and bypasses fills/reuse while `vacuum_state != 0`) | `store.cached_projection(key, loader)` | `store.cachedProjection(key, loader)` | `store.cached_projection(key, loader)` |
| Online compaction (`PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` inspecting `(busy, log, checkpointed)`; `vacuum=True` sets `vacuum_state = 1` + pre-vacuum `epoch`, runs `VACUUM`, resets `vacuum_state = 0` + post-vacuum `epoch` + second `TRUNCATE`) | `store.compact(vacuum=False, ...)` | `store.compact({ vacuum?: boolean, ... })` | `store.compact(options)` |
| Atomic database-only immutable export (`sync_dir` before temp unlink; reports `has_external_blobs`) | `store.seal(dest, ...)` | `store.seal(dest, options)` | `store.seal(dest, options)` |
| Structural recognition (`O(1)` in DB bytes; `O(H)` in permanent receipts on `snapshot`) and deep verification (registry `creator_pid` check first; classifies `durability="cache"` + `blobs_mode="cas"` as `invalid`; all four `(deep, blobs)` combos; exact `<12-digit-version>-<attempt_id>.sqlite` receipt binding; `fsqlite_blob_refs` checked in `deep=True` for CAS; separates `IoError` vs `corrupt`) | `recognize_store(path)` / `validate_store(path, deep=False, blobs=False)` / `store.validate(deep=False, blobs=False)` | `recognizeStore(path)` / `validateStore(path, { deep?: boolean, blobs?: boolean })` / `store.validate(options)` | `recognize_store(path)` / `validate_store(path, options)` / `store.validate(options)` |
| Unified ordered garbage collection under `locks/gc.lock/` (Python keyword-only rejecting positional booleans before I/O; named options in TypeScript and Rust; defaults to `dry_run=True, quiescent=False`; `dry_run=False, quiescent=False` raises `QuiescenceRequiredError`; ONLY `dry_run=False, quiescent=True` deletes; requires `read_latest` freshness + complete `1..H` receipts with exact `<12-digit-version>-<attempt_id>.sqlite` binding, preflights HEAD `H`, still-present retained `< H` snapshots, and `fsqlite_blob_refs` -> computes live blob set -> retires excluded snapshots -> sweeps blobs; standalone blob sweep marks all still-present committed snapshots) | `store.gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` | `store.gc({ dryRun?: boolean, quiescent?: boolean, retain?: number })` | `store.gc(options)` |
| Read-only guest view (registry `creator_pid` check first; SQLite-coordinated or fails closed with `GuestReadRequiresExportError`) | `store.read_only_guest()` / `open_read_only_guest(path)` | `store.readOnlyGuest()` / `openReadOnlyGuest(path)` | `store.read_only_guest()` / `open_read_only_guest(path)` |
| Hybrid blobs (separated `blobs/cas/` and `blobs/cache/`, `blobs/.tmp-<uuid>` same-filesystem staging exception, persisted `blobs_mode` disallowing `durability="cache"` + `blobs_mode="cas"`, `fsqlite_blob_refs`, `ProjectionManifest` with lossless 5-field `(dev, ino, ctime_ns, size_bytes, mtime_ns)` storage using 8-byte BE unsigned `BLOB`s for `dev`/`ino` and exact 64-bit / Node `BigInt` values for sizes/timestamps plus verified pre-read source-clock lower bound for `racy` excluding arbitrary neighbor `mtime`s) | `store.blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) | `store.blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) | `store.blobs()` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) |
| Advisory coarse directory lock (atomic rename of `owner-<token>.json` dir; post-rename sync reconciliation by token; `unlink` + `rmdir` release; `locks/.tmp-*` collected only under `quiescent=True`) | `coarse_lock(path, ...)` / `DirLock` | `coarseLock(path, options)` / `DirLock` | `coarse_lock(path, options)` / `DirLock` |
| Append-only burst inbox (finite binary64 safe-integer `±(2^53 - 1)` JSON payloads rejecting binary64-rounded unsafe integers like `9007199254740991.5` and normalizing `-0` to `0`; predecessor `sync_dir(commits/)` before `link(N+1)` + post-link `sync_dir(commits/)` plus observed-snapshot length and SHA-256 verification against the receipt before fast-path unlink; preserve on error; `sync_dir(inbox/)`; replay-window pruning) | `store.inbox` (`enqueue`, `drain`) | `store.inbox` (`enqueue`, `drain`) | `store.inbox()` (`enqueue`, `drain`) |

### CLI Subcommand Contract

Every language package installs an `fsqlite` executable with identical flags, strict
JSON acceptance rules (including finite binary64 safe-integer `±(2^53 - 1)`
cross-language payloads rejecting binary64-rounded unsafe integers such as
`9007199254740991.5` and normalizing `-0` to `0`), complete normalized `--json` result
and error envelopes across every exit code `0`-`4` (emitting explicit `null` for
unavailable fields) across the full `--json` subcommand set (`info`, `validate`,
`stats`, `doctor`, `fsinspect`, `compact`, `gc`, `seal`), nondeterministic field
normalization (`A23`, `C14`, `E11`, including `mount.resolution_method` ->
`<RESOLUTION_METHOD>`), and exit codes (`0`, `1`, `2`, `3`, `4`) defined in
[docs/format-spec.md](../../../format-spec.md):

- `fsqlite info <path> [--json]`: run structural `recognize()` (`depth: "structural"`,
  `O(1)` in database byte size and `O(H)` in permanent receipt count on `snapshot`, 100%
  read-only on `snapshot`, classifying `durability="cache"` + `blobs_mode="cas"` as
  `invalid`), reporting `f2.0` metadata, `blobs_mode`, active engine, SQLite version,
  caller `user_version`, mount locality, `effective_path`, and `sharing_scope`
  (`"shared-local"`, `"process-private-disk"`, or `"process-memory"`).
- `fsqlite validate <path> [--deep] [--blobs] [--json]`: enforces all four explicit
  combinations: (1) default (`deep=False, blobs=False`) runs structural checks
  (`depth: "structural"`); (2) `--deep` (`deep=True, blobs=False`) verifies
  `application_id`, `fsqlite_meta(store_id)`, `quick_check`, `foreign_key_check`,
  permanent `commits/1..H` receipts (enforcing exact
  `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding), HEAD snapshot `H`
  plus all still-present historical snapshots `< H` (treating absent `< H` as legally
  reclaimed), and ALWAYS validates `fsqlite_blob_refs` structure and targets when
  `blobs_mode == "cas"` (`depth: "deep"`); (3) `--deep --blobs` requires
  `blobs_mode == "cas"` (failing with argument error `exit 1` otherwise) and
  additionally hashes every referenced `blobs/cas/` payload; (4) `--blobs` without
  `--deep` fails with argument error (`exit 1`). Strictly separates `IoError` /
  `SQLITE_IOERR` (`exit 1`) from `corrupt` (`exit 3`).
- `fsqlite stats <path> [--json]`: report database, WAL (against soft targets), and
  freelist sizes, page utilization, snapshot and permanent gap-free receipt counts, and
  `blobs/cas/` plus `blobs/cache/` tier metrics.
- `fsqlite doctor <path> [--json]`: audit mount locality (`local_locks` and
  `persistent`), patched SQLite version floor (`>= 3.51.3`), permissions, advisory lock
  health, and WAL or freelist status against soft targets (100% read-only on
  `snapshot`).
- `fsqlite fsinspect <path> [--json]`: strictly mount-only read-only OS mount-locality
  probe that ALWAYS returns `store: null` (including on an existing store directory; use
  `fsqlite info` for store inspection), succeeds with `exit 0` and zero writes on empty
  directories, non-existent child paths, and existing stores, and reports mount ID /
  visible mount point, `resolution_method` (validated and normalized as
  `<RESOLUTION_METHOD>` in goldens), `local_locks`, `persistent`, `effective_path`, and
  `sharing_scope`.
- `fsqlite compact <path> [--vacuum] [--json]`: default (`vacuum=False`) runs advisory
  `DirLock`-guarded `PRAGMA optimize;` BEFORE `PRAGMA wal_checkpoint(TRUNCATE);`
  inspecting `(busy, log, checkpointed)`; `--vacuum` adds pre-vacuum `epoch` rotation
  with `vacuum_state = 1` (crash safety), fail-closed `VACUUM`, immediate post-vacuum
  `epoch` rotation resetting `vacuum_state = 0` (closing the concurrent-reader and
  mid-`VACUUM` crash windows), and a second `PRAGMA wal_checkpoint(TRUNCATE);`.
- `fsqlite gc <path> [--apply] [--dry-run] [--quiescent] [--retain N] [--json]`:
  canonical flag matrix everywhere: bare `fsqlite gc <path>`, `--dry-run`, and
  `--quiescent` alone all preview (`dry_run=True`, zero deletions); `--apply` alone
  fails closed with `QuiescenceRequiredError` (`exit 1`); `--dry-run --apply` fails
  closed with `InvalidArgumentError` (`exit 1`); ONLY `--apply --quiescent` executes
  deletions. Under a single `locks/gc.lock/`, destructive `gc` runs ONE unified ordered
  procedure: require `read_latest` freshness and verify complete `commits/1..H` receipts
  (enforcing exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding) +
  `sync_dir(commits/)` + `sync_dir(snapshots/)` -> preflight HEAD `H`, still-present
  historical members of `max(1, H - retain + 1)..H` (distinguishing legally reclaimed
  `< H` history from damaged files or missing `H`), and `fsqlite_blob_refs` -> compute
  the live blob set -> durably retire excluded historical snapshots and final-name
  orphans via `snapshots/.trash/` -> sweep unreferenced `blobs/cas/` via `blobs/.trash/`
  and abandoned staging / `locks/.tmp-*` directories (aborting with zero deletions on
  any preflight failure; standalone blob sweep marks all still-present committed
  snapshots). Online concurrent destructive `snapshot` GC and online `wal` `CasBlobs` GC
  are explicitly deferred out of `f2.0` (`leases/` reserved).
- `fsqlite seal <path> <dest> [--json]`: atomically export an immutable, database-only
  single-file SQLite snapshot free of parent lock directories and WAL sidecars,
  surfacing `has_external_blobs` when external blobs are configured.

## Implementation Plan

### Phase 1: Language-Neutral `f2.0` Conformance Suite (`conformance/`)

- [ ] **Store recognition, initialization, and observable-parity fixtures (`A11`, `A13`,
  `A14`, `A22`, `A23`, `C4`, `C11`, `C13`, `C14`, `D1`, `D2`, `D6`, `E1`, `E3`, `E8`,
  `E10`, `E12`, `E14`, `F4`, `F9`):** Build language-neutral raw-byte directory fixtures
  under `conformance/fixtures/` covering all six recognition states (`not-a-store`,
  `invalid`, `unsupported`, `corrupt`, `in-flight`, `healthy`) across structural
  `recognize()` (`O(1)` in database byte size; `O(H)` in permanent receipt count on
  `snapshot`, `A22`, `E14`) and deep `validate(deep=True)` (reporting `depth`), strict
  JSON acceptance rejecting duplicate keys and decimal/exponent integer encodings
  (`A23`), cross-language finite binary64 safe-integer (`±(2^53 - 1)`) JSON payload
  profile rejecting binary64-rounded unsafe integers (such as `9007199254740991.5`)
  before callback entry, normalizing `-0` to `0`, and rejecting overflowing exponents
  (`E10`), `durability="cache"` + `blobs_mode="cas"` rejected as `InvalidArgumentError`
  on `init()` and `invalid` in `recognize()` (`E12`), unified create-only publication
  sequence (same-directory `O_CREAT | O_EXCL` temp file -> `sync_file` -> `close` ->
  `link` -> `sync_dir` BEFORE `unlink`, preserving evidence on any failed barrier)
  across `init.intent.json` (independent of `locks/init.lock/`, with
  `sync_dir(<store_dir>)` after intent adoption and crash tests before first byte,
  mid-write, post-link before `sync_dir`, and adopter first payload write, `C4`, `E3`),
  WAL `data.sqlite` baseline, and `fsqlite.json` descriptor asserting syscall order and
  inventory at each failed barrier (`F9`), generation-1 `EEXIST` receipt-first
  reconciliation enforcing exact `<12-digit-version>-<attempt_id>.sqlite` binding across
  own-win, proven-loser, and both mismatch directions preserving files and prohibiting
  replay (`D1`, `F4`), Branch B takeover dropping foreign cleanup and rebuilding with a
  fresh UUID under both orderings of A’s `link` and B’s rebuild (`E1`), pre-link and
  post-link takeover with `sync_dir(commits/)` and `sync_dir(<store_dir>)` barriers
  (`D2`, `A11`), SQLite `>= 3.51.3` admission against actual linked `libsqlite3`
  (`A14`), per-transaction `user_version <= handle.schema_version` rejection
  (`NewerSchemaError`) across live v1 handles through v2 migrations including snapshot
  retries (`A13`), `IoError` (`exit 1`, including `SQLITE_IOERR` during `quick_check`)
  separated from `corrupt` (`exit 3`) plus mandatory `fsqlite_blob_refs`
  structure/target validation in `--deep` when `blobs_mode == "cas"` (`C13`), all four
  `--deep`/`--blobs` flag combinations (`D6`), deep validation and `open_or_create`
  enforcing exact `<12-digit-version>-<attempt_id>.sqlite` receipt binding (`F4`) and
  accepting legally reclaimed `< H` snapshots (including reclaimed generation 1 once
  `H > 1`) while rejecting damaged present files or missing HEAD (`C11`, `E8`), and
  non-root `EACCES` permission probes gated by `make permission-bits`.
- [ ] **Portable CLI golden contract and keyword-only/named GC signatures (`A23`, `C14`,
  `D6`, `D7`, `E7`, `E11`, `F2`):** Author canonical CLI flag matrices (including all
  four `validate [--deep] [--blobs]` combinations and the exact
  `gc [--apply] [--dry-run] [--quiescent] [--retain N]` matrix where bare `gc`,
  `--dry-run`, and `--quiescent` alone preview with zero deletions, `--apply` alone
  returns `QuiescenceRequiredError`, `--dry-run --apply` returns `InvalidArgumentError`,
  and ONLY `--apply --quiescent` deletes, golden-testing actual on-disk inventory
  alongside JSON and exit code, `E7`), library GC signature tests asserting Python
  keyword-only `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`
  rejects both positional boolean orders (`gc(True, False)` and `gc(False, True)`)
  before I/O while TypeScript and Rust require named options (`F2`), complete normalized
  `--json` envelopes across every exit code `0`-`4` (with explicit `null` for
  unavailable fields, `C14`), strictly mount-only `fsinspect` success (`exit 0`, zero
  writes, `store: null` ALWAYS across empty directories, missing child paths, and
  existing stores, validating and normalizing `mount.resolution_method` to
  `<RESOLUTION_METHOD>`, `D7`, `E11`), explicit nondeterministic-field normalizers, and
  expected JSON/exit-code pairs under `conformance/cli/` for the consistent `--json`
  subcommand set (`info`, `validate`, `stats`, `doctor`, `fsinspect`, `compact`, `gc`,
  and `seal`) before using any implementation as an oracle.
- [ ] **Mount-locality, relocation, and durability barrier fixtures (`A16`, `A17`,
  `A21`, `C12`, `C15`):** Define Linux `/proc/self/mountinfo` hidden-child and mount-ID
  topology fixtures verifying `STATX_MNT_ID` against `/proc/self/mountinfo` field 1 and
  `STATX_MNT_ID_UNIQUE` strictly with `statmount(2)` (`C12`) plus `local_locks` vs.
  `persistent` classification (`tmpfs`/`ramfs` accepted for `durability="cache"` only,
  authoritative `snapshot` admitted on qualified persistent shared mounts, `A16`,
  `C12`), macOS APFS/NFS/FUSE mount admission and initial `EIO` vs.
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` durability fault injection for files and
  directories (`A17`), and cross-process relocation tests covering
  `sha256(utf8(canonical_path))[:32]`, `FSQLITE_LOCAL_CACHE_ROOT`,
  `$XDG_CACHE_HOME/fsqlite-cache`, strict `0700` `fstat`, fail-closed rejected roots by
  default, explicit `allow_private_fallback=True` (`"process-private-disk"`, never
  `"shared-local"`) tested across two processes against rejected roots (`C15`), and
  opt-in `allow_memory_fallback=True` (`"process-memory"`, `A21`).
- [ ] **Cross-process `wal` concurrency, guest-read, compaction, and thread/`fork()`
  harness specs (`A3`, `A12`, `A15`, `A20`, `A26`, `C3`, `C7`, `C8`, `C9`, `E2`, `E13`,
  `F3`, `F5`, `F10`):** Specify multi-server stress and interleaving schedules covering:
  - `read_only_guest()` under concurrent atomic two-table commit + `TRUNCATE` and
    main+WAL checkpoint races allowing only a committed pair or
    `GuestReadRequiresExportError` (`A3`);
  - single-invocation `write(fn)` vs.
    opt-in `write_retryable(fn)` under forced post-callback conflicts asserting exact
    invocation counts and one committed result, plus same-connection `SQLITE_LOCKED`
    handling (`A12`);
  - single-statement guarded `Tx` checking `!sqlite3_get_autocommit` / `in_transaction`
    before every statement, revision bump, and `COMMIT` while rejecting `ATTACH`,
    `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT` (including nested ORM
    `SAVEPOINT item` / `ROLLBACK TO item`), `RELEASE`, raw DB handles, and Python
    `executescript()` before execution across all three bindings including the Node 22
    floor without `setAuthorizer` (`C3`, `E13`, `F5`, `F10`), asserting unchanged
    `database_list` after rollback and handle reuse, tested with caught
    `INSERT OR ROLLBACK`, trigger `RAISE(ROLLBACK)` followed by an `UPDATE`, and failing
    multi-statement scripts requiring `TransactionAbortedError` and zero committed rows
    or revision changes, plus failed revision bump or `COMMIT` while SQLite still holds
    an active transaction (such as deferred foreign-key `SQLITE_CONSTRAINT_FOREIGNKEY`
    under `DEFERRABLE INITIALLY DEFERRED`) asserting `ROLLBACK` if active (or connection
    retirement if unconfirmed), preserved underlying constraint error without retrying
    the callback (even in `write_retryable()`), unchanged rows and revision, and
    immediate reuse by another writer (`F3`);
  - single-statement guarded read-only `ReadTx` (`PRAGMA query_only = ON`) enforcing the
    exact same pre-execution rejection list including `ATTACH` and nested
    `SAVEPOINT`/`ROLLBACK TO` (`F5`, `F10`, asserting unchanged `database_list` after
    rollback and handle reuse), rejecting DML and DDL inside `read()` with
    `ReadOnlyTransactionError`, and extending `!sqlite3_get_autocommit` /
    `in_transaction` invalidation across statements, execution/iteration errors, and
    callback return (tested under SQLite heap allocation failure asserting permanent
    invalidation with `TransactionAbortedError` on both next SQL and caught-error
    immediate return, preventing mixed snapshots, `C9`, `E2`);
  - `cached_projection` single-transaction rows plus `(epoch, revision, vacuum_state)`
    strictly over vacuum-invariant columns (explicit PKs and column values, never
    implicit `rowid`s), same- and cross-connection `compact(vacuum=True)` pre- and
    post-vacuum `epoch` rotations setting/clearing `vacuum_state` (`1`/`0`), and crash
    mid-`VACUUM` proving cache fills and reuse stay bypassed while `vacuum_state != 0`
    (`A15`, `C7`);
  - soft WAL targets with pinned readers growing `-wal`, `compact(vacuum=False)` running
    `PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` and inspecting
    `(busy, log, checkpointed)`, and post-`VACUUM` second `TRUNCATE` (`A20`);
  - whole-callback thread ownership, registry-level `creator_pid == os.getpid()` check
    before locks or SQLite at every path-based entry point (forking during a parent
    transaction and verifying prompt `HandleOwnershipError` on `recognize_store`,
    `open_store`, and `open_read_only_guest`), and raw-FD close-drops-lock regressions
    (`A26`, `C8`).
- [ ] **Cross-process `snapshot` CAS, shared-mount coherence, local staging, `inbox/`,
  and quiescent GC harness specs (`A1`, `A2`, `A7`, `A8`, `A9`, `C1`, `C5`, `C6`, `C11`,
  `C17`, `D1`, `D2`, `D3`, `D4`, `E1`, `E3`, `E4`, `E5`, `E6`, `E7`, `E8`, `E10`, `E13`,
  `F1`, `F2`, `F3`, `F4`, `F5`, `F6`, `F9`, `F10`):** Define interleaving and `SIGKILL`
  schedules covering:
  - predecessor durability in ordinary `snapshot` writers and `inbox/` coalescing
    (`sync_dir(commits/)` after validating observed parent head `N` and BEFORE linking
    `commits/<N+1>.json`, keeping the post-link barrier, asserting a failed parent
    barrier leaves no child receipt and crash-cutting Writer A after linking 2 and
    Writer B after linking 3 to assert a complete surviving prefix, `F1`);
  - superseded winning commit returning `N+1` without deletion or replay when head
    advances to `N+2` (`A1`);
  - `EEXIST` reconciliation enforcing exact `<12-digit-version>-<attempt_id>.sqlite`
    receipt filename binding across both generation 1 and later generations (only a
    valid receipt naming both a distinct `attempt_id` AND a distinct payload proves
    loss; testing both mismatch directions on a lost `link` reply to verify all files
    are preserved and replay is prohibited, `F4`), Branch B fresh-UUID rebuild with zero
    cleanup of other attempts (`E1`), unified `sync_dir`-before-`unlink` publication
    across `init.intent.json`, baseline, and descriptor (`E3`, `F9`), lost `link`
    replies, unreadable destinations, and post-link sync failures raising
    `CommitOutcomeUnknownError` while preserving files (`A2`, `D1`, `D2`);
  - unmodified private local base-copy SHA-256 verification against
    `parent_receipt.sha256` before invoking user code (including reflinks), injecting a
    same-size byte alteration and requiring zero callback execution or publication
    (`C5`), single-statement guarded `Tx` rejecting `ATTACH` and nested `SAVEPOINT` /
    `ROLLBACK TO` before execution (asserting zero second-database side effects on a CAS
    conflict, `F5`, `F10`), failed revision bump or `COMMIT` (such as deferred FK
    `SQLITE_CONSTRAINT_FOREIGNKEY`) rolling back active transactions (retiring
    unconfirmed connections), preserving constraint errors without retry, and skipping
    snapshot publication (`F3`), and gating snapshot publication strictly on recorded
    `COMMIT` success (`E13`);
  - permanent gap-free `commits/1..H` receipts from generation 1 (`C17`), 100% read-only
    `read()` and `read_latest()` with zero lease files written (`leases/` reserved),
    stale empty listings, cached negative lookups, bounded `read_latest` revalidation on
    stale-cached-head `ENOENT` after offline GC (testing reader R with cached head `42`
    and cached negative lookup for `43` resuming after `retain=1` GC retires `42`, plus
    a true missing current head `43` still reporting `corrupt` and bounded inability to
    establish freshness reported separately, `F6`), and scoped two-host NFSv4.1
    coherence qualification (`A7`);
  - unified ordered quiescent GC under one `locks/gc.lock/` (Python keyword-only
    `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` rejecting
    positional booleans before I/O, named options in TS/Rust, `--apply --quiescent`,
    where bare `gc`, `--dry-run`, and `--quiescent` alone preview, `--apply` alone
    returns `QuiescenceRequiredError`, and `--dry-run --apply` returns
    `InvalidArgumentError`, `E7`, `F2`), requiring `read_latest` freshness and complete
    `commits/1..H` verification with exact `<12-digit-version>-<attempt_id>.sqlite`
    receipt binding (rejecting malformed receipts with zero deletions, `F4`, and tested
    with independently cached directories and negative lookups after commit `H`
    finishes, `E6`) + `sync_dir(commits/)` + `sync_dir(snapshots/)`, preflighting HEAD
    `H`, still-present historical members of `max(1, H - retain + 1)..H` (testing
    `1 -> 2 -> 1` retention growth without a new commit and distinguishing legally
    reclaimed `< H` history from damaged files or missing `H`, `E8`), and
    `fsqlite_blob_refs` -> computing live blob set -> durably retiring excluded `< H`
    snapshots and final-name orphans -> sweeping `blobs/cas/` (testing crash between
    retirement and blob sweep so `validate --deep --blobs` passes, invalid retained
    registry leaving inventory unchanged, and standalone blob sweep marking all
    still-present committed snapshots, `E4`), while keeping online concurrent
    destructive `snapshot` GC deferred out of `f2.0` (`A8`, `C1`, `C6`, `C11`, `D3`,
    `D4`);
  - local private SQLite staging verifying zero SQLite lock-manager calls on shared
    mounts (`A9`), plus `inbox/` coalescing enforcing the finite binary64 safe-integer
    (`±(2^53 - 1)`) JSON payload profile (rejecting binary64-rounded unsafe integers
    such as `9007199254740991.5` before callback entry and normalizing `-0` to `0`,
    `E10`) and covering all `C1`, `E5`, and `F1` crash/tamper cuts (predecessor
    `sync_dir(commits/)` before linking `N+1`, post-link `sync_dir(commits/)` before
    post-commit unlink, `sync_dir(commits/)` plus observed-snapshot length and SHA-256
    verification against the same receipt before fast-path unlink raising
    `CorruptStoreError` and leaving inputs queued on tamper even when length and
    `quick_check` pass, preserving inputs on error, `sync_dir(inbox/)` on every cleanup
    path, and pruning `fsqlite_inbox_applied` only after durable `inbox/` absence plus a
    bounded replay window).
- [ ] **Advisory `DirLock`, `blobs`, and `seal()` harness specs (`A4`, `A5`, `A6`,
  `A10`, `A18`, `A27`, `C2`, `C5`, `C10`, `C16`, `D5`, `D8`, `E4`, `E7`, `E9`, `E12`,
  `F2`, `F7`, `F8`, `F9`):** Specify black-box tests covering:
  - `DirLock` delayed second reclaimer racing a fresh owner, holder suspended past TTL,
    atomic rename of `locks/.tmp-<token>/owner-<token>.json`, one-shot post-rename
    `sync_dir(locks/)` error reconciliation by `token` with token-scoped `unlink` +
    `rmdir` proving another contender acquires while the original process stays alive
    (`C10`), waiter paused across rename proving `locks/.tmp-*` is left untouched online
    and collected only under `quiescent=True` (`D5`), and `--apply --quiescent` /
    keyword-only `gc` gate for all destructive GC (`A4`, `E7`, `F2`);
  - canonical cross-language wire units (`boot_id` / `kern.bootsessionuuid`, Linux
    `pid_namespace`, `pid_start` + `pid_start_unit`, `fs_now`), nonzero-subsecond golden
    vectors, and live foreign-runtime contention before genuine PID reuse (`A18`);
  - `CasBlobs` disallowance with `durability="cache"` (`InvalidArgumentError` on
    `init()`, `invalid` in `recognize()`, `E12`), the explicit `blobs/.tmp-<uuid>`
    same-filesystem staging exception with dual-path durability on new `link()` and
    `EEXIST` hits, shard and parent barriers, pointer-last retention, and failed-barrier
    evidence preservation (`A6`, `F9`), protected-DB verification before marking live
    references (`C5`), unified ordered cross-language quiescent `CasBlobs` GC (`--apply
    --quiescent` under `locks/gc.lock/`; bare `gc`, `--dry-run`, and `--quiescent` alone
    preview; `--apply` alone raises `QuiescenceRequiredError`; `--dry-run --apply`
    raises `InvalidArgumentError`; online `wal` `CasBlobs` GC deferred out of `f2.0`
    pending `C2` and `D8`) using persisted `blobs_mode` and `fsqlite_blob_refs` (one
    live hash, one orphan, malformed/missing registry leaving inventory unchanged with
    zero deletions, inter-phase crash recovery, and standalone sweep marking all
    still-present committed snapshots, `E4`, `E7`), separated `blobs/cas/` vs.
    `blobs/cache/`, and database-only `seal()` (`sync_dir` before temp unlink, `F9`)
    reporting `has_external_blobs` plus root-exclusion negative checks (`A5`, `A10`);
  - `ProjectionManifest` source-file replacement between read/hash and index verifying
    pre/post `stat` stability retry (`A27`), lossless 5-field identity storage
    (`dev`/`ino` as 8-byte big-endian unsigned `BLOB`s and exact 64-bit / Node `BigInt`
    for `size_bytes`/`mtime_ns`/`ctime_ns`, round-tripping adjacent nanoseconds and both
    sides of `2^63` across Python, TypeScript, and Rust, `F8`), and verified pre-read
    source-clock lower bound for `racy` evaluation excluding arbitrary neighbor file
    `mtime`s (tested with a two-second source/store clock offset, a future-dated
    neighbor file `mtime` in the delayed-rescan fixture asserting both digest and
    derived rows change, timestamp-preserving rename, and same-size in-place restore,
    `C16`, `E9`, `F7`).
- [ ] **Adapter runner contract:** Document and provide the minimal driver contract so
  Python, TypeScript, and Rust execute the same conformance corpus directly from
  `make check`.

### Phase 2A: Narrow Local WAL Slice and Dogfooding (`packages/python`)

Deliver, dogfood, and harden the narrow local-WAL operational slice before implementing
the snapshot and blob layers:

- [ ] **Scaffold `packages/python` with `simple-modern-uv` practices:** Initialize
  `src/fsqlite/`, `pyproject.toml`, `uv.toml` (`exclude-newer = "14 days"`,
  `no-build = true`), committed `uv.lock`, `ruff`, `basedpyright`, and `pytest` with
  zero runtime dependencies and a pure-Python `py3-none-any` wheel.
  Activate `python-check` and `python-fix` in [Makefile](../../../../Makefile), wire
  Python matrix jobs in `.github/workflows/ci.yml`, and add the `uv` ecosystem with a
  14-day cooldown in `.github/dependabot.yml`.
- [ ] **Implement durability, mount detection, and advisory `DirLock`:** Build strict OS
  durability (`F_FULLFSYNC` -> `F_BARRIERFSYNC (85)` -> `fsync` falling through only on
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`, never masking `EIO`), read-only `mount`
  detection (Linux `STATX_MNT_ID` for `/proc/self/mountinfo` field 1,
  `STATX_MNT_ID_UNIQUE` strictly for `statmount(2)`, or visible parent-ID topology,
  `local_locks` vs. `persistent`, macOS `statfs`, `FSQLITE_LOCAL_CACHE_ROOT` +
  `$XDG_CACHE_HOME/fsqlite-cache` + `sha256(utf8(canonical_path))[:32]`, strict `0700`
  `fstat`, fail-closed rejected cache roots by default, `effective_path`/`sharing_scope`
  with opt-in `allow_private_fallback=True` and `allow_memory_fallback=True`), and
  advisory `DirLock` (`locks/.tmp-<token>/owner-<token>.json` atomic rename, post-rename
  `sync_dir(locks/)` token reconciliation and release, canonical wire units, `unlink` +
  `rmdir` release, quiescent-only `locks/.tmp-*` cleanup, cancellable polling).
- [ ] **Implement structural/deep recognition, `LocalStore` (`wal`), and `seal()`:**
  Build `locks/init.lock/` + unified staging/`sync_file`/`close`/`link`/`sync_dir`-
  before-`unlink` publication (preserving evidence on failed barriers) across
  `init.intent.json` (plus `sync_dir(<store_dir>)` on intent adoption, `E3`), WAL
  `data.sqlite` baseline (`fsqlite_meta(store_id)`), and `fsqlite.json` descriptor
  (`F9`), `durability="cache"` + `blobs_mode="cas"` rejection (`E12`), structural
  `recognize()` (`O(1)` in DB bytes) vs.
  deep `validate(deep=True)` (all four `--deep`/`--blobs` combos, `IoError` vs.
  `corrupt`, complete normalized JSON envelopes across exits `0`-`4`, strictly
  mount-only `fsinspect` with `store: null` always and `<RESOLUTION_METHOD>`
  normalization, `E11`), mandatory patched SQLite `>= 3.51.3` admission
  (`UnsupportedSqliteVersionError`), hardened WAL PRAGMAs with soft targets,
  single-invocation `write()` plus opt-in `write_retryable()` passing single-statement
  guarded `Tx` (`!sqlite3_get_autocommit` / `in_transaction`, `TransactionAbortedError`,
  rejecting `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`,
  `RELEASE`, raw DB handles, and Python `executescript()` before execution, `E13`, `F5`,
  `F10`, and rolling back active transactions on failed revision bump or `COMMIT` such
  as deferred FK `SQLITE_CONSTRAINT_FOREIGNKEY` while retiring unconfirmed connections
  and preserving constraint errors without retry, `F3`), `read()` passing
  single-statement guarded read-only `ReadTx` (`PRAGMA query_only = ON`, the same
  pre-execution rejection list including `ATTACH`, `ReadOnlyTransactionError`, and
  permanent `!sqlite3_get_autocommit` / `in_transaction` invalidation across statements,
  errors, and callback return, `E2`, `F5`, `F10`), per-process connection registry with
  whole-callback thread ownership and `creator_pid` post-`fork()` checks before locks or
  SQLite at every path-based entry point (`HandleOwnershipError`), per-transaction
  `user_version <= handle.schema_version` checks, `(epoch, revision, vacuum_state)`
  single-tx `cached_projection` strictly over vacuum-invariant columns bypassing cache
  fills/reuse while `vacuum_state != 0`, `compact(vacuum=False)` (`PRAGMA optimize;`
  before `PRAGMA wal_checkpoint(TRUNCATE);` inspecting `(busy, log, checkpointed)`, plus
  pre- and post-vacuum `epoch` rotations with `vacuum_state = 1`/`0` and post-vacuum
  second `TRUNCATE`), SQLite-coordinated `read_only_guest()` (failing closed with
  `GuestReadRequiresExportError`), and atomic database-only `seal()` (`sync_dir` before
  temp unlink, `F9`).
- [ ] **Wire core CLI slice and dogfood early:** Expose `info`, `validate` (with all
  four `--deep`/`--blobs` combos), `stats`, `doctor`, `fsinspect` (strictly mount-only
  with `store: null` always and `<RESOLUTION_METHOD>` normalization), `compact`, and
  `seal`, pass the Phase 2A subset of `conformance/`, and dogfood immediately on real
  multi-server repository-cache workloads (50k-row descending backfills and cloud-agent
  NFS `$HOME` cache relocation).

### Parallel Pre-Freeze Gates (Before Phase 2B and Phase 3 Freeze)

Run both gates in parallel with Phase 2A dogfooding before freezing the multi-writer
snapshot protocol and TypeScript macOS contract:

- [ ] **Executable state-machine protocol model (`A1`-`A2`, `A4`-`A8`, `C1`, `C4`,
  `C10`, `D1`, `D2`, `D5`, `E1`, `E3`, `E4`, `E5`, `E6`, `E8`, `F1`, `F4`, `F6`,
  `F9`):** Build a small state-machine model explicitly separating **visibility**,
  **durability**, and **acknowledgement** events and exhaustively checking interleavings
  for `F1` predecessor durability (`sync_dir(commits/)` after validating observed parent
  head `N` before linking `commits/<N+1>.json` across ordinary writers and `inbox/`
  coalescing, keeping the post-link barrier, crash-cutting the schedule to assert the
  complete surviving prefix and verifying a failed parent barrier leaves no child
  receipt), irrevocable snapshot CAS (`A1`-`A2`) with exact
  `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding (`F4`), bounded
  `read_latest` revalidation on stale-cached-head `ENOENT` after offline GC (`F6`), all
  `C1` and `E5` durable-receipt-before-cleanup crash and tamper cuts (`inbox/`
  post-commit unlink, fast-path `inbox/` observed-snapshot length and SHA-256
  verification + `sync_dir`, `retain=1` GC vs.
  unsynced HEAD, and `fsqlite_inbox_applied` pruning), unified
  `sync_dir`-before-`unlink` publication (preserving evidence on failed barriers) across
  `init.intent.json` (+ adoption `sync_dir`), WAL baseline, and `fsqlite.json`
  descriptor plus the `blobs/.tmp-<uuid>` same-filesystem staging exception (`C4`, `D1`,
  `D2`, `E1`, `E3`, `F9`), unified ordered destructive `gc` under `locks/gc.lock/` with
  `read_latest` freshness, complete `commits/1..H` verification, protected still-present
  retained history across `1 -> 2 -> 1`, and inter-phase crash recovery (`E4`, `E6`,
  `E8`), advisory `DirLock` handoff, post-rename sync failure, and staging protection
  (`A4`, `C10`, `D5`), `CasBlobs` deduplication durability (`A6`), and permanent
  gap-free `commits/1..H` discovery (`A7`, `C17`). Online concurrent destructive
  `snapshot` GC (`C6`, `D3`, `D4`) and online `wal` `CasBlobs` GC (`C2`, `D8`) remain
  explicitly deferred out of `f2.0` until a future protocol model proves them safe.
- [ ] **Node/macOS authoritative durability scope (`A17`/`D4`):** Either run standalone
  Node 22.18+ and 24.x probes on macOS testing (a) read-only `/sbin/mount` cached per
  `st_dev` across APFS, NFS, and FUSE mounts, and (b) bundled libuv `fs.fsyncSync`
  behavior under injected initial `EIO` vs.
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` for files and directories to verify an
  approved zero-native-dependency runtime mechanism, or adopt source-based narrowing of
  Node/macOS authoritative support as a deliberate scope option.
  Record the Phase 3 scope decision explicitly before freezing Phase 3.

### Phase 2B: Hybrid `blobs`, Lock-Free `snapshot`, and `inbox/` (`packages/python`)

- [ ] **Implement `blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`):** Build
  separated `blobs/cas/` and `blobs/cache/` trees, persisted `blobs_mode` in
  `fsqlite.json` (disallowing `durability="cache"` + `blobs_mode="cas"`, `E12`),
  transactional `fsqlite_blob_refs` registry (always validated structurally under
  `validate --deep`), `ProjectionManifest` pre/post `stat` stability retry (`A27`),
  lossless 5-field `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage
  (`dev`/`ino` as 8-byte big-endian unsigned `BLOB`s and exact 64-bit integer paths for
  `size_bytes`/`mtime_ns`/`ctime_ns`, `F8`), and verified pre-read source-clock lower
  bound for `racy` evaluation excluding arbitrary neighbor `mtime`s (`C16`, `E9`, `F7`),
  `CasBlobs` dual-path durability with the explicit `blobs/.tmp-<uuid>` same-filesystem
  staging exception (`A6`, `F9`) and retained temp until post-commit, unified ordered
  quiescent GC under `locks/gc.lock/` (Python keyword-only
  `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`, `--apply
  --quiescent`, preflighting all retained DBs and registries -> computing live blob set
  -> durably retiring excluded snapshots -> sweeping blobs; standalone blob sweep marks
  all still-present committed snapshots; online `wal` `CasBlobs` GC deferred out of
  `f2.0`, `A5`/`A10`/`C2`/`C5`/`D8`/`E4`/`E7`/`F2`), and database-only `seal()`
  `has_external_blobs` warnings.
- [ ] **Implement `SnapshotStore` (`snapshot`) and `inbox/`:** Build `locks/init.lock/`
  + unified `sync_dir`-before-`unlink` publication across `init.intent.json` (+ adoption
    `sync_dir`), generation-1 receipt, and `fsqlite.json` (`E3`, `F9`), generation-1
    receipt-first `EEXIST` reconciliation enforcing exact
    `<12-digit-version>-<attempt_id>.sqlite` binding (`F4`), Branch B fresh-UUID rebuild
    with zero foreign cleanup (`E1`), and pre-/post-link adoption barriers (`C4`, `D1`,
    `D2`), explicit predecessor durability (`sync_dir(commits/)` after validating
    observed parent head `N` before linking `commits/<N+1>.json` across ordinary writers
    and `inbox/` coalescing, keeping the post-link barrier, `F1`), local private SQLite
    staging (`journal_mode=DELETE`, verifying unmodified base-copy SHA-256 against
    `parent_receipt.sha256` before user code including reflinks, passing
    single-statement guarded `Tx` rejecting
    `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/ `SAVEPOINT`/`RELEASE`/raw
    handles/`executescript()` before execution, rolling back active transactions and
    skipping publication on failed revision bump or `COMMIT`, gating publication on
    recorded `COMMIT` success, closed before destination transfer, `A9`, `C3`, `C5`,
    `E13`, `F3`, `F5`, `F10`), irrevocable `link(2)` CAS commit manifests (`attempt_id`,
    `parent_snapshot`, exact `<12-digit-version>-<attempt_id>.sqlite` binding,
    `CommitOutcomeUnknownError`, `A1`-`A2`, `F4`), permanent gap-free `commits/1..H`
    receipts from generation 1 (`C17`), 100% read-only `read()` / `read_latest()`
    passing single-statement guarded `ReadTx` (`E2`, `F5`, `F10`) with empty-listing
    probe, bounded `read_latest` revalidation on stale-cached-head `ENOENT` after
    offline GC (`F6`), and zero lease writes (`leases/` reserved, `A7`, `C9`), unified
    ordered quiescent GC under `locks/gc.lock/` (Python keyword-only
    `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`, `--apply
  --quiescent`, `read_latest` freshness + complete `commits/1..H` verification with
    exact filename binding + `sync_dir`, preflighting HEAD `H`, still-present retained
    `< H` snapshots, and `fsqlite_blob_refs` before retiring excluded snapshots,
    final-name orphans, `blobs/cas/`, and abandoned `locks/.tmp-*`, `A8`, `C1`, `C11`,
    `D5`, `E4`, `E6`, `E7`, `E8`, `F2`, `F4`), and optional append-only `inbox/`
    coalescing enforcing safe-integer binary64 JSON payloads (rejecting binary64-rounded
    unsafe integers like `9007199254740991.5` and normalizing `-0` to `0`, `E10`),
    predecessor `sync_dir(commits/)` before linking `N+1` (`F1`), post-link
    `sync_dir(commits/)` before post-commit unlink, `sync_dir(commits/)` plus
    observed-snapshot length and SHA-256 verification before fast-path unlink (`E5`),
    input preservation on error, `sync_dir(inbox/)`, and replay-window pruning (`C1`).
- [ ] **Wire `gc` CLI, pass full conformance, and run validation benchmarks:** Pass 100%
  of `conformance/` (all Review A, C, D, E, and F schedules), run packed-wheel smoke
  tests (`uvx --isolated --no-build`), and run dedicated correctness and performance
  passes measuring local WAL latency, cold/warm recognition bytes read (`O(1)` in
  database byte size, `A22`), cold discovery latency at fixed database size as `H` grows
  (`O(H)` in permanent receipt count, `E14`), and 50k-row backfill compaction against
  design targets.

### Phase 3: TypeScript Package and CLI (`packages/typescript`, `fsqlite`)

- [ ] **Scaffold `packages/typescript` with hardened `pnpm` config:** Initialize
  `packages/typescript/package.json`, `pnpm-workspace.yaml` (enforcing
  `minimumReleaseAge: 20160`, `minimumReleaseAgeStrict: true`, `strictDepBuilds: true`,
  `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, and explicit `allowBuilds`
  denials), committed `pnpm-lock.yaml`, ESLint, Prettier, `tsc`, `tsdown`, `publint`,
  and `node:test`. Target Node `>= 22.18.0 < 23 || ^24.0.0 || >= 26.0.0` built-in
  `node:sqlite` (verifying actual linked SQLite `>= 3.51.3`) with zero runtime
  dependencies, honoring the Phase 3 `A17`/`D4` macOS scope decision.
  Activate `ts-check` and `ts-fix` in [Makefile](../../../../Makefile), add Node CI jobs
  to `.github/workflows/ci.yml`, and add `npm` to `.github/dependabot.yml`.
- [ ] **Implement full `f2.0` TypeScript library and thin CLI:** Port `durability`,
  `mount` (including Linux `STATX_MNT_ID` / `statmount(2)` or visible topology and
  cached read-only `/sbin/mount` per `st_dev` on macOS), advisory `dirlock`, `wal`
  (`LocalStore` with single-statement guarded `Tx`/`ReadTx` rejection compatible with
  Node 22 without `setAuthorizer`, `F5`/`F10`), `snapshot` (`SnapshotStore`), `blobs`
  (`CacheBlobs`, `CasBlobs`, `ProjectionManifest` using Node `BigInt` stats and SQLite
  `BigInt` reads for exact 64-bit timestamps/sizes plus 8-byte big-endian unsigned
  `BLOB`s for `dev`/`ino`, `F8`), `inbox`, named-option `gc`, and the thin `fsqlite` CLI
  with observable API, complete normalized JSON envelopes across exits `0`-`4`, and
  exit-code parity against `conformance/`.
- [ ] **Pass conformance, tarball smoke test, and Python/TypeScript interop:** Pass 100%
  of `conformance/` (all schedules `A1`-`A18`, `A20`-`A23`, `A26`-`A27`, `C1`-`C17`,
  `D1`-`D8`, `E1`-`E14`, `F1`-`F10`), add a `pnpm pack` clean-install and `publint`
  smoke test, and add automated bidirectional Python and TypeScript on-disk
  interoperability tests covering concurrent `wal` reads and writes, `snapshot` CAS
  races, `ProjectionManifest` lossless round-trips (adjacent nanoseconds and both sides
  of `2^63`, `F8`), cross-language unified quiescent `CasBlobs` GC
  (`--apply --quiescent`) via `fsqlite_blob_refs` after publisher exit, live
  foreign-runtime `DirLock` contention and dead-PID reclaim, and `seal()`.

### Phase 4: Rust Core Crate and Native CLI (`crates/fsqlite-core`, `crates/fsqlite`)

- [ ] **Scaffold Cargo workspace and audit gates:** Create root `Cargo.toml`, committed
  `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, and `deny.toml`
  (`cargo-deny`). Add a per-worktree `target-owner` stamp guard in
  [Makefile](../../../../Makefile), activate `rust-check`, `rust-fix`, and `rust-audit`,
  add CI jobs for stable, MSRV, and `--no-default-features`, and add `cargo` to
  `.github/dependabot.yml`.
- [ ] **Implement `fsqlite-core` and thin `fsqlite` CLI:** Build `crates/fsqlite-core`
  over `rusqlite` (`bundled` SQLite `>= 3.51.3`) with the full `f2.0` feature set
  (including strict Darwin `F_FULLFSYNC -> F_BARRIERFSYNC (85) -> fsync` never masking
  `EIO`, `statfs`, Linux `STATX_MNT_ID` / `statmount(2)` / visible mount-ID topology,
  single-statement guarded `Tx`/`ReadTx`, named `gc` options, and lossless
  `ProjectionManifest` 5-field identity storage) and CI-verified zero CLI dependencies.
  Build `crates/fsqlite` with a `[lib]` target exporting `run_process` and re-exporting
  `fsqlite-core`, behind a minimal binary `main.rs`.
- [ ] **Pass conformance, crate packaging checks, and three-way interop:** Pass 100% of
  `conformance/` (all schedules `A1`-`A18`, `A20`-`A23`, `A26`-`A27`, `C1`-`C17`,
  `D1`-`D8`, `E1`-`E14`, `F1`-`F10`), verify `cargo package --locked`, and pass
  three-way Python, TypeScript, and Rust cross-language interoperability tests
  exercising shared `wal` stores, `snapshot` CAS races, `ProjectionManifest` lossless
  5-field round-trips (`F8`), cross-language unified quiescent `CasBlobs` GC
  (`--apply --quiescent`) via `fsqlite_blob_refs`, live foreign-runtime `DirLock`
  handoff, `inbox/` draining, and `seal()`.

## Testing Strategy

- **Unit, property/fuzz, and strict-JSON tests (`A13`, `A14`, `A16`, `A18`, `A22`,
  `A23`, `C11`-`C17`, `D6`, `D7`, `E7`, `E8`, `E9`, `E10`, `E11`, `E12`, `E14`, `F2`,
  `F4`, `F7`, `F8`, `F10`):** Cover strict `fsqlite.json` parsing (rejecting duplicate
  keys, non-integer numeric encodings, and disallowed `durability="cache"` +
  `blobs_mode="cas"`), cross-language finite binary64 safe-integer (`±(2^53 - 1)`) JSON
  payload acceptance rejecting binary64-rounded unsafe integers (such as
  `9007199254740991.5`) before callback entry, normalizing `-0` to `0`, and rejecting
  overflowing exponents (`E10`), Python keyword-only
  `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` rejecting
  positional booleans before I/O alongside named TS/Rust options (`F2`), structural
  (`O(1)` in database byte size; `O(H)` in permanent receipt count on `snapshot`, `E14`)
  vs. deep recognition (`depth` reporting, all four `--deep`/`--blobs` combinations,
  exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding, `F4`,
  mandatory `fsqlite_blob_refs` validation in `--deep` for CAS, `IoError` vs.
  `corrupt`, legally reclaimed `< H` history including reclaimed generation 1 on
  `open_or_create` vs.
  damaged files or missing HEAD, `E8`, complete normalized JSON envelopes across exits
  `0`-`4`, canonical `gc` flag matrix with inventory assertions, `E7`, and strictly
  mount-only `fsinspect` with `store: null` always and `<RESOLUTION_METHOD>`
  normalization across empty dir, missing child, and existing store, `E11`), Linux
  `STATX_MNT_ID` vs. `STATX_MNT_ID_UNIQUE` (`statmount(2)`) / hidden-child topology and
  `local_locks` vs. `persistent` (`tmpfs`/`ramfs` cache-only, qualified persistent shared
  authoritative `snapshot`), linked `libsqlite3` `>= 3.51.3` admission, `DirLock`
  canonical wire-unit golden vectors with nonzero subseconds, `ProjectionManifest`
  lossless 5-field `(dev, ino, ctime_ns, size_bytes, mtime_ns)` storage (`dev`/`ino` as
  8-byte big-endian unsigned `BLOB`s and exact 64-bit / Node `BigInt` values round-
  tripping adjacent nanoseconds and both sides of `2^63` across all three runtimes,
  `F8`) and verified pre-read source-clock lower bound for `racy` evaluation excluding
  arbitrary neighbor `mtime`s (`E9`, `F7`), nested `SAVEPOINT`/`ROLLBACK TO` rejection
  before execution across all three bindings (`F10`), and property/fuzz inputs for
  manifest parsing, retry backoff, and blob reference accounting.
- **Protocol model and interleaving schedules (`A1`-`A12`, `A15`, `A20`, `A21`, `A26`,
  `A27`, `C1`-`C10`, `C15`-`C17`, `D1`-`D5`, `D8`, `E1`-`E13`, `F1`-`F10`):** Exercise
  every Review A, C, D, E, and F schedule deterministically via fault injection and
  subprocess barriers: `F1` predecessor durability (`sync_dir(commits/)` after
  validating observed parent head `N` before linking `commits/<N+1>.json` in ordinary
  writers and `inbox/` coalescing, keeping the post-link barrier, crash-cutting Writer A
  after linking 2 and Writer B after linking 3 to assert a complete surviving prefix and
  failed parent barrier leaving no child receipt), superseded winning snapshot commits
  (`A1`), `EEXIST` reconciliation enforcing exact
  `<12-digit-version>-<attempt_id>.sqlite` filename binding across both mismatch
  directions on a lost reply (`A2`, `F4`) and `CommitOutcomeUnknownError`, all `C1` and
  `E5` durable-receipt-before-cleanup crash and tamper cuts across `inbox/` post-commit
  unlink, fast-path `inbox/` observed-snapshot length and SHA-256 verification against
  the same receipt (`E5`), `retain=1` GC vs.
  unsynced HEAD, and `fsqlite_inbox_applied` pruning (`C1`), single-statement guarded
  `Tx` rejecting `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`,
  `RELEASE`, raw DB handles, and Python `executescript()` before execution (including
  Node 22 without `setAuthorizer`, asserting unchanged `database_list` and zero
  second-DB side effects on CAS conflict, `C3`, `E13`, `F5`, `F10`), post-rollback
  statements after caught `INSERT OR ROLLBACK` and trigger `RAISE(ROLLBACK)`, failed
  revision bump or `COMMIT` while SQLite holds an active transaction (deferred FK
  `SQLITE_CONSTRAINT_FOREIGNKEY` rolling back if active, retiring unconfirmed
  connections, preserving constraint error without retry, immediate writer reuse, and
  zero snapshot publication, `F3`), and gating `snapshot` publication on recorded
  `COMMIT` success (`E13`), single-statement guarded read-only `ReadTx` rejecting
  `ATTACH`/`SAVEPOINT` and DML/DDL inside `read()` and permanently invalidating on
  automatic SQLite rollback across statements, iteration errors, and callback return
  (`C9`, `E2`, `F5`, `F10`), live `read_only_guest()` concurrent commit/`TRUNCATE` and
  checkpoint races (`A3`), `DirLock` delayed second reclaimer, suspended holder beyond
  TTL, one-shot post-rename `sync_dir(locks/)` error reconciliation (`C10`), and waiter
  paused across rename keeping `locks/.tmp-*` untouched online (`D5`, `A4`), unified
  `sync_dir`-before-`unlink` syscall-order and failed-barrier inventory checks across
  `init.intent.json` (before first byte, mid-write, post-link before `sync_dir`, adopter
  first payload write, `E3`), WAL `data.sqlite` baseline, `fsqlite.json` descriptor, and
  `blobs/.tmp-<uuid>` same-filesystem staging exception (`F9`), Branch B fresh-UUID
  rebuild with zero cleanup of other attempts under both orderings of A’s `link` and B’s
  rebuild (`E1`), double-crash `init.intent.json` recovery, generation-1 `EEXIST`
  reconciliation, and pre-/post-link adoption barriers (`A11`, `C4`, `D1`, `D2`),
  same-size silent byte alteration rejected before snapshot write callback and before
  `CasBlobs` marking (`C5`), unflushed dedup shard/parent crash (`A6`), bounded
  `read_latest` revalidation for stale cached head `42` + cached negative lookup for
  `43` resuming across offline `retain=1` GC vs.
  true missing current head `43` reporting `corrupt` (`F6`), unified ordered destructive
  `gc` under `locks/gc.lock/` (keyword-only `gc` rejecting positional booleans before
  I/O, `F2`, `--apply --quiescent`, refusing `--apply` alone with
  `QuiescenceRequiredError` and `--dry-run --apply` with `InvalidArgumentError`, `E7`),
  inter-phase crash between snapshot retirement and blob sweep plus invalid retained
  registry leaving inventory unchanged and standalone sweep marking all still-present
  committed snapshots (`E4`), independently cached directory and negative-lookup
  staleness before destructive GC (`E6`), `1 -> 2 -> 1` retention growth at same head
  (`E8`), `A5`/`A8`/`C2`/`C6`/`D3`/`D4`/`D8`, zero shared-mount SQLite lock calls under
  local private staging (`A9`), cross-language quiescent `CasBlobs` GC with live,
  orphan, and malformed `fsqlite_blob_refs` (`A10`), `durability="cache"` +
  `blobs_mode="cas"` disallowance (`E12`), single-invocation `write()` vs.
  `write_retryable()` post-callback conflicts (`A12`), `cached_projection` single-tx
  vacuum-invariant queries, pre- and post-vacuum `epoch` rotations with
  `vacuum_state = 1`/`0`, and mid-`VACUUM` crash bypass (`A15`, `C7`), soft WAL targets
  with pinned readers, `PRAGMA optimize;` before `TRUNCATE`, and post-`VACUUM` second
  `TRUNCATE` (`A20`), cross-env cache relocation and two-process rejected-root checks
  for fail-closed default vs.
  `allow_private_fallback=True` (`"process-private-disk"`) and
  `allow_memory_fallback=True` (`"process-memory"`, `A21`, `C15`), whole-callback thread
  ownership and registry-level post-`fork()` rejection at every path-based entry point
  (`A26`, `C8`), and `ProjectionManifest` concurrent file replacement plus two-second
  source/store clock offset, future-dated neighbor file `mtime` in the delayed-rescan
  fixture asserting both digest and derived rows change, timestamp-preserving rename,
  and same-size in-place restore (`A27`, `C16`, `E9`, `F7`).
- **Multi-process `SIGKILL` crash injection:** Spawn real child processes and kill them
  with `SIGKILL` (or `os._exit`) across every `init()`, `wal` write, `compact()`,
  `seal()`, `snapshot` local staging, transfer, and `link(2)` publication, `inbox/`
  drain, `CasBlobs` write/GC, and `DirLock` window; verify subsequent opens recover
  cleanly with zero data corruption or wedged locks.
- **Permission-bit (`EACCES`) non-root enforcement:** Gate language test suites on
  `make permission-bits` so root containers (`CAP_DAC_OVERRIDE`) fail fast rather than
  passing read-only and `EACCES` tests vacuously.
  Verify `read_only_guest()` either coordinates through SQLite or fails closed with
  `GuestReadRequiresExportError` without mutating the store.
- **Dedicated performance pass and 50k-row multi-server benchmarks (`A22`, `A25`,
  `E14`):** Measure concurrent multi-server read and write latency alongside 50,000-row
  descending-key backfills, measuring actual performance against the **design targets**
  (sub-millisecond reads, ~1 to 5 ms local WAL writes), WAL growth under pinned readers,
  B-tree fragmentation before and after `compact(vacuum=True)`,
  `(epoch, revision, vacuum_state)` warm-cache hit rates, cold/warm `recognize()` vs.
  `validate(deep=True)` bytes read as database byte size grows (`O(1)` in database
  bytes), and cold `snapshot` head discovery at fixed database size as permanent receipt
  count `H` grows (`O(H)` in receipt count).
- **Real two-host NFSv4.1 validation gate for `snapshot` mode (`A7`, `A8`, `A9`, `C1`,
  `C5`, `C17`, `E4`, `E5`, `E6`, `E8`, `F1`, `F4`, `F6`):** Exercise `SnapshotStore`
  local private staging with base checksum verification (`A9`, `C5`), predecessor
  `sync_dir(commits/)` before `link(N+1)` and post-link `sync_dir(commits/)` (`F1`),
  irrevocable `link(2)` CAS with exact `<12-digit-version>-<attempt_id>.sqlite` receipt
  binding (`F4`), permanent gap-free `commits/1..H` receipts (`C17`), 100% read-only
  `read()` vs. `read_latest()` with zero lease files, stale empty listings, cached
  negative misses (`A7`), bounded `read_latest` revalidation on stale-cached-head
  `ENOENT` after offline GC (`F6`), unified ordered quiescent GC (`--apply --quiescent`,
  `A8`, `E4`, `E6`, `E8`) with verified `read_latest` freshness and complete `1..H`
  receipt inventory, and durable-receipt-plus-observed-snapshot-verified `inbox/`
  coalescing (`C1`, `E5`, `F1`) across two distinct hosts mounting a real NFSv4.1 export
  (not loopback mounts alone), plus verify automatic cache relocation for
  `durability="cache"` stores on an NFS `$HOME`. Treat passing NFSv4.1 tests as
  qualifying ONLY that tested coherence profile, not SMB, 9p, or FUSE.
- **Packaged-artifact smoke tests:** Validate every publishable artifact in an isolated
  environment: pure-Python wheel via `uvx --isolated --no-build`, npm tarball via
  `pnpm pack` plus `publint`, and Rust crates via `cargo package --locked` with MSRV and
  `--no-default-features`.
- **Unified handoff gate:** Require `make check` (Markdown formatting, doc link and
  editorial checks, and all active language suites with strict `&&` failure propagation)
  to pass locally and in CI on both Linux and macOS before closing any implementation
  bead.

## Rollout Plan

1. **Dogfood Phase 2A and complete pre-freeze gates before freezing `f2.0`:** Run the
   narrow Phase 2A Python Local WAL slice on real multi-server repository-cache
   workloads and cloud-agent NFS `$HOME` environments while finishing the executable
   protocol model (`A1`-`A2`, `A4`-`A8`, `C1`, `C4`, `C10`, `D1`, `D2`, `D5`, `E1`,
   `E3`, `E4`, `E5`, `E6`, `E8`, `F1`, `F4`, `F6`, `F9`) and settling Node/macOS
   authoritative durability scope (`A17`/`D4`, via feasibility probe or explicitly
   recorded source-based narrowing).
   Feed any invariant refinements back into
   [docs/format-spec.md](../../../format-spec.md) and `conformance/` before completing
   Phase 2B and locking in TypeScript and Rust parity.
   Prioritize dedicated correctness and performance passes as each implementation lands
   so latency and platform support claims move from design targets to measured results.
2. **Maintainer-driven OIDC trusted releases:** Agents never create git tags, GitHub
   releases, or registry publications ([AGENTS.md](../../../../AGENTS.md),
   [SUPPLY-CHAIN-SECURITY.md](../../../../SUPPLY-CHAIN-SECURITY.md)). Maintainers push
   signed release tags triggering GitHub Actions OIDC trusted publishing with zero
   long-lived registry tokens:
   - PyPI `fsqlite` (`py3-none-any` wheel and sdist) after Phase 2 validation.
   - npm `fsqlite` (ESM package, TypeScript declarations, and `fsqlite` CLI) after Phase
     3 validation.
   - crates.io `fsqlite-core` followed by `fsqlite` after Phase 4 validation.
3. **Ongoing parity discipline:** After Phase 4 passes three-way interoperability in CI,
   every subsequent `f2.0` behavior change updates
   [docs/format-spec.md](../../../format-spec.md), `conformance/`, and all three
   implementations together.

## Open Decisions

Tracked under project policy `decisions: tentative`
([AGENTS.md](../../../../AGENTS.md)). Provisional defaults apply during implementation
until confirmed or revised by the maintainer.

- **D1: Default behavior when opening a new `durability="authoritative"` store on a
  non-local or volatile (`tmpfs`/`ramfs`) mount.**
  - **Provisional default:** Fail closed (`NonLocalMountError` on non-local mounts;
    explicit refusal on `persistent=False` volatile mounts) unless the caller explicitly
    selects `engine="snapshot"` on a qualified persistent shared mount or
    `durability="cache"`.
  - **Trade-off:** Silently switching an authoritative store to `snapshot` or accepting
    a volatile mount alters write latency, durability across reboot, and GC
    expectations; failing closed requires an explicit caller opt-in while keeping
    `durability="cache"` relocation automatic.
- **D2: Degraded fallback default for `durability="cache"` when candidate local cache
  roots are rejected or unavailable on the host.**
  - **Provisional default:** Fail closed (`NonLocalMountError`) by default rather than
    silently losing cross-process cache sharing or reporting `"shared-local"` for a
    private `mkdtemp` directory; fall back to a private local `0700` `mkdtemp` directory
    (`sharing_scope="process-private-disk"`, never `"shared-local"`) ONLY when the
    caller explicitly passes `allow_private_fallback=True`, or to an in-process
    `:memory:` SQLite cache (`effective_path=":memory:"`,
    `sharing_scope="process-memory"`) ONLY when the caller explicitly passes
    `allow_memory_fallback=True`. Always surface `effective_path`, `relocated`, and
    `sharing_scope` (`"shared-local"`, `"process-private-disk"`, or `"process-memory"`)
    on open and in `info`/`fsinspect`.
  - **Trade-off:** Prevents silent cache splitting across processes when candidate roots
    fail `0700` ownership checks or host mounts change unexpectedly, while giving
    single-process callers explicit opt-in degraded fallbacks.
- **D3: Optional Maturin `bindings = "bin"` CLI wheel for `crates/fsqlite` after Phase
  4.**
  - **Provisional default:** Defer.
  - **Trade-off:** The pure-Python `fsqlite` wheel from Phase 2 already delivers
    `uvx --isolated --no-build fsqlite` without native wheel build matrices across Linux
    glibc/musl, macOS, and Windows; revisit only if operator CLI benchmarks show Python
    startup or large-store validation latency becoming a practical bottleneck.
- **D4: Node/macOS authoritative durability support outcome (`A17`) prior to Phase 3
  freeze.**
  - **Provisional default:** Settle prior to Phase 3 freeze either via the standalone
    Node/macOS feasibility probe (testing read-only `/sbin/mount` cached per `st_dev`
    and bundled libuv `fs.fsyncSync` error handling under injected `EIO` vs.
    `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` to verify an approved zero-native-dependency
    runtime mechanism) OR by adopting source-based narrowing of Node/macOS authoritative
    support directly as a deliberate scope option recorded explicitly in the Phase 3
    contract, rather than silently relaxing durability or adding a native dependency.
  - **Trade-off:** Keeps TypeScript zero-dependency and honest about Apple hardware
    flush error semantics until Node/libuv fixes error discrimination or an approved
    runtime mechanism is verified, while acknowledging that upstream libuv source
    inspection already suffices to choose deliberate narrowing explicitly.

## References

- [README.md](../../../../README.md): project overview, capabilities, and repository
  layout.
- [AGENTS.md](../../../../AGENTS.md): agent operating rules, policy grants, and quality
  gates.
- [SUPPLY-CHAIN-SECURITY.md](../../../../SUPPLY-CHAIN-SECURITY.md): 14-day release
  cool-off, zero-install-script rules, lockfile enforcement, and OIDC publishing
  controls.
- [Makefile](../../../../Makefile): single local and CI handoff gate (`make check`,
  `make permission-bits`, and per-language targets).
- [Core Principles, Goals, and Guidelines](../../../design-principles.md): governing
  principles, invariants, and scope boundaries.
- [System Architecture](../../../architecture.md): architecture of `wal`, `snapshot`,
  mount locality, `blobs`, `inbox`, and `DirLock`.
- [Normative `f2.0` Format Specification](../../../format-spec.md): directory layout,
  `fsqlite.json` schema, recognition state machine, durability barriers, and CLI
  exit-code contract.
- [Polyglot Engineering Guidelines](../../../polyglot-guidelines.md): Python,
  TypeScript, and Rust toolchains, conformance harness conventions, and packaging
  standards.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
