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
- **Full SQLite feature parity without the Session extension:** Both `wal` and
  `snapshot` execute standard SQLite SQL so FTS5, triggers, transactional `ALTER TABLE`
  migrations, `AUTOINCREMENT`, `ON CONFLICT`, virtual tables, `ANALYZE`, and caller ORMs
  work without restriction.
- **Zero BSD `flock` anywhere:** Avoid `flock` in runtime code, tests, and mount probes.
  Coordinate local `wal` stores through hardened SQLite locking (requiring patched
  SQLite `>= 3.51.3` by default), shared-mount `snapshot` stores through local private
  SQLite staging plus irrevocable `link(2)` compare-and-swap (CAS) manifests, and
  directory maintenance through advisory `DirLock` (with explicit quiescence
  `quiescent=True` for destructive maintenance and authoritative GC unless
  resource-fenced).
- **Safe multi-process local and cloud-agent concurrency:** Support concurrent web or
  RPC servers, desktop shells, CLIs, background workers, and coding agents on one store
  without `BEGIN DEFERRED` lock-upgrade deadlocks, raw-FD or dual-library Unix `fcntl`
  close-drops-lock corruption, post-`fork()` handle reuse, silent callback replay on
  write conflicts, or live WAL on non-local or volatile authoritative mounts.
- **Automatic cache safety on network `$HOME` mounts:** Detect mount locality read-only
  through OS metadata separating `local_locks` from `persistent` (Linux mount ID /
  visible parent-ID topology from `/proc/self/mountinfo`; macOS `statfs` `MNT_LOCAL` in
  Python/Rust and read-only `/sbin/mount` cached per `st_dev` in Node), relocate
  disposable `durability="cache"` stores onto verified `0700` local storage
  (`FSQLITE_LOCAL_CACHE_ROOT`, `$XDG_RUNTIME_DIR`, `$XDG_CACHE_HOME/fsqlite-cache`, or
  `$TMPDIR`/`/tmp` keyed by `sha256(utf8(canonical_path))[:32]`), surface
  `effective_path` and `sharing_scope`, and keep process-local `:memory:` fallback
  strictly opt-in (`allow_memory_fallback=True`).
- **Explicit durability barriers and fail-closed safety:** Enforce strict Apple/Darwin
  `fcntl(F_FULLFSYNC)` -> `F_BARRIERFSYNC (85)` -> `fsync` falling through ONLY on
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` (never masking `EIO`; Node/macOS error
  handling gated by an explicit feasibility probe before Phase 3 freeze), separate
  inexpensive structural `recognize()` from deep `validate(deep=True)` across all six
  recognition states (`not-a-store`, `invalid`, `unsupported`, `corrupt`, `in-flight`,
  `healthy`), enforce per-transaction `user_version <= handle.schema_version` ceilings
  before callback entry, and fail closed on destructive maintenance.
- **First-class hybrid blob storage:** Standardize the three-tier storage split
  (`Tier 0` flat atomic JSON `<= 512 KiB to 1 MiB` and `<= ~1,000` rows, `Tier 1`
  compact SQLite for `> 1,000` rows and tiny `< 2 to 4 KiB` metadata, `Tier 2` plain or
  CAS disk files for `>= 4 to 16 KiB` payloads) across separated `blobs/cas/` and
  `blobs/cache/` subtrees with persisted `blobs_mode`, transactional
  `fsqlite_blob_refs`, and explicit authority models (`CacheBlobs`, `CasBlobs`, and
  `ProjectionManifest`).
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
   recognition states, observable CLI golden contract (`A23`), and all numbered Review A
   concurrency, crash, mount, and GC schedules (`A1`-`A18`, `A20`-`A23`, `A26`-`A27`)
   before implementing runtimes.
2. **Phase 2A (Narrow Local WAL Slice in Python) + Parallel Pre-Freeze Gates:** Deliver
   and dogfood the narrow Local `wal` + structural/deep Recognition + advisory `DirLock`
   + `seal()` + core CLI slice in pure Python first on real multi-server
     repository-cache workloads and cloud-agent NFS `$HOME` sandboxes.
     In parallel, before freezing Phase 2B and Phase 3:
   - build a small executable **state-machine protocol model** separating
     **visibility**, **durability**, and **acknowledgement** events to verify `A1`-`A2`
     and `A4`-`A8` interleavings;
   - run the standalone **Node/macOS feasibility probe (`A17`)** validating read-only
     `/sbin/mount` cached per `st_dev` and bundled libuv `fs.fsyncSync` error handling
     on injected `EIO` vs.
     `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`.
3. **Phase 2B (Hybrid `blobs`, Lock-Free `snapshot`, and `inbox/` in Python):** Complete
   `blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`), `SnapshotStore`, `inbox/`,
   and `gc` once the protocol model validates all invariants.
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
| Open or create store (`allow_memory_fallback=False`, exposes `effective_path`/`sharing_scope`) | `open_store(path, ..., allow_memory_fallback=False)` | `openStore(path, { allowMemoryFallback?: boolean, ... })` | `open_store(path, options)` |
| Single-invocation write (retries lock acquisition only; typed conflict post-callback) | `store.write(fn)` | `store.write(fn)` | `store.write(\|tx\| ...)` |
| Opt-in replay-safe write (caller guarantees idempotency) | `store.write_retryable(fn)` | `store.writeRetryable(fn)` | `store.write_retryable(\|tx\| ...)` |
| Consistent read / freshness-probed latest read (`snapshot`) | `store.read(fn)` / `store.read_latest(fn)` | `store.read(fn)` / `store.readLatest(fn)` | `store.read(\|conn\| ...)` / `store.read_latest(\|conn\| ...)` |
| Warm RAM cache hook (single-tx snapshot over stable explicit PKs) | `store.cached_projection(key, loader)` | `store.cachedProjection(key, loader)` | `store.cached_projection(key, loader)` |
| Online compaction (`PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` inspecting `(busy, log, checkpointed)`; `vacuum=True` rotates `epoch` before and immediately after `VACUUM` + second `TRUNCATE`) | `store.compact(vacuum=False, ...)` | `store.compact({ vacuum?: boolean, ... })` | `store.compact(options)` |
| Atomic database-only immutable export (reports `has_external_blobs`) | `store.seal(dest, ...)` | `store.seal(dest, options)` | `store.seal(dest, options)` |
| Structural recognition and deep verification (reports `depth`; optional `blobs` hash check) | `recognize_store(path)` / `validate_store(path, deep=False, blobs=False)` / `store.validate(deep=False, blobs=False)` | `recognizeStore(path)` / `validateStore(path, { deep?: boolean, blobs?: boolean })` / `store.validate(options)` | `recognize_store(path)` / `validate_store(path, options)` / `store.validate(options)` |
| Garbage collection (explicit quiescence default; aborts on missing/malformed `fsqlite_blob_refs`) | `store.gc(quiescent=True, ...)` | `store.gc({ quiescent?: boolean, ... })` | `store.gc(options)` |
| Read-only guest view (SQLite-coordinated or fails closed with `GuestReadRequiresExportError`) | `store.read_only_guest()` / `open_read_only_guest(path)` | `store.readOnlyGuest()` / `openReadOnlyGuest(path)` | `store.read_only_guest()` / `open_read_only_guest(path)` |
| Hybrid blobs (separated `blobs/cas/` and `blobs/cache/`, persisted `blobs_mode` and `fsqlite_blob_refs`) | `store.blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) | `store.blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) | `store.blobs()` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) |
| Advisory coarse directory lock (atomic rename of `owner-<token>.json` dir; `unlink` + `rmdir` release) | `coarse_lock(path, ...)` / `DirLock` | `coarseLock(path, options)` / `DirLock` | `coarse_lock(path, options)` / `DirLock` |
| Append-only burst inbox | `store.inbox` (`enqueue`, `drain`) | `store.inbox` (`enqueue`, `drain`) | `store.inbox()` (`enqueue`, `drain`) |

### CLI Subcommand Contract

Every language package installs an `fsqlite` executable with identical flags, strict
JSON acceptance rules, canonical `--json` result and error schemas across the full
`--json` subcommand set (`info`, `validate`, `stats`, `doctor`, `fsinspect`, `compact`,
`gc`, `seal`), nondeterministic field normalization (`A23`), and exit codes (`0`, `1`,
`2`, `3`, `4`) defined in [docs/format-spec.md](../../../format-spec.md):

- `fsqlite info <path> [--json]`: run inexpensive structural `recognize()`
  (`depth: "structural"`), reporting `f2.0` metadata, `blobs_mode`, active engine,
  SQLite version, caller `user_version`, mount locality, `effective_path`, and
  `sharing_scope`.
- `fsqlite validate <path> [--deep] [--blobs] [--json]`: default `deep=False` runs
  structural checks (`depth: "structural"`); `--deep` (`deep=True`) verifies
  `application_id`, `fsqlite_meta(store_id)`, `quick_check`, `foreign_key_check`,
  snapshot manifest SHA-256 and bytes, and `fsqlite_blob_refs` (`depth: "deep"`);
  `--blobs` additionally verifies referenced `blobs/cas/` payloads hash to their
  filenames.
- `fsqlite stats <path> [--json]`: report database, WAL (against soft targets), and
  freelist sizes, page utilization, snapshot and lease counts, and `blobs/cas/` plus
  `blobs/cache/` tier metrics.
- `fsqlite doctor <path> [--json]`: audit mount locality (`local_locks` and
  `persistent`), patched SQLite version floor (`>= 3.51.3`), permissions, advisory lock
  health, and WAL or freelist status against soft targets.
- `fsqlite fsinspect <path> [--json]`: run the read-only OS mount-locality probe and
  report mount ID / visible mount point, `local_locks`, `persistent`, `effective_path`,
  and `sharing_scope` without modifying disk.
- `fsqlite compact <path> [--vacuum] [--json]`: default (`vacuum=False`) runs advisory
  `DirLock`-guarded `PRAGMA optimize;` BEFORE `PRAGMA wal_checkpoint(TRUNCATE);`
  inspecting `(busy, log, checkpointed)`; `--vacuum` adds pre-vacuum `epoch` rotation
  (crash safety), fail-closed `VACUUM`, immediate post-vacuum `epoch` rotation (closing
  the concurrent-reader window), and a second `PRAGMA wal_checkpoint(TRUNCATE);`.
- `fsqlite gc <path> [--quiescent] [--dry-run] [--json]`: reclaim retired snapshots
  (measured from superseding `commits/<K+1>.json` via `fs_now`, retaining gap-free
  commit receipts), stale reader leases, and unreferenced `blobs/cas/` entries via
  persisted `blobs_mode` and `fsqlite_blob_refs`; requires `--quiescent` for
  authoritative `CasBlobs` and final-name snapshot orphans (aborting with zero deletions
  on missing/malformed metadata).
- `fsqlite seal <path> <dest> [--json]`: atomically export an immutable, database-only
  single-file SQLite snapshot free of parent lock directories and WAL sidecars,
  surfacing `has_external_blobs` when external blobs are configured.

## Implementation Plan

### Phase 1: Language-Neutral `f2.0` Conformance Suite (`conformance/`)

- [ ] **Store recognition, initialization, and observable-parity fixtures (`A11`, `A13`,
  `A14`, `A22`, `A23`):** Build language-neutral raw-byte directory fixtures under
  `conformance/fixtures/` covering all six recognition states (`not-a-store`, `invalid`,
  `unsupported`, `corrupt`, `in-flight`, `healthy`) across structural `recognize()` and
  deep `validate(deep=True)` (`A22`, reporting `depth`), strict JSON acceptance
  rejecting duplicate keys and decimal/exponent integer encodings (`A23`), create-only
  `locks/init.lock/` and `fsqlite_meta(store_id)` crash-boundary fixtures with a loser
  resuming after winner writes (`A11`), SQLite `>= 3.51.3` admission against actual
  linked `libsqlite3` (`A14`), per-transaction `user_version <= handle.schema_version`
  rejection (`NewerSchemaError`) across live v1 handles through v2 migrations including
  snapshot retries (`A13`), and non-root `EACCES` permission probes gated by
  `make permission-bits`.
- [ ] **Portable CLI golden contract (`A23`):** Author canonical CLI flag matrices
  (including `validate [--deep] [--blobs]`), `--json` success and error schemas,
  explicit nondeterministic-field normalizers, and expected JSON/exit-code pairs (`0`,
  `1`, `2`, `3`, `4`) under `conformance/cli/` for the consistent `--json` subcommand
  set (`info`, `validate`, `stats`, `doctor`, `fsinspect`, `compact`, `gc`, and `seal`)
  before using any implementation as an oracle.
- [ ] **Mount-locality, relocation, and durability barrier fixtures (`A16`, `A17`,
  `A21`):** Define Linux `/proc/self/mountinfo` hidden-child and mount-ID topology
  fixtures plus `local_locks` vs.
  `persistent` classification (`tmpfs`/`ramfs` accepted for `durability="cache"` only,
  `A16`), macOS APFS/NFS/FUSE mount admission and initial `EIO` vs.
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` durability fault injection for files and
  directories (`A17`), and cross-process relocation tests covering
  `sha256(utf8(canonical_path))[:32]`, `FSQLITE_LOCAL_CACHE_ROOT`,
  `$XDG_CACHE_HOME/fsqlite-cache`, strict `0700` `fstat`,
  `effective_path`/`sharing_scope`, and opt-in `allow_memory_fallback=True` (`A21`).
- [ ] **Cross-process `wal` concurrency, guest-read, compaction, and thread/`fork()`
  harness specs (`A3`, `A12`, `A15`, `A20`, `A26`):** Specify multi-server stress and
  interleaving schedules covering:
  - `read_only_guest()` under concurrent atomic two-table commit + `TRUNCATE` and
    main+WAL checkpoint races allowing only a committed pair or
    `GuestReadRequiresExportError` (`A3`);
  - single-invocation `write(fn)` vs.
    opt-in `write_retryable(fn)` under forced post-callback conflicts asserting exact
    invocation counts and one committed result, plus same-connection `SQLITE_LOCKED`
    handling (`A12`);
  - `cached_projection` single-transaction rows plus `(epoch, revision)` over stable
    explicit primary keys, same- and cross-connection `compact(vacuum=True)` pre- and
    post-vacuum `epoch` rotations and mid-compaction interruption (`A15`);
  - soft WAL targets with pinned readers growing `-wal`, `compact(vacuum=False)` running
    `PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` and inspecting
    `(busy, log, checkpointed)`, and post-`VACUUM` second `TRUNCATE` (`A20`);
  - whole-callback thread ownership, post-`fork()` handle rejection, and raw-FD
    close-drops-lock regressions (`A26`).
- [ ] **Cross-process `snapshot` CAS, shared-mount coherence, local staging, and GC
  harness specs (`A1`, `A2`, `A7`, `A8`, `A9`):** Define interleaving and `SIGKILL`
  schedules covering:
  - superseded winning commit returning `N+1` without deletion or replay when head
    advances to `N+2`, keeping pinned reader access intact (`A1`);
  - `EEXIST` reconciliation against `attempt_id`, lost `link` replies, unreadable
    destinations, and post-link sync failures raising `CommitOutcomeUnknownError` while
    preserving files (`A2`);
  - gap-free commit receipts, `read()` vs.
    `read_latest()`, stale empty listings, cached negative lookups, and scoped two-host
    NFSv4.1 coherence qualification (`A7`);
  - `fs_now` retirement-time grace from `commits/<K+1>.json`, pin-then-revalidate lease
    reads retrying superseded heads, and `quiescent=True` GC of final-name orphans
    (`A8`);
  - local private SQLite staging verifying zero SQLite lock-manager calls on shared
    mounts (`A9`), plus `inbox/` idempotent drain recovery.
- [ ] **Advisory `DirLock`, `blobs`, and `seal()` harness specs (`A4`, `A5`, `A6`,
  `A10`, `A18`, `A27`):** Specify black-box tests covering:
  - `DirLock` delayed second reclaimer racing a fresh owner, holder suspended past TTL,
    atomic rename of `locks/.tmp-<token>/owner-<token>.json`, `unlink` + `rmdir`
    release, and `quiescent=True` gate for destructive maintenance (`A4`);
  - canonical cross-language wire units (`boot_id` / `kern.bootsessionuuid`, Linux
    `pid_namespace`, `pid_start` + `pid_start_unit`, `fs_now`), nonzero-subsecond golden
    vectors, and live foreign-runtime contention before genuine PID reuse (`A18`);
  - `CasBlobs` GC paused after last check racing an `EEXIST` writer, fresh pre-commit
    publisher past grace, and older WAL reader (`A5`);
  - crash discarding unflushed shard/parent entries while W1 pauses before shard sync
    and W2 hits `EEXIST`, including newly created shards (`A6`);
  - cross-language `CasBlobs` GC after publisher exit using persisted `blobs_mode` and
    `fsqlite_blob_refs` (one live hash, one orphan, malformed/missing registry causing
    zero deletions), separated `blobs/cas/` vs.
    `blobs/cache/`, and database-only `seal()` reporting `has_external_blobs` plus
    root-exclusion negative checks (`A10`);
  - `ProjectionManifest` source-file replacement between read/hash and index verifying
    pre/post `stat` stability retry (`A27`).
- [ ] **Adapter runner contract:** Document and provide the minimal driver contract so
  Python, TypeScript, and Rust execute the same conformance corpus directly from
  `make check`.

### Phase 2A: Narrow Local WAL Slice and Dogfooding (`packages/python`)

Deliver, dogfood, and harden the narrow local-WAL operational slice before implementing
the distributed snapshot and online blob GC layers:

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
  detection (Linux mount ID / visible parent-ID topology, `local_locks` vs.
  `persistent`, macOS `statfs`, `FSQLITE_LOCAL_CACHE_ROOT` +
  `$XDG_CACHE_HOME/fsqlite-cache` + `sha256(utf8(canonical_path))[:32]`, strict `0700`
  `fstat`, `effective_path`/`sharing_scope`, opt-in `allow_memory_fallback=True`), and
  advisory `DirLock` (`locks/.tmp-<token>/owner-<token>.json` atomic rename, canonical
  wire units, `unlink` + `rmdir` release, cancellable polling).
- [ ] **Implement structural/deep recognition, `LocalStore` (`wal`), and `seal()`:**
  Build create-only `locks/init.lock/` and `fsqlite_meta(store_id)` initialization,
  structural `recognize()` vs.
  deep `validate(deep=True)`, mandatory patched SQLite `>= 3.51.3` admission
  (`UnsupportedSqliteVersionError`), hardened WAL PRAGMAs with soft targets,
  single-invocation `write()` plus opt-in `write_retryable()`, per-process connection
  guard with whole-callback thread ownership and post-`fork()` rejection,
  per-transaction `user_version <= handle.schema_version` checks, `(epoch, revision)`
  single-tx `cached_projection` over stable explicit PKs, `compact(vacuum=False)`
  (`PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` inspecting
  `(busy, log, checkpointed)`, plus pre- and post-vacuum `epoch` rotations and
  post-vacuum second `TRUNCATE`), SQLite-coordinated `read_only_guest()` (failing closed
  with `GuestReadRequiresExportError`), and atomic database-only `seal()`.
- [ ] **Wire core CLI slice and dogfood early:** Expose `info`, `validate` (with
  `--deep` and `--blobs`), `stats`, `doctor`, `fsinspect`, `compact`, and `seal`, pass
  the Phase 2A subset of `conformance/`, and dogfood immediately on real multi-server
  repository-cache workloads (50k-row descending backfills and cloud-agent NFS `$HOME`
  cache relocation).

### Parallel Pre-Freeze Gates (Before Phase 2B and Phase 3 Freeze)

Run both gates in parallel with Phase 2A dogfooding before freezing the online
multi-writer protocols and TypeScript macOS contract:

- [ ] **Executable state-machine protocol model (`A1`-`A2`, `A4`-`A8`):** Build a small
  state-machine model explicitly separating **visibility**, **durability**, and
  **acknowledgement** events and exhaustively checking interleavings for irrevocable
  snapshot CAS (`A1`-`A2`), advisory `DirLock` handoff (`A4`), `CasBlobs` deduplication
  durability and GC (`A5`-`A6`), and gap-free receipts / pin-then-revalidate leases /
  retirement-time snapshot GC (`A7`-`A8`).
- [ ] **Node/macOS feasibility probe (`A17`):** Run standalone Node 22.18+ and 24.x
  probes on macOS testing (a) read-only `/sbin/mount` cached per `st_dev` across APFS,
  NFS, and FUSE mounts, and (b) bundled libuv `fs.fsyncSync` behavior under injected
  initial `EIO` vs. `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` for files and directories.
  Record the Phase 3 scope decision (approved zero-native-dependency mechanism vs.
  explicitly narrowed Node/macOS authoritative support) before freezing Phase 3.

### Phase 2B: Hybrid `blobs`, Lock-Free `snapshot`, and `inbox/` (`packages/python`)

- [ ] **Implement `blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`):** Build
  separated `blobs/cas/` and `blobs/cache/` trees, persisted `blobs_mode` in
  `fsqlite.json`, transactional `fsqlite_blob_refs` registry, `ProjectionManifest`
  pre/post `stat` stability retry (`A27`), `CasBlobs` dual-path durability (`A6`) with
  retained temp until post-commit, `quiescent=True` GC default plus optional `wal`-only
  `BEGIN IMMEDIATE`-serialized GC with deferred `.trash/` unlink (`A5`/`A10`), and
  database-only `seal()` `has_external_blobs` warnings.
- [ ] **Implement `SnapshotStore` (`snapshot`) and `inbox/`:** Build local private
  SQLite staging (`journal_mode=DELETE`, closed before destination transfer, `A9`),
  irrevocable `link(2)` CAS commit manifests (`attempt_id`, `parent_snapshot`,
  `CommitOutcomeUnknownError`, `A1`-`A2`), gap-free commit receipts, `read()` vs.
  `read_latest()` with empty-listing probe (`A7`), pin-then-revalidate leases, `fs_now`
  retirement-time GC, `quiescent=True` final-name orphan GC (`A8`), and optional
  append-only `inbox/` coalescing.
- [ ] **Wire `gc` CLI, pass full conformance, and run validation benchmarks:** Pass 100%
  of `conformance/`, run packed-wheel smoke tests (`uvx --isolated --no-build`), and run
  dedicated correctness and performance passes measuring local WAL latency, cold/warm
  recognition bytes read (`A22`), and 50k-row backfill compaction against design
  targets.

### Phase 3: TypeScript Package and CLI (`packages/typescript`, `fsqlite`)

- [ ] **Scaffold `packages/typescript` with hardened `pnpm` config:** Initialize
  `packages/typescript/package.json`, `pnpm-workspace.yaml` (enforcing
  `minimumReleaseAge: 20160`, `minimumReleaseAgeStrict: true`, `strictDepBuilds: true`,
  `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, and explicit `allowBuilds`
  denials), committed `pnpm-lock.yaml`, ESLint, Prettier, `tsc`, `tsdown`, `publint`,
  and `node:test`. Target Node `>= 22.18.0 < 23 || ^24.0.0 || >= 26.0.0` built-in
  `node:sqlite` (verifying actual linked SQLite `>= 3.51.3`) with zero runtime
  dependencies, honoring the Phase 3 `A17` macOS feasibility gate outcome.
  Activate `ts-check` and `ts-fix` in [Makefile](../../../../Makefile), add Node CI jobs
  to `.github/workflows/ci.yml`, and add `npm` to `.github/dependabot.yml`.
- [ ] **Implement full `f2.0` TypeScript library and thin CLI:** Port `durability`,
  `mount` (including cached read-only `/sbin/mount` per `st_dev` on macOS), advisory
  `dirlock`, `wal` (`LocalStore`), `snapshot` (`SnapshotStore`), `blobs` (`CacheBlobs`,
  `CasBlobs`, `ProjectionManifest`), `inbox`, and the thin `fsqlite` CLI with observable
  API, JSON schema, and exit-code parity against `conformance/`.
- [ ] **Pass conformance, tarball smoke test, and Python/TypeScript interop:** Pass 100%
  of `conformance/` (all schedules `A1`-`A18`, `A20`-`A23`, `A26`-`A27`), add a
  `pnpm pack` clean-install and `publint` smoke test, and add automated bidirectional
  Python and TypeScript on-disk interoperability tests covering concurrent `wal` reads
  and writes, `snapshot` CAS races, cross-language `CasBlobs` GC via `fsqlite_blob_refs`
  after publisher exit, live foreign-runtime `DirLock` contention and dead-PID reclaim,
  and `seal()`.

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
  `EIO`, `statfs`, Linux mount-ID topology) and CI-verified zero CLI dependencies.
  Build `crates/fsqlite` with a `[lib]` target exporting `run_process` and re-exporting
  `fsqlite-core`, behind a minimal binary `main.rs`.
- [ ] **Pass conformance, crate packaging checks, and three-way interop:** Pass 100% of
  `conformance/` (all schedules `A1`-`A18`, `A20`-`A23`, `A26`-`A27`), verify
  `cargo package --locked`, and pass three-way Python, TypeScript, and Rust
  cross-language interoperability tests exercising shared `wal` stores, `snapshot` CAS
  races, cross-language `CasBlobs` GC via `fsqlite_blob_refs`, live foreign-runtime
  `DirLock` handoff, `inbox/` draining, and `seal()`.

## Testing Strategy

- **Unit, property/fuzz, and strict-JSON tests (`A13`, `A14`, `A16`, `A18`, `A22`,
  `A23`):** Cover strict `fsqlite.json` parsing (rejecting duplicate keys and
  non-integer numeric encodings), structural vs.
  deep recognition (`depth` reporting and bytes-read scaling on cold/warm opens), Linux
  mount-ID / hidden-child topology and `local_locks` vs.
  `persistent` (`tmpfs`/`ramfs` cache-only), linked `libsqlite3` `>= 3.51.3` admission,
  `DirLock` canonical wire-unit golden vectors with nonzero subseconds, and
  property/fuzz inputs for manifest parsing, retry backoff, and blob reference
  accounting.
- **Protocol model and interleaving schedules (`A1`-`A12`, `A15`, `A20`, `A21`, `A26`,
  `A27`):** Exercise every Review A schedule deterministically via fault injection and
  subprocess barriers: superseded winning snapshot commits (`A1`), `EEXIST` `attempt_id`
  reconciliation and `CommitOutcomeUnknownError` (`A2`), live `read_only_guest()`
  concurrent commit/`TRUNCATE` and checkpoint races (`A3`), `DirLock` delayed second
  reclaimer and suspended holder beyond TTL (`A4`), `CasBlobs` GC paused after last
  check (`A5`), unflushed dedup shard/parent crash (`A6`), `snapshot` retirement-time
  `fs_now` GC and pin-then-revalidate lease retries (`A8`), zero shared-mount SQLite
  lock calls under local private staging (`A9`), cross-language `CasBlobs` GC with live,
  orphan, and malformed `fsqlite_blob_refs` (`A10`), `locks/init.lock/` boundary crashes
  (`A11`), single-invocation `write()` vs.
  `write_retryable()` post-callback conflicts (`A12`), `cached_projection` single-tx and
  pre- and post-vacuum `epoch` rotations (`A15`), soft WAL targets with pinned readers,
  `PRAGMA optimize;` before `TRUNCATE`, and post-`VACUUM` second `TRUNCATE` (`A20`),
  cross-env cache relocation and opt-in `:memory:` (`A21`), whole-callback thread
  ownership and post-`fork()` rejection (`A26`), and `ProjectionManifest` concurrent
  file replacement (`A27`).
- **Multi-process `SIGKILL` crash injection:** Spawn real child processes and kill them
  with `SIGKILL` (or `os._exit`) across every `init()`, `wal` write, `compact()`,
  `seal()`, `snapshot` local staging, transfer, and `link(2)` publication, `CasBlobs`
  write/GC, and `DirLock` window; verify subsequent opens recover cleanly with zero data
  corruption or wedged locks.
- **Permission-bit (`EACCES`) non-root enforcement:** Gate language test suites on
  `make permission-bits` so root containers (`CAP_DAC_OVERRIDE`) fail fast rather than
  passing read-only and `EACCES` tests vacuously.
  Verify `read_only_guest()` either coordinates through SQLite or fails closed with
  `GuestReadRequiresExportError` without mutating the store.
- **Dedicated performance pass and 50k-row multi-server benchmarks (`A22`, `A25`):**
  Measure concurrent multi-server read and write latency alongside 50,000-row
  descending-key backfills, measuring actual performance against the **design targets**
  (sub-millisecond reads, ~1 to 5 ms local WAL writes), WAL growth under pinned readers,
  B-tree fragmentation before and after `compact(vacuum=True)`, `(epoch, revision)`
  warm-cache hit rates, and cold/warm `recognize()` vs.
  `validate(deep=True)` bytes read as store size grows.
- **Real two-host NFSv4.1 validation gate for `snapshot` mode (`A7`, `A8`, `A9`):**
  Exercise `SnapshotStore` local private staging (`A9`), irrevocable `link(2)` CAS,
  gap-free receipts, `read()` vs.
  `read_latest()`, stale empty listings, cached negative misses (`A7`),
  pin-then-revalidate leases, `fs_now` retirement-time GC (`A8`), and `inbox/`
  coalescing across two distinct hosts mounting a real NFSv4.1 export (not loopback
  mounts alone), plus verify automatic cache relocation for `durability="cache"` stores
  on an NFS `$HOME`. Treat passing NFSv4.1 tests as qualifying ONLY that tested
  coherence profile, not SMB, 9p, or FUSE.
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
   protocol model (`A1`-`A2`, `A4`-`A8`) and Node/macOS feasibility probe (`A17`). Feed
   any invariant refinements back into [docs/format-spec.md](../../../format-spec.md)
   and `conformance/` before completing Phase 2B and locking in TypeScript and Rust
   parity. Prioritize dedicated correctness and performance passes as each implementation
   lands so latency and platform support claims move from design targets to measured
   results.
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
- **D2: Pure-NFS degraded fallback default for `durability="cache"` when no verified
  `0700` local directory exists anywhere on the host.**
  - **Provisional default:** Fail closed (`NonLocalMountError`) by default rather than
    silently losing cross-process cache sharing; fall back to an in-process `:memory:`
    SQLite cache (`effective_path=":memory:"`, `sharing_scope="process-memory"`) ONLY
    when the caller explicitly passes `allow_memory_fallback=True`. Always surface
    `effective_path`, `relocated`, and `sharing_scope` (`"shared-local"` or
    `"process-memory"`) on open and in `info`/`fsinspect`.
  - **Trade-off:** Prevents silent cache splitting across processes when environment
    variables or host mounts change unexpectedly, while giving single-process callers an
    explicit opt-in escape hatch on pure-NFS sandboxes.
- **D3: Optional Maturin `bindings = "bin"` CLI wheel for `crates/fsqlite` after Phase
  4.**
  - **Provisional default:** Defer.
  - **Trade-off:** The pure-Python `fsqlite` wheel from Phase 2 already delivers
    `uvx --isolated --no-build fsqlite` without native wheel build matrices across Linux
    glibc/musl, macOS, and Windows; revisit only if operator CLI benchmarks show Python
    startup or large-store validation latency becoming a practical bottleneck.
- **D4: Node/macOS authoritative durability support outcome (`A17`) prior to Phase 3
  freeze.**
  - **Provisional default:** Resolve via the standalone Node/macOS feasibility probe
    testing read-only `/sbin/mount` cached per `st_dev` and libuv `fs.fsyncSync` error
    handling under injected `EIO` vs.
    `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`. If no approved zero-native-dependency
    runtime mechanism avoids `EIO` masking, explicitly narrow Node/macOS authoritative
    support rather than silently relaxing durability or adding a native dependency.
  - **Trade-off:** Keeps TypeScript zero-dependency and honest about Apple hardware
    flush error semantics until Node/libuv fixes error discrimination or an approved
    runtime mechanism is verified.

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
