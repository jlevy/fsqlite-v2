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
`format: "f2.0"`), two filesystem-aware storage engines (`wal` for verified local POSIX
disks and `snapshot` for network mounts or immutable versioned exports), read-only OS
mount-locality detection with automatic cache relocation, hybrid plain and
content-addressed blob storage (`blobs`), coarse `mkdir`-based directory locking
(`DirLock`), an optional append-only burst `inbox/`, and a thin schema-agnostic operator
CLI (`fsqlite`).

## Goals

- **Polyglot on-disk parity:** Python, TypeScript, and Rust read, write, validate,
  compact, seal, and garbage-collect the same `f2.0` store directory interchangeably,
  verified by `conformance/` and cross-language interoperability tests.
- **Full SQLite feature parity without the Session extension:** Both `wal` and
  `snapshot` execute standard SQLite SQL so FTS5, triggers, transactional `ALTER TABLE`
  migrations, `AUTOINCREMENT`, `ON CONFLICT`, virtual tables, `ANALYZE`, and caller ORMs
  work without restriction.
- **Zero BSD `flock` anywhere:** Avoid `flock` in runtime code, tests, and mount probes.
  Coordinate local `wal` stores through hardened SQLite locking, network `snapshot`
  stores through lock-free `link(2)` compare-and-swap (CAS) manifests, and directory
  maintenance through `DirLock`.
- **Safe multi-process local and cloud-agent concurrency:** Support concurrent web or
  RPC servers, desktop shells, CLIs, background workers, and coding agents on one store
  without `BEGIN DEFERRED` lock-upgrade deadlocks, Unix `fcntl` close-drops-lock
  corruption, or live WAL on NFS, SMB, 9p, or FUSE mounts.
- **Automatic cache safety on network `$HOME` mounts:** Detect mount locality read-only
  through OS metadata (Linux `/proc/self/mountinfo` and macOS `statfs` `MNT_LOCAL`),
  relocate disposable `durability="cache"` stores onto verified local storage, and fall
  back cleanly when no local filesystem exists.
- **Explicit durability barriers and fail-closed safety:** Enforce macOS
  `fcntl(F_FULLFSYNC)` (falling back to `F_BARRIERFSYNC`, then `fsync`) on files and
  directories, preserve all six distinct store recognition states (`not-a-store`,
  `invalid`, `unsupported`, `corrupt`, `in-flight`, `healthy`), refuse unknown format
  versions or newer caller `user_version` schemas, and fail closed on destructive
  maintenance.
- **First-class hybrid blob storage:** Standardize the three-tier storage split (flat
  JSON up to 1 MiB, compact SQLite for multi-thousand-row catalogs and small metadata
  under 2 to 4 KiB, and disk files for payloads of 4 to 16 KiB and larger) under
  explicit authority models (`CacheBlobs`, `CasBlobs`, and `ProjectionManifest`).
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
3. **Unix `fcntl` close-drops-lock hazard:** Opening and closing an unrelated file
   descriptor on an active SQLite database file from another thread silently drops the
   process’s POSIX byte-range locks.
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

Implementation proceeds in four sequential milestones so every runtime builds against a
single executable contract:

1. **Specification and conformance first (`conformance/`):** Encode the `f2.0`
   recognition states, CLI golden contract, and cross-process stress and crash harnesses
   before writing library code.
2. **Python first (`packages/python`):** Deliver a pure-Python, zero-dependency
   implementation over stdlib `sqlite3`. Dogfood it immediately on real multi-server
   repository-cache workloads (50k-row backfills and cloud-agent NFS `$HOME` sandboxes)
   to validate ergonomics and concurrency invariants early.
3. **TypeScript second (`packages/typescript`):** Implement the `f2.0` contract over
   Node built-in `node:sqlite` with zero runtime dependencies and verify bidirectional
   on-disk interoperability with Python.
4. **Rust third (`crates/fsqlite-core` and `crates/fsqlite`):** Deliver the native core
   library over `rusqlite` (`bundled` SQLite) and thin native CLI, verifying three-way
   interoperability across Python, TypeScript, and Rust.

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
| Open or create store | `open_store(path, ...)` | `openStore(path, options)` | `open_store(path, options)` |
| Transactional write | `store.write(fn)` | `store.write(fn)` | `store.write(\|tx\| ...)` |
| Consistent read | `store.read(fn)` | `store.read(fn)` | `store.read(\|conn\| ...)` |
| Warm RAM cache hook | `store.cached_projection(key, loader)` | `store.cachedProjection(key, loader)` | `store.cached_projection(key, loader)` |
| Online compaction | `store.compact(...)` | `store.compact(options)` | `store.compact(options)` |
| Atomic immutable export | `store.seal(dest, ...)` | `store.seal(dest, options)` | `store.seal(dest, options)` |
| Store verification | `validate_store(path)` / `store.validate()` | `validateStore(path)` / `store.validate()` | `validate_store(path)` / `store.validate()` |
| Garbage collection | `store.gc(...)` | `store.gc(options)` | `store.gc(options)` |
| Read-only guest view | `store.read_only_guest()` / `open_read_only_guest(path)` | `store.readOnlyGuest()` / `openReadOnlyGuest(path)` | `store.read_only_guest()` / `open_read_only_guest(path)` |
| Hybrid blobs | `store.blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) | `store.blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) | `store.blobs()` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`) |
| Coarse directory lock | `coarse_lock(path, ...)` / `DirLock` | `coarseLock(path, options)` / `DirLock` | `coarse_lock(path, options)` / `DirLock` |
| Append-only burst inbox | `store.inbox` (`enqueue`, `drain`) | `store.inbox` (`enqueue`, `drain`) | `store.inbox()` (`enqueue`, `drain`) |

### CLI Subcommand Contract

Every language package installs an `fsqlite` executable with identical subcommands,
`--json` schemas, and exit codes (`0`, `1`, `2`, `3`, `4`) defined in
[docs/format-spec.md](../../../format-spec.md):

- `fsqlite info <path> [--json]`: inspect store recognition state, `f2.0` metadata,
  active engine, SQLite version, caller `user_version`, and mount locality.
- `fsqlite validate <path> [--deep] [--json]`: check `fsqlite.json`, SQLite integrity,
  snapshot manifest links, and blob consistency.
- `fsqlite stats <path> [--json]`: report database, WAL, and freelist sizes, page
  utilization, snapshot and lease counts, and blob tier metrics.
- `fsqlite compact <path> [--vacuum] [--json]`: run WAL checkpointing,
  `PRAGMA optimize`, and optional `DirLock`-guarded fail-closed `VACUUM`.
- `fsqlite seal <path> <dest> [--json]`: atomically export an immutable, self-contained
  SQLite snapshot free of parent lock directories and WAL sidecars.
- `fsqlite gc <path> [--dry-run] [--json]`: reclaim expired snapshots, stale reader
  leases, and unreferenced `CasBlobs` beyond grace periods under ABA-safe checks.
- `fsqlite doctor <path> [--json]`: audit mount locality, SQLite version floor
  (`>= 3.51.3`), permissions, stale locks, and WAL or freelist health.
- `fsqlite fsinspect <path> [--json]`: run the read-only OS mount-locality probe and
  report cache-relocation decisions without modifying disk.

## Implementation Plan

### Phase 1: Language-Neutral `f2.0` Conformance Suite (`conformance/`)

- [ ] **Store recognition and permission fixtures:** Build golden directory fixtures
  under `conformance/fixtures/` covering all six recognition states (`not-a-store`,
  `invalid`, `unsupported`, `corrupt`, `in-flight`, `healthy`) for both `wal` and
  `snapshot`, newer `user_version` rejection (`NewerSchemaError`), and non-root `EACCES`
  permission probes gated by `make permission-bits`.
- [ ] **Portable CLI golden contract:** Author machine-readable CLI golden vectors and
  `--json` schemas under `conformance/cli/` covering exit codes (`0`, `1`, `2`, `3`,
  `4`) and output payloads for `info`, `validate`, `stats`, `compact`, `seal`, `gc`,
  `doctor`, and `fsinspect`.
- [ ] **Cross-process `wal` concurrency harness spec:** Define the multi-server
  concurrent reader and writer stress test verifying zero `SQLITE_BUSY` failures under
  `BEGIN IMMEDIATE` with jittered retry, per-process connection guard isolation against
  Unix `fcntl` close-drops-lock bugs, and `(epoch, revision)` cache invalidation across
  processes.
- [ ] **Cross-process `snapshot` race and `SIGKILL` crash harness spec:** Define
  racing-writer and `SIGKILL` crash-injection scenarios across every commit stage
  (snapshot write, `commits/<N>.json` `link(2)` CAS publication, reader lease lifecycle,
  grace-period GC, and `inbox/` draining) confirming zero wedged locks and atomic
  generation visibility.
- [ ] **`DirLock`, `CasBlobs`, and `seal()` negative harness specs:** Specify black-box
  tests for `DirLock` same-host `ESRCH` dead-PID reclamation and owner-token-checked
  release, `CasBlobs` mid-write crash recovery and ABA deduplication GC race protection,
  and `seal()` root-exclusion negative checks proving sealed outputs exclude parent
  locks, WAL/SHM files, and unrelated root entries.
- [ ] **Adapter runner contract:** Document and provide the minimal driver contract so
  Python, TypeScript, and Rust execute the same conformance corpus directly from
  `make check`.

### Phase 2: Python Package and CLI (`packages/python`, `fsqlite`)

- [ ] **Scaffold `packages/python` with `simple-modern-uv` practices:** Initialize
  `src/fsqlite/`, `pyproject.toml`, `uv.toml` (`exclude-newer = "14 days"`,
  `no-build = true`), committed `uv.lock`, `ruff`, `basedpyright`, and `pytest` with
  zero runtime dependencies and a pure-Python `py3-none-any` wheel.
  Activate `python-check` and `python-fix` in [Makefile](../../../../Makefile), wire
  Python matrix jobs in `.github/workflows/ci.yml`, and add the `uv` ecosystem with a
  14-day cooldown in `.github/dependabot.yml`.
- [ ] **Implement durability, mount detection, and `DirLock`:** Build the OS durability
  helper (`F_FULLFSYNC` to `F_BARRIERFSYNC` to `fsync` for files and parent
  directories), read-only `mount` detection (Linux `/proc/self/mountinfo` with `>=`
  mount-prefix matching and macOS `statfs` `MNT_LOCAL` checks without subprocess `flock`
  forks, plus automatic local-disk cache relocation off network `$HOME`), and `dirlock`
  (`mkdir`, atomic `owner.json`, cancellable polling, instant same-host `ESRCH` dead-PID
  reclaim, and token-checked release).
- [ ] **Implement hardened `wal` engine (`LocalStore`):** Build `f2.0` recognition and
  opening, SQLite `>= 3.51.3` guard, hardened WAL configuration, `BEGIN IMMEDIATE` with
  jittered retry, long-lived per-process connection and file-descriptor guard,
  transactional `user_version` migrations with fail-closed `NewerSchemaError`,
  `(epoch, revision)` warm RAM cache projection helper, online `compact()`,
  `read_only_guest()`, and atomic `seal()`.
- [ ] **Implement `blobs` and lock-free `snapshot` engine (`SnapshotStore`):** Build
  `CacheBlobs`, `CasBlobs` (with ABA deduplication guard and crash-safe GC), and
  `ProjectionManifest`. Build `SnapshotStore` with lock-free no-replace `link(2)` CAS
  commit manifests (`commits/<N>.json` pointing to `snapshots/<N>-<uuid>.sqlite`),
  reflink copy where supported, lock-free reader `leases/`, grace-period GC, and
  optional append-only `inbox/` for coalesced multi-writer bursts.
- [ ] **Implement thin CLI, pass conformance, and run validation benchmarks:** Wire the
  thin `fsqlite` CLI (`info`, `validate`, `stats`, `compact`, `seal`, `gc`, `doctor`,
  `fsinspect`), pass 100% of `conformance/`, add a packed-wheel smoke test using
  `uvx --isolated --no-build`, and run multi-server 50k-row descending backfill and
  cloud-agent NFS `$HOME` cache-relocation benchmarks.

### Phase 3: TypeScript Package and CLI (`packages/typescript`, `fsqlite`)

- [ ] **Scaffold `packages/typescript` with hardened `pnpm` config:** Initialize
  `packages/typescript/package.json`, `pnpm-workspace.yaml` (enforcing
  `minimumReleaseAge: 20160`, `minimumReleaseAgeStrict: true`, `strictDepBuilds: true`,
  `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, and explicit `allowBuilds`
  denials), committed `pnpm-lock.yaml`, ESLint, Prettier, `tsc`, `tsdown`, `publint`,
  and `node:test`. Target Node `>= 22.18.0 < 23 || ^24.0.0 || >= 26.0.0` built-in
  `node:sqlite` with zero runtime dependencies.
  Activate `ts-check` and `ts-fix` in [Makefile](../../../../Makefile), add Node CI jobs
  to `.github/workflows/ci.yml`, and add `npm` to `.github/dependabot.yml`.
- [ ] **Implement full `f2.0` TypeScript library and thin CLI:** Port `durability`,
  `mount`, `dirlock`, `wal` (`LocalStore`), `snapshot` (`SnapshotStore`), `blobs`
  (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`), `inbox`, and the thin `fsqlite` CLI
  with full API and exit-code parity against Python.
- [ ] **Pass conformance, tarball smoke test, and Python/TypeScript interop:** Pass 100%
  of `conformance/`, add a `pnpm pack` clean-install and `publint` smoke test, and add
  automated bidirectional Python and TypeScript on-disk interoperability tests covering
  concurrent `wal` reads and writes, `snapshot` CAS races, `CasBlobs` GC, cross-runtime
  `DirLock` contention and dead-PID reclaim, and `seal()`.

### Phase 4: Rust Core Crate and Native CLI (`crates/fsqlite-core`, `crates/fsqlite`)

- [ ] **Scaffold Cargo workspace and audit gates:** Create root `Cargo.toml`, committed
  `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, and `deny.toml`
  (`cargo-deny`). Add a per-worktree `target-owner` stamp guard in
  [Makefile](../../../../Makefile), activate `rust-check`, `rust-fix`, and `rust-audit`,
  add CI jobs for stable, MSRV, and `--no-default-features`, and add `cargo` to
  `.github/dependabot.yml`.
- [ ] **Implement `fsqlite-core` and thin `fsqlite` CLI:** Build `crates/fsqlite-core`
  over `rusqlite` (`bundled` SQLite) with the full `f2.0` feature set (including Darwin
  `F_FULLFSYNC` helper) and CI-verified zero CLI dependencies.
  Build `crates/fsqlite` with a `[lib]` target exporting `run_process` and re-exporting
  `fsqlite-core`, behind a minimal binary `main.rs`.
- [ ] **Pass conformance, crate packaging checks, and three-way interop:** Pass 100% of
  `conformance/`, verify `cargo package --locked`, and pass three-way Python,
  TypeScript, and Rust cross-language interoperability tests exercising shared `wal`
  stores, `snapshot` CAS races, `CasBlobs` ABA-safe GC, `DirLock` handoff, `inbox/`
  draining, and `seal()`.

## Testing Strategy

- **Unit and property/fuzz tests:** Cover `fsqlite.json` state recognition, mount-table
  parsing (nested mounts, escaped mountinfo paths, macOS `MNT_LOCAL`), `DirLock` token
  checks, `CasBlobs` hash validation, and property/fuzz inputs for manifest parsing,
  retry backoff, and blob reference accounting.
- **Multi-process `SIGKILL` crash injection:** Spawn real child processes and kill them
  with `SIGKILL` (or `os._exit`) across every `wal` write, `compact()`, `seal()`,
  `snapshot` staging and `link(2)` publication, `CasBlobs` write/GC, and `DirLock`
  window; verify subsequent opens recover cleanly with zero data corruption or wedged
  locks.
- **Permission-bit (`EACCES`) non-root enforcement:** Gate language test suites on
  `make permission-bits` so root containers (`CAP_DAC_OVERRIDE`) fail fast rather than
  passing read-only and `EACCES` tests vacuously.
  Verify `read_only_guest()` and read-only directories fail closed without mutating the
  store.
- **50k-row multi-server contention and descending backfill benchmarks:** Measure
  concurrent multi-server read and write latency alongside 50,000-row descending-key
  backfills, tracking sub-millisecond reads, ~1 to 5 ms local WAL writes, WAL growth
  bounds, B-tree fragmentation before and after `compact()`, and `(epoch, revision)`
  warm-cache hit rates.
- **Real two-host NFSv4.1 validation gate for `snapshot` mode:** Exercise
  `SnapshotStore` CAS publication (`link(2)`), reader leases, grace-period GC, and
  `inbox/` coalescing across two distinct hosts mounting a real NFSv4.1 export (not
  loopback mounts alone), plus verify automatic cache relocation for
  `durability="cache"` stores on an NFS `$HOME`.
- **Packaged-artifact smoke tests:** Validate every publishable artifact in an isolated
  environment: pure-Python wheel via `uvx --isolated --no-build`, npm tarball via
  `pnpm pack` plus `publint`, and Rust crates via `cargo package --locked` with MSRV and
  `--no-default-features`.
- **Unified handoff gate:** Require `make check` (Markdown formatting, doc link and
  editorial checks, and all active language suites) to pass locally and in CI on both
  Linux and macOS before closing any implementation bead.

## Rollout Plan

1. **Dogfood Phase 2 in Python before freezing `f2.0`:** Run the Phase 2 Python package
   on real multi-server repository-cache workloads (50k-row backfills, concurrent
   servers and CLIs, and cloud-agent NFS `$HOME` environments).
   Feed any invariant refinements back into
   [docs/format-spec.md](../../../format-spec.md) and `conformance/` before locking in
   TypeScript and Rust parity.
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
  non-local mount.**
  - **Provisional default:** Fail closed with an explicit non-local mount error unless
    the caller explicitly selects `engine="snapshot"`.
  - **Trade-off:** Silently switching an authoritative store to `snapshot` alters write
    latency, snapshot disk usage, and GC expectations; failing closed requires an
    explicit caller opt-in while keeping `durability="cache"` relocation automatic.
- **D2: Pure-NFS degraded fallback default for `durability="cache"` when even `/tmp` is
  non-local.**
  - **Provisional default:** Fall back to a process-local `:memory:` SQLite database
    paired with lock-free disk blobs, with an opt-in atomic-replace `immutable=1`
    snapshot mode for stores up to `10 MiB`.
  - **Trade-off:** `:memory:` avoids every network lock hazard and preserves persistent
    blob reuse across runs; opting into atomic-replace `immutable=1` snapshots covers
    small shared caches that need cross-process index persistence without risking
    expensive full-file rewrites on large caches.
- **D3: Optional Maturin `bindings = "bin"` CLI wheel for `crates/fsqlite` after Phase
  4.**
  - **Provisional default:** Defer.
  - **Trade-off:** The pure-Python `fsqlite` wheel from Phase 2 already delivers
    `uvx --isolated --no-build fsqlite` without native wheel build matrices across Linux
    glibc/musl, macOS, and Windows; revisit only if operator CLI benchmarks show Python
    startup or large-store validation latency becoming a practical bottleneck.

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
