# Core Principles, Goals, and Guidelines

`fsqlite` is a server-free SQLite and hybrid blob storage toolkit for multi-process
local applications and coding agents.
Every engine, API default, and on-disk change in `fsqlite` must satisfy the goals, ten
normative principles, and workload boundaries below.

For the detailed system layout see [System Architecture](architecture.md).
For exact on-disk schemas, recognition rules, durability barriers, and CLI exit codes
see the [Normative `f2.0` Format Specification](format-spec.md).
For language-specific toolchains, testing, and conformance rules see
[Polyglot Engineering Guidelines](polyglot-guidelines.md).

## Why fsqlite Exists

Modern local-first applications rarely run as a single process.
A typical installation runs several local web or RPC servers, a native desktop shell,
short-lived CLI commands, background sync workers, and coding agents against one shared
workspace directory.
Running a dedicated database daemon adds installation, lifecycle, port-management, and
crash-supervision overhead that local developer tools and desktop apps cannot afford.

Plain SQLite has the right core engine for this environment: ACID transactions, B-tree
indexing, full-text search (FTS5), single-file portability, and microsecond local reads.
In multi-process deployments, however, applications using raw SQLite repeatedly hit
eight failure modes:

1. **`BEGIN DEFERRED` lock-upgrade deadlocks:** Drivers such as Python’s `sqlite3` open
   transactions with `BEGIN DEFERRED` by default.
   When two processes read under `SHARED` locks and then both attempt a write upgrade to
   `RESERVED`, SQLite detects the deadlock and returns `SQLITE_BUSY` immediately instead
   of waiting for `busy_timeout`.
2. **Rollback-journal reader-blocks-writer stalls:** In `DELETE` or `TRUNCATE` journal
   mode, a long-running read (such as a streaming HTTP handler, interactive search, or
   CLI export) holds a `SHARED` lock that stalls every writer, and a pending writer then
   blocks new readers.
3. **The Unix `fcntl` close-drops-lock hazard:** POSIX requires `close(fd)` to release
   every `fcntl` byte-range lock held by the calling process on that inode, even locks
   acquired by a different thread or SQLite connection.
   Opening and closing the active database file in-process to hash bytes, inspect
   headers, or run a temporary connection silently drops another thread’s SQLite lock
   and risks corruption.
4. **Unreliable `flock` and WAL `-shm` on network mounts:** SQLite WAL mode relies on
   memory-mapped shared memory (`-shm`) and POSIX locks that require coherent
   single-host page caches.
   On NFS, SMB, 9p, and FUSE mounts (common in cloud-agent sandboxes where `$HOME` is
   network-backed), `-shm` coherence breaks and BSD `flock` fails with `ENOLCK` or
   `EOPNOTSUPP`, acts only host-locally, or wedges on stale lock managers.
5. **WAL growth, freelist bloat, and descending-insert B-tree fragmentation:**
   Long-lived readers pin WAL frames and let `-wal` files grow unboundedly; mass
   deletions leave unreturned freelist pages; bulk API backfills inserted in descending
   timestamp order (`ORDER BY created_at DESC`) trigger uneven B-tree leaf splits that
   waste roughly 50% of page space unless compacted once after backfill.
6. **Silent corruption on network filesystems:** Opening a live WAL database across NFS
   or 9p can succeed without raising an immediate error while two processes diverge on
   `-shm` WAL-index state, silently corrupting pages or dropping committed writes.
7. **Guest read-only opens creating sidecar files or failing:** Opening a WAL database
   with standard read-only flags still attempts to create or lock `-shm` and `-wal`
   files, failing on read-only directories (`EACCES`, `EROFS`) or mutating directory
   contents when an inspection tool should leave the store untouched.
8. **Mixed blob and metadata anti-patterns:** Storing multi-kilobyte or megabyte
   payloads inside SQLite creates overflow-page chains, inflates WAL frames and backups,
   and evicts index pages from cache.
   Storing thousands of tiny 100-byte JSON sidecar files on a 4 KiB-block filesystem
   wastes up to 40x disk space and turns directory scans into thousands of `stat`
   syscalls.

`fsqlite` addresses all eight failure modes behind one language-neutral directory
contract (`f2.0`), implemented with identical semantics in Python, TypeScript, and Rust.

## Goals and Explicit Non-Goals

### Goals

- **Fast multi-process local concurrency:** Sub-millisecond reads and ~1 to 5 ms
  multi-process writes on local POSIX disks without a database server or `flock`.
- **Network-mount safety without data loss:** Lock-free atomic snapshot publication
  (`snapshot` engine) for NFS, 9p, SMB, and versioned exports, plus automatic local-disk
  relocation for disposable caches on network-backed `$HOME`.
- **Complete SQLite compatibility:** Native access to FTS5, triggers, transactional
  `ALTER TABLE` migrations, `AUTOINCREMENT`, `ON CONFLICT`, virtual tables, `ANALYZE`,
  and existing ORMs.
- **Bounded-time crash recovery:** Automatic recovery after `os._exit()`, `SIGKILL`, or
  OOM termination without manual lock cleanup.
- **Disciplined hybrid storage:** Explicit authority models separating compact SQLite
  metadata from plain or content-addressed disk blobs.
- **Minimal runtime footprint:** Zero runtime dependencies in Python and TypeScript, a
  minimal audited Rust core, and one shared conformance suite across all three
  languages.

### Explicit Non-Goals

- **Tiny single-file state (`<= 512 KiB to 1 MiB` and `<= ~1,000` rows):** A single
  atomically replaced JSON file (write sibling temp file, fsync, rename) is simpler,
  diffable in Git, and needs no store directory or SQLite engine.
- **Multi-host high-throughput OLTP:** Workloads requiring sustained concurrent writes
  across independent machines belong in a client/server database (such as PostgreSQL) or
  a dedicated RPC service, not a shared filesystem directory.
- **Consumer cloud-sync folders (Dropbox, iCloud Drive, OneDrive, Google Drive):**
  Consumer sync clients copy files asynchronously, generate conflicted duplicates out of
  band, and break atomic rename and POSIX `link(2)` invariants.
  `fsqlite` never supports live stores inside consumer sync folders.
  To move data across a sync folder, export a self-contained database file with
  `seal()`.
- **Adversarial multi-tenant isolation:** `fsqlite` defends against crashes, races,
  misconfigured mounts, and accidental misuse among cooperative local processes under OS
  file permissions. It does not defend against a hostile process with write permissions
  forging manifests or overwriting published files.
- **ORM or migration framework replacement:** `fsqlite` manages store layout, connection
  lifecycle, transactions, and `user_version` guards.
  Callers write their own SQL or connect their existing query builder or ORM.

## Ten First Principles

These ten invariants are normative.
Any change to engine behavior, defaults, CLI commands, or the `f2.0` format must uphold
every principle below.

### P1: Zero BSD `flock` Anywhere

Runtime code and test suites never call `flock(2)`, and mount detection never forks a
child process to probe `flock` behavior.

BSD `flock` semantics vary across operating systems and filesystems: NFS lock managers
can hang or downgrade locks silently, 9p and FUSE mounts may enforce `flock` only within
one host, and inherited descriptors across `fork()` create subtle lock retention bugs.
Instead, `fsqlite` uses three lock-clean mechanisms:

- `wal` relies solely on SQLite’s built-in WAL locking, and only after verifying the
  path sits on a local POSIX filesystem.
- `snapshot` commits through POSIX no-replace `link(2)` compare-and-swap with zero file
  locks.
- Coarse directory maintenance uses `DirLock` (`mkdir` plus `owner.json` metadata).

### P2: Right Physical Engine for the Filesystem

One logical `f2.0` directory contract supports two physical engines matched to
filesystem physics:

- **`wal` (default on verified local POSIX disk):** Direct SQLite WAL (`>= 3.51.3`) with
  `BEGIN IMMEDIATE`, `busy_timeout`, jittered retry on transient contention, long-lived
  per-process connection guards, and bounded checkpoints.
  Local disk never pays the write amplification of full-database copy-on-write per
  transaction.
- **`snapshot` (for NFS, 9p, SMB, FUSE, or immutable versioned artifacts):** Lock-free
  compare-and-swap publication of immutable SQLite snapshot files via no-replace
  `link(2)` on numbered commit manifests (`commits/<N>.json` pointing to
  `snapshots/<N>-<uuid>.sqlite`), time-bounded reader leases, grace-period GC, reflink
  copy where supported, and an optional append-only `inbox/` for coalescing bursty
  writes.

Fast, read-only OS mount detection (`mountinfo` on Linux using `>=` mount-prefix
matching, `statfs` `MNT_LOCAL` on macOS) refuses to open a live `wal` store on a
non-local mount. When a caller opens a disposable `durability="cache"` store whose
configured directory sits on a network mount (such as NFS `$HOME` in a cloud-agent
sandbox), `fsqlite` automatically relocates the live `wal` database onto a verified
local temporary or runtime directory and falls back cleanly if no local filesystem is
available.

### P3: 100% SQLite Feature Parity

Both engines execute ordinary SQLite statements directly and never require SQLite’s
optional Session extension (`SQLITE_ENABLE_SESSION`).

The Session extension is omitted from many system Python and embedded SQLite builds,
rejects DDL replay, interacts poorly with triggers and virtual tables, and restricts
table designs. By keeping standard SQLite at the core of both `wal` and `snapshot`,
`fsqlite` guarantees full support for FTS5 full-text indexes, triggers, transactional
`ALTER TABLE` schema migrations, `AUTOINCREMENT`, `ON CONFLICT` upserts, virtual tables,
generated columns, `ANALYZE`, custom SQL functions, and standard ORMs.

### P4: Instant, Automatic Crash Recovery Under `os._exit()` and `SIGKILL`

No normal read or write operation may hold a non-expirable lockfile that leaves the
store wedged after an abrupt crash (`os._exit()`, `SIGKILL`, OOM kill, or dropped
terminal session).

- **`wal`:** SQLite recovers uncommitted WAL frames automatically on the next connection
  open without operator intervention.
- **`snapshot`:** A writer stages and fsyncs the candidate snapshot file before
  attempting one lock-free `link(2)` of `commits/<N>.json`. If the writer dies at any
  point, readers continue reading the prior committed manifest and GC sweeps the
  unreferenced staging file after the grace window.
  Readers record lightweight lease files and never hold blocking locks.
- **`DirLock`:** Directory-level maintenance operations (`VACUUM`, mirror refreshes,
  staging, GC) acquire a `mkdir` lock containing `owner.json` (PID, host identifier,
  process start fingerprint, timestamp, and TTL). If a contender observes a same-host
  PID for which `kill(pid, 0)` returns `ESRCH`, the owner is provably dead and the
  contender reclaims the lock immediately via atomic rename-then-remove rather than an
  unsafe in-place recursive delete.

### P5: Fail-Closed Store Recognition and Forward Compatibility

Opening or inspecting a directory classifies it into exactly one of six mutually
exclusive states defined in [format-spec.md](format-spec.md): `not-a-store`, `invalid`,
`unsupported`, `corrupt`, `in-flight`, or `healthy`.

- Destructive maintenance (`compact`, `gc`, `repair`, cache replacement) refuses to
  operate on `not-a-store`, `invalid`, `unsupported`, or ambiguous directories and fails
  closed.
- Normal `open()` never silently upgrades the `f2.0` store format or alters the caller’s
  application schema.
- `PRAGMA application_id` belongs exclusively to `fsqlite` for format recognition;
  `PRAGMA user_version` belongs exclusively to the caller.
- If a database’s `user_version` is greater than the caller’s declared supported
  version, `open()` raises `NewerSchemaError` instead of silently misreading or
  overwriting newer schema structures.

### P6: Zero Runtime Dependencies in Python and TypeScript

`packages/python` ships a pure-Python `py3-none-any` wheel built strictly on Python
3.12+ standard library modules (`sqlite3`, `fcntl`, `os`, `pathlib`, `json`, `hashlib`).
`packages/typescript` ships pure ESM TypeScript built strictly on Node’s built-in
modules (`node:sqlite`, `node:fs`, `node:crypto`, `node:path`). `crates/fsqlite-core`
maintains a minimal, `cargo-deny`-audited dependency graph over bundled `rusqlite`, with
CLI dependencies confined to the binary crate.

Zero runtime dependencies in Python and TypeScript remove transitive supply-chain risk,
eliminate native-extension build matrices and CPython ABI breakage, keep CLI cold-start
latency low, and allow locked desktop distributions to install `fsqlite` directly under
hash-pinned `--no-build` policies.

### P7: Explicit Data Placement and Two-Store Authority for Blobs

Data placement follows a strict three-tier boundary:

| Tier | Workload Size and Shape | Storage Choice | Reason |
| --- | --- | --- | --- |
| Tier 1 | `<= 512 KiB to 1 MiB` total and `<= ~1,000` rows | Single atomic JSON file (not `fsqlite`) | Minimal overhead; readable and diffable without a database |
| Tier 2 | `> 1,000` rows, indexed queries, or tiny `< 2 to 4 KiB` records | Compact SQLite (`wal` or `snapshot`) | Avoids ~40x block waste of 100-byte files on 4 KiB blocks and replaces thousands of `stat` calls with B-tree lookups |
| Tier 3 | Large payloads `>= 4 to 16 KiB` (documents, diffs, transcripts, images, HTTP bodies) | Plain or content-addressed disk files (`blobs`) | Prevents SQLite overflow-page bloat, keeps WAL frames and backups small, and preserves B-tree cache density |

Whenever a store combines SQLite with disk blobs, it must pick exactly one of three
explicit authority models rather than an ambiguous dual-master layout:

1. **Model 1 (`ProjectionManifest`: Canonical Files -> Projection):** Plain files on
   disk are the source of truth.
   SQLite stores a rebuildable query index synchronized against file paths, sizes,
   timestamps, or content hashes.
   Deleting and rebuilding the SQLite index loses zero canonical data.
2. **Model 2 (`CacheBlobs`: Upstream API -> Dual Disposable Cache):** A remote API or
   upstream service is the source of truth.
   Both SQLite metadata and disk blob files are a disposable local cache that can be
   invalidated, relocated off NFS, or wiped cleanly without data loss.
3. **Model 3 (`CasBlobs`: SQLite Pointer Authority -> Write-Ahead CAS Blobs):** SQLite
   is the authoritative state holding content-addressed digests (`sha256`). Writers
   publish the immutable blob file (`write -> durable fsync -> atomic link or rename`)
   strictly before committing the SQLite row that references it.
   Garbage collection deletes unreferenced blobs only after a safety grace window and
   with ABA-safe re-verification against live SQLite references, preventing deletion of
   a blob written by a concurrent transaction between blob publication and SQLite
   commit.

### P8: Bounded Storage and Predictable Performance

Disk usage and query latency must stay predictable across long-lived processes and large
imports:

- **Bounded WAL growth:** Configure `journal_size_limit` and `wal_autocheckpoint`
  defaults so `-wal` files do not expand without bound, and provide explicit `compact()`
  for controlled `PRAGMA wal_checkpoint(TRUNCATE)` and optional `VACUUM`.
- **Automatic planner hygiene:** Run `PRAGMA optimize` on clean close and periodic
  maintenance so SQLite refreshes table statistics automatically.
- **Post-backfill compaction:** Bulk backfills fetched in reverse chronological order
  (`DESC`) leave roughly 50% empty space inside B-tree leaf pages due to split
  heuristics. `fsqlite` exposes one-shot post-backfill compaction
  (`compact(vacuum=True)`) to reclaim that fragmentation deterministically.
- **Cross-process warm RAM caches:** Stores expose a monotonic `(epoch, revision)` hook
  combining `PRAGMA data_version` with store-level epoch and generation tracking.
  Multi-process servers can cache hot read models in RAM with microsecond hit latency
  and invalidate them accurately whenever another process commits or compacts.

### P9: The CLI Invents Nothing; Every Implementation Gives the Same Answer

Every operational capability (`info`, `validate`, `stats`, `compact`, `seal`, `gc`,
`doctor`, `fsinspect`) lives in the core library first.
The `fsqlite` CLI is a thin presentation, argument-parsing, and exit-code wrapper over
those library calls; it never implements private recovery or mutation logic unavailable
to library callers.

Python, TypeScript, and Rust replay one shared black-box conformance corpus
(`conformance/`) and cross-language interoperability matrix.
Any store created, mutated, compacted, or sealed by one runtime must validate and read
identically in the other two.
Behavioral changes update [format-spec.md](format-spec.md) and `conformance/` in the
same pull request.

### P10: Honest Filesystem Physics and Explicit Trust Boundaries

`fsqlite` documents real hardware and filesystem cost curves instead of masking them:

- **`snapshot` write scaling:** Every `snapshot` commit produces a new immutable SQLite
  snapshot file, so commit I/O scales as $O(H)$ with database size $H$. Copy-on-write
  reflinks (`FICLONE` / `clonefile`) reduce copy cost on supporting filesystems, and the
  optional `inbox/` coalesces bursty multi-writer updates into batched snapshot
  publications. `snapshot` intentionally trades higher write amplification for lock-free
  network-mount safety and lock-free reads.
- **Cross-host network verification:** Single-host loopback mounts do not reproduce real
  NFS attribute caching, close-to-open consistency delays, or multi-client `link(2)`
  races. Network-mount guarantees are validated on real cross-host NFS setups rather than
  inferred from local-disk tests.
- **Explicit trust boundaries:** `f2.0` assumes cooperative processes obeying the
  protocol under standard OS permissions.
  Validation (`validate`, `doctor`) detects crash remnants, accidental misuse, and
  bit-level corruption; it is not a cryptographic tamper-proofing layer against a
  hostile local writer.

## Workload Selection Guide

Use the table below to pick the right engine, durability mode, or non-`fsqlite`
alternative before creating a store.

| Workload and Environment | Recommended Choice | Why |
| --- | --- | --- |
| Small local config or state (`<= 512 KiB to 1 MiB`, `<= ~1,000` rows) | Single atomic JSON file (not `fsqlite`) | Lower operational surface; diffable and inspectable without SQLite |
| Multi-process local app, RPC server, desktop shell, CLI, or coding agent on local disk | `fsqlite` (`wal`) | Sub-millisecond reads, ~1 to 5 ms writes, zero `flock`, automatic crash recovery |
| Disposable local cache where `$HOME` may sit on NFS or 9p (cloud-agent sandbox) | `fsqlite` (`wal`, `durability="cache"`) | Automatic read-only mount detection relocates live WAL onto verified local disk |
| Durable store on NFS, 9p, or SMB with low-to-moderate write frequency, or immutable versioned artifacts | `fsqlite` (`snapshot`) | Lock-free `link(2)` CAS commits; zero `-shm`, zero `flock`, zero `fcntl` lock wedges |
| Bursty concurrent writers sharing an NFS, 9p, or SMB directory | `fsqlite` (`snapshot` with `inbox/`) | Writers append small batch envelopes and coalesce snapshots to amortize $O(H)$ copy cost |
| Structured metadata paired with payloads `>= 4 to 16 KiB` (documents, diffs, transcripts, media, HTTP responses) | `fsqlite` (`wal` or `snapshot`) with `blobs` | Keeps SQLite compact and fast while storing bodies as plain or CAS files under one authority model |
| Read-only inspection by tools, backups, or guests on a `wal` directory without write permission | `read_only_guest()` or `seal()` | Avoids creating `-shm`/`-wal` sidecars or failing with `EACCES` / `EROFS` |
| High-throughput multi-host OLTP or multi-tenant server state | PostgreSQL or dedicated service (not `fsqlite`) | Requires server-coordinated locking and network replication beyond shared-filesystem physics |
| Live database inside Dropbox, iCloud Drive, OneDrive, or Google Drive | Unsupported; keep live store local and export via `seal()` | Consumer sync clients break atomic rename and link semantics and create conflicted file forks |

### Choosing a Hybrid Blob Authority Model

When your store uses `blobs` for payloads `>= 4 to 16 KiB`, choose the authority model
by asking which store owns ground truth:

- **Files on disk are already authoritative** (for example, workspace source files,
  Markdown notes, or downloaded artifacts edited directly on disk): use **Model 1
  (`ProjectionManifest`)** so SQLite stays a disposable, rebuildable index.
- **An upstream API or remote store is authoritative** (for example, cached GitHub
  responses, synced package metadata, or rendered previews): use **Model 2
  (`CacheBlobs`)** so both SQLite and disk blobs evict and rebuild together.
- **Local application mutations are authoritative** (for example, local history,
  captured transcripts, or versioned attachments created by the app): use **Model 3
  (`CasBlobs`)** so SQLite owns the pointer graph and write-ahead content-addressed
  blobs with ABA-safe GC prevent dangling references and silent data loss.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
