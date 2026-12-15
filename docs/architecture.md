# Architecture: fsqlite Store Engines and Hybrid Primitives

**Date:** 2026-12-15

**Status:** Approved

## Overview

`fsqlite` is a server-free SQLite and hybrid blob storage toolkit designed for
multi-process local applications, background workers, and coding agents across Python,
TypeScript, and Rust.
Rather than introducing a database daemon or replacing SQLite with a custom storage
engine, `fsqlite` wraps ordinary SQLite behind one language-neutral directory contract
(`f2.0`) and pairs it with mount-aware engine selection, lock-free snapshot publication,
hybrid plain-file blob storage, and coarse directory locking.

Modern local-first applications routinely run several independent processes against a
single workspace directory: multiple HTTP or RPC servers, a desktop UI shell,
short-lived CLI commands, sync workers, and autonomous agents.
Plain SQLite is fast and durable on a local disk, but multi-process callers repeatedly
hit the same low-level failure modes: `BEGIN DEFERRED` lock-upgrade deadlocks, Unix
`fcntl` close-drops-lock bugs, broken `flock` and `-shm` behavior on network filesystems
such as NFS-backed cloud-agent `$HOME` directories, post-backfill B-tree bloat, and poor
storage trade-offs when mixing small metadata rows with multi-kilobyte blobs.

This document describes the system architecture of `fsqlite`: how its six components
interact, why it provides both a hardened local `wal` engine and a lock-free `snapshot`
compare-and-swap (CAS) engine, how hybrid blob storage and coarse directory locks
compose with both engines, and what security and scaling envelopes govern production
use. Exact byte layouts, JSON schemas, durability syscalls, and normative
`MUST`/`MUST NOT` invariants live in
[Normative `f2.0` Format Specification](format-spec.md).

## Goals and Non-Goals

### Goals

- **Multi-process safety without `flock` or daemons:** Support concurrent servers, CLIs,
  desktop apps, and agents against one directory with zero external broker processes and
  zero BSD `flock` calls.
- **Filesystem-appropriate execution:** Automatically detect mount locality in under 1
  ms without forking subprocesses, running hardened SQLite WAL on verified local POSIX
  disks and lock-free CAS snapshots on network or shared mounts.
- **100% SQLite feature parity:** Run standard SQLite transactions without the optional
  Session extension, preserving FTS5, triggers, transactional DDL (`ALTER TABLE`),
  `AUTOINCREMENT`, `ON CONFLICT`, virtual tables, `ANALYZE`, and ORMs.
- **Cloud-agent cache resilience:** Automatically relocate disposable
  `durability="cache"` stores off network-mounted `$HOME` paths onto verified owner-only
  local directories, degrading cleanly when no local disk exists.
- **First-class hybrid blob storage:** Support clean separation between compact SQLite
  metadata and plain or content-addressed disk files (`blobs`) with crash-safe commit
  and garbage collection.
- **Polyglot interoperability:** Guarantee identical on-disk behavior, recognition
  states, and CLI exit codes across zero-runtime-dependency Python (`sqlite3`),
  zero-runtime-dependency TypeScript (`node:sqlite`), and native Rust (`rusqlite`).

### Non-Goals

- **High-throughput distributed OLTP across network hops:** `snapshot` handles
  concurrent multi-host NFS/SMB writers safely, but full-file copy-on-write publication
  is not a substitute for PostgreSQL or a networked consensus store under thousands of
  writes per second.
- **Row-level multi-master CRDT merging:** Writers serialize through SQLite WAL on local
  disk or optimistic compare-and-swap retries (with optional `inbox/` coalescing) on
  snapshot stores; `fsqlite` does not perform automatic semantic conflict merging across
  arbitrary schemas.
- **Transparent network-mount WAL:** `fsqlite` never attempts to emulate `-shm` or POSIX
  byte-range locks over NFS, SMB, 9p, or FUSE; authoritative `wal` stores fail closed on
  non-local mounts.
- **Untrusted adversarial multi-tenant sandboxing:** Processes with write permissions on
  the store directory are treated as cooperative writers under the host OS permission
  boundary, not mutually hostile tenants.

## System Context

All callers (application libraries, background workers, agents, and the operator CLI)
enter `fsqlite` through the **Mount Locality Gate** (`mount`), which validates
filesystem locality against the store’s `engine` and `durability` policy before touching
SQLite. From there, traffic routes to either the local `wal` engine or the lock-free
`snapshot` CAS engine.
Both engines share optional hybrid `blobs` primitives, coarse `DirLock` maintenance
locks, standard read-only SQLite export surfaces (`read_only_guest()` and `seal()`), and
the schema-agnostic operator CLI.

```mermaid
flowchart TB
    Callers["Client Apps, Multi-Server, CLI, and Coding Agents"]
    Gate["Mount Locality Gate (mount)"]
    Wal["wal Engine / LocalStore (Verified Local POSIX Disk)"]
    Snap["snapshot Engine / SnapshotStore (NFS, SMB, 9p, Immutable Generations)"]
    Blobs["Hybrid Blobs (CacheBlobs, CasBlobs, ProjectionManifest)"]
    Lock["Coarse DirLock (mkdir and owner.json)"]
    Readers["Standard SQLite Readers (read_only_guest, seal)"]
    Cli["Schema-Agnostic Operator CLI (info, validate, stats, compact, seal, gc, doctor, fsinspect)"]

    Callers --> Gate
    Gate -->|"Local disk or relocated cache"| Wal
    Gate -->|"Network mount or versioned snapshots"| Snap
    Wal --> Blobs
    Snap --> Blobs
    Wal -.->|"Maintenance only (compact, gc)"| Lock
    Snap -.->|"Maintenance only (gc, rebuild)"| Lock
    Wal --> Readers
    Snap --> Readers
    Cli --> Gate
    Cli --> Wal
    Cli --> Snap
    Cli --> Blobs
    Cli --> Lock
```

## Component Design

### Component 1: Mount Locality and Cache Placement (`mount`)

**Responsibility:** Classify whether a target path resides on a verified local POSIX
filesystem before opening SQLite, enforce the `durability` placement policy, and
relocate disposable caches off network mounts automatically.

**Detection mechanism:** Mount inspection is strictly read-only, executes in under 1 ms,
writes nothing to disk, and never forks a subprocess or runs a `flock` probe.
Before querying the OS, `mount` resolves the target path (or its nearest existing
ancestor when creating a new store) through `realpath` so symlinks pointing onto an NFS
mount cannot disguise a non-local destination.

- **Linux (`/proc/self/mountinfo`):** Parses `/proc/self/mountinfo`, unescaping octal
  sequences (such as `\040` for spaces) in mount points and matching on exact directory
  boundaries (`target == mount`, `mount == "/"`, or `target` starts with `mount + "/"`).
  When selecting the winning entry, the matcher uses
  **`mount.length >= best.mount.length`** rather than strict `>`. Because the kernel
  lists mounts in chronological mount order, an over-mount attached at the exact same
  directory path appears later in `/proc/self/mountinfo` and shadows the earlier mount;
  strict `>` would return the shadowed filesystem.
  The filesystem type immediately following the `" - "` separator is classified against
  a local POSIX allowlist (`ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `zfs`, `tmpfs`,
  `ramfs`, `f2fs`, `jfs`, `overlay`) and a network/FUSE denylist (`nfs`, `nfs4`, `cifs`,
  `smb3`, `smbfs`, `9p`, `fuse`, `fuse.*`, `sshfs`, `virtiofs`, `ceph`, `glusterfs`,
  `lustre`, `afs`, `davfs`). Unrecognized filesystem types classify as `unknown` and
  fail closed as non-local.
- **macOS (`statfs`):** Calls `statfs(2)` on the resolved ancestor and requires BOTH the
  `MNT_LOCAL` (`0x00001000`) flag in `f_flags` AND a clean check against the
  `f_fstypename` denylist (`nfs`, `smbfs`, `afpfs`, `webdav`, `fuse`, `macfuse`,
  `osxfuse`, `fusefs`, `virtiofs`, `9p`, `sshfs`, `cifs`, `autofs`). Checking both
  prevents user-space FUSE or virtualized drivers that set `MNT_LOCAL` from bypassing
  the gate.

**Placement policy matrix:**

| Store `engine` | Store `durability` | Verified Local Mount | Non-Local or Unknown Mount (NFS, SMB, 9p, FUSE) |
| --- | --- | --- | --- |
| `wal` | `authoritative` | Open directly in place | **Fail closed** (`NonLocalMountError`); never open live WAL |
| `wal` | `cache` | Open directly in place | **Auto-relocate** to verified `0700` local directory; pure-NFS fallback if none exists |
| `snapshot` | `authoritative` | Open directly (reflink-accelerated) | Open directly (lock-free CAS safe on shared mounts) |
| `snapshot` | `cache` | Open directly | Open directly (or relocate to local disk when caller requests local speed) |

**Disposable cache relocation and pure-NFS degradation:** Cloud-agent sandboxes
frequently mount `$HOME` over NFS or 9p while keeping runtime and scratch directories on
local tmpfs or NVMe.
When a caller opens a `wal` store with `durability="cache"` under a non-local path,
`mount` derives a deterministic hash key from the canonical requested path and probes
local candidates in order:

1. `$XDG_RUNTIME_DIR/fsqlite-cache/<path-hash>` (must resolve to a verified local mount,
   pass `O_NOFOLLOW`, be owned by `geteuid()`, and have mode `0700`).
2. `$TMPDIR` or `/tmp` under `fsqlite-cache-<uid>/<path-hash>` (parent verified local,
   subdirectory created with `0700` and verified via `lstat()` to be a non-symlink
   directory owned by `geteuid()`, preventing `/tmp` pre-creation hijacking).
3. **Pure-NFS degraded fallback:** If no verified local mount is available anywhere on
   the host, a `durability="cache"` store never falls back to live WAL on NFS. Instead,
   it degrades cleanly according to caller configuration to either an in-process
   `:memory:` SQLite cache or a read-only atomic-replace snapshot cache.

### Component 2: Hardened Local WAL Engine (`wal` / `LocalStore`)

**Responsibility:** Provide the default high-performance multi-process store on verified
local POSIX disks with sub-millisecond reads, ~1 to 5 ms serialized writes, instant
crash recovery after `SIGKILL` or `os._exit()`, and zero `flock`.

**Connection profile and hardening:** After `mount` admits the store directory, every
connection applies a strict PRAGMA baseline before executing caller SQL:

- `PRAGMA journal_mode = WAL;` enables concurrent readers and writers without
  reader-blocks-writer stalls.
- `PRAGMA synchronous = FULL;` (plus `PRAGMA fullfsync = ON;` on macOS) for
  `durability="authoritative"` stores so every committed transaction survives power
  loss; `PRAGMA synchronous = NORMAL;` for `durability="cache"` stores where
  process-crash safety suffices.
- `PRAGMA busy_timeout = 5000;` waits up to 5 seconds for transient write lock holders.
- `PRAGMA foreign_keys = ON;` enforces referential integrity consistently across all
  connections.
- `PRAGMA temp_store = MEMORY;` avoids creating temporary files on disk for sorting and
  CTE materialization.
- `PRAGMA wal_autocheckpoint = 1000;` bounds WAL growth to roughly 4 MiB under normal
  workloads.
- `SQLITE_DBCONFIG_DEFENSIVE` is enabled wherever the runtime binding exposes it,
  blocking writable-schema corruption and unintended header manipulation.
- `PRAGMA application_id = 0x4653514C;` (`"FSQL"`) is written at initialization and
  verified on open.

**Transaction discipline (`BEGIN IMMEDIATE` and jittered retry):** Language drivers such
as Python’s `sqlite3` default to implicit `BEGIN DEFERRED` transactions.
If two connections open deferred transactions, perform reads, and then attempt writes,
SQLite detects a lock-upgrade deadlock and immediately returns `SQLITE_BUSY` without
consulting `busy_timeout`. `LocalStore` disables implicit driver transactions
(`isolation_level = None` in Python, explicit transaction statements in TypeScript and
Rust) and opens every mutating unit of work with `BEGIN IMMEDIATE`. Acquisition and
commit run inside a bounded full-jitter exponential backoff loop retrying `SQLITE_BUSY`,
`SQLITE_BUSY_SNAPSHOT`, and `SQLITE_LOCKED`, rolling back cleanly before each retry.

**SQLite `>= 3.51.3` guard:** On open, `LocalStore` checks `sqlite_version()`. Versions
`>= 3.51.3` run full WAL maintenance (including `TRUNCATE` and `RESTART` checkpoints).
On older SQLite builds (`< 3.51.3`), `LocalStore` records a diagnostic warning (surfaced
by `fsqlite doctor` and `fsqlite info`) and restricts maintenance checkpoints to
coarse-`DirLock`-guarded `PRAGMA wal_checkpoint(PASSIVE)` so historical checkpoint edge
cases cannot trigger under concurrent load.

**Long-lived per-process connection guard:** POSIX `fcntl` record locks are associated
with the `(pid, inode)` pair rather than an open file descriptor.
If one thread in a process holds an active SQLite lock on `data.sqlite` and another
thread opens and closes any file descriptor referencing that same inode (including a
short-lived diagnostic handle or secondary SQLite connection), the OS kernel silently
releases every POSIX lock held by the process on `data.sqlite`. `LocalStore` prevents
this hazard through a process-wide registry keyed by `(st_dev, st_ino)` that owns
long-lived connections, serializes writer access and connection teardown within the
process, and forbids ad-hoc `open`/`close` cycles against `data.sqlite` while a store
handle is live.

**Transactional `user_version` migrations:** `PRAGMA user_version` is strictly
caller-owned. `open()` never upgrades the caller schema implicitly; if the caller
declares an expected schema ceiling and on-disk `user_version` exceeds it, `open()`
fails closed with `NewerSchemaError`. Caller-supplied migrations execute inside a single
`BEGIN IMMEDIATE ... COMMIT` transaction (including DDL statements and
`PRAGMA user_version = N`), guaranteeing atomic all-or-nothing upgrades.

**Built-in `(epoch, revision)` warm-cache counter:** `LocalStore` maintains a single-row
table `fsqlite_revision(id PRIMARY KEY CHECK (id = 1), epoch TEXT, revision INTEGER)`.
Every default write transaction increments `revision` atomically inside its
`BEGIN IMMEDIATE` transaction; `epoch` (a UUIDv4) rotates only on store creation,
restore, or full cache rebuild.
In-process warm RAM caches read `(epoch, revision)` in a single B-tree leaf lookup (a
few microseconds) and skip full projection reloads when unchanged.
High-churn operational tables (heartbeats, telemetry, progress ticks) pass
`bump_revision=False` so routine status writes do not thrash warm domain caches.

**Maintenance, guest reads, and sealing:**

- **`compact()`:** Bulk backfills inserted in descending key order (typical of
  newest-first API pagination) trigger SQLite’s rightmost-edge split asymmetry and leave
  ~48% B-tree leaf bloat alongside deleted-row freelists.
  `compact()` acquires `locks/maintenance.lock/` (`DirLock`), runs
  `PRAGMA wal_checkpoint(TRUNCATE)`, and executes `VACUUM` to rewrite dense B-trees and
  reclaim disk space.
- **`read_only_guest()`:** Enables external tools or unprivileged readers to inspect
  `data.sqlite` without creating `-wal` or `-shm` sidecars.
  If `data.sqlite-wal` is absent or 0 bytes, `read_only_guest()` opens `data.sqlite`
  directly with `mode=ro&immutable=1`. If `data.sqlite-wal` contains uncheckpointed
  frames, opening with `immutable=1` would silently drop recent commits; instead,
  `read_only_guest()` materializes a consistent private copy into an owner-only `0700`
  temporary directory (via a normal read snapshot or verified copy with `quick_check`)
  and serves queries from that private copy.
- **Atomic `seal(dest)`:** Produces a standalone, rollback-journal
  (`journal_mode=DELETE`) single-file SQLite database at `dest` readable by any standard
  SQLite client. `seal()` refuses to run if `dest` already exists or resolves anywhere
  inside the store directory (including the store root itself, checked by
  `(st_dev, st_ino)` ancestor comparison).
  It executes `VACUUM INTO` into a staged sibling file, verifies `quick_check`,
  `foreign_key_check`, and `journal_mode=DELETE`, flushes through the platform
  durability barrier (`F_FULLFSYNC` on macOS), publishes via no-replace `link()` and
  `unlink()`, and flushes the destination parent directory.

### Component 3: Lock-Free CAS Snapshot Engine (`snapshot` / `SnapshotStore`)

**Responsibility:** Provide lock-free, multi-writer, crash-proof SQLite storage on
network filesystems (NFS, SMB, 9p, FUSE) and for workflows requiring immutable versioned
database generations.
It uses zero `flock`, zero `fcntl` locks, zero `-shm`, and zero non-expirable locks.

**Commit protocol:** Every committed state is an immutable SQLite file
`snapshots/<12-digit>-<uuid>.sqlite` referenced by a tiny immutable JSON manifest
`commits/<12-digit>.json`. To execute a write transaction:

1. **Resolve head:** Scan `commits/` for valid `<12-digit>.json` manifests, take
   `N = max`, and iteratively probe `stat(commits/<N+1>.json)` until `ENOENT` (bypassing
   stale NFS directory-entry `readdir` caches).
   Read `commits/<N>.json` to locate the base snapshot.
2. **Stage private copy:** Copy the base snapshot into
   `snapshots/.tmp-<writer_uuid>.sqlite` (`0600`). Where supported, use zero-copy
   filesystem reflinks (`clonefile(2)` on macOS APFS, `ioctl(FICLONE)` on Linux
   XFS/Btrfs), falling back to a standard file copy elsewhere.
3. **Mutate with full SQLite parity:** Open the private staged file exclusively
   (`locking_mode=EXCLUSIVE`, `journal_mode=DELETE` or `MEMORY`). Execute 100% standard
   SQLite features (FTS5, triggers, DDL, `AUTOINCREMENT`, `ON CONFLICT`, `ANALYZE`),
   verify `application_id`, `quick_check`, and `foreign_key_check`, and close cleanly.
4. **Publish immutable snapshot:** Flush the staged file via the durability barrier
   (`F_FULLFSYNC` on macOS), compute SHA-256 and byte length, rename to
   `snapshots/<N+1>-<writer_uuid>.sqlite` (globally unique per attempt so racing writers
   never collide), and flush `snapshots/`.
5. **Atomic CAS commit via `link(2)`:** Write and flush
   `commits/.tmp-<writer_uuid>.json`, then call POSIX no-replace
   `link(commits/.tmp-<writer_uuid>.json, commits/<N+1>.json)`. The filesystem kernel
   atomically admits exactly one winner (`0`) and rejects every concurrent contender
   (`EEXIST`). The winner flushes `commits/` and unlinks its temp manifest; losers
   unlink their temp manifest and orphaned snapshot, re-resolve the new head, and retry
   with bounded jitter.

```mermaid
sequenceDiagram
    participant WA as Writer A
    participant FS as Store Filesystem
    participant WB as Writer B

    WA->>FS: Resolve head (max commits/ + probe N+1) -> N=42
    WB->>FS: Resolve head (max commits/ + probe N+1) -> N=42
    WA->>FS: Copy/reflink snapshots/42-*.sqlite -> snapshots/.tmp-A.sqlite
    WB->>FS: Copy/reflink snapshots/42-*.sqlite -> snapshots/.tmp-B.sqlite
    Note over WA,WB: Both run normal SQLite tx + quick_check + F_FULLFSYNC privately
    WA->>FS: Rename -> snapshots/000000000043-A.sqlite + fsync dir
    WB->>FS: Rename -> snapshots/000000000043-B.sqlite + fsync dir
    WA->>FS: Write + fsync commits/.tmp-A.json
    WB->>FS: Write + fsync commits/.tmp-B.json
    WA->>FS: link(commits/.tmp-A.json, commits/000000000043.json)
    FS-->>WA: 0 (Winner! Commits generation 43)
    WB->>FS: link(commits/.tmp-B.json, commits/000000000043.json)
    FS-->>WB: EEXIST (Loser! CAS conflict)
    WA->>FS: fsync commits/ + unlink commits/.tmp-A.json
    WB->>FS: Unlink commits/.tmp-B.json and snapshots/000000000043-B.sqlite
    WB->>FS: Re-resolve head -> N=43, re-apply tx, link commits/000000000044.json
    FS-->>WB: 0 (Winner! Commits generation 44)
```

**ABA and zombie-writer safety proof:** Suppose Writer A reads head `N = 10`, stages
generation `11`, and stalls (laptop sleep, process stop, or network pause) while other
writers advance the head to `N = 50` and garbage collection deletes
`commits/000000000011.json`. When Writer A wakes and calls
`link(..., commits/000000000011.json)`, `link()` succeeds because slot `11` was
reclaimed. Three invariants render this zombie resurrection completely harmless:

1. **GC never deletes the current head (`50`):** `commits/000000000050.json` (and the
   `retain` window behind it) remains present at all times.
2. **Monotonic head resolution:** Every reader and writer resolves head via
   `max(commits/)` plus iterative `N+1` probing.
   Because `50 > 11`, the resurrected manifest `11` is strictly below the head and is
   ignored by every reader.
3. **Post-`link` head confirmation and GC cleanup:** Immediately after `link()`
   succeeds, Writer A checks `max(commits/)` (and probes `N+2`). Seeing `50 > 11`,
   Writer A detects its own zombie state, unlinks its stale manifest and snapshot, and
   retries cleanly on top of `50`. Even if Writer A is killed before performing that
   self-check, readers still see `50` and the next GC pass sweeps the obsolete `11`
   manifest and snapshot.

**Lock-free reader leases and grace-period GC:** Long-running readers pin their snapshot
generation by atomically writing `leases/<lease_uuid>.json` (`version`, `host`, `pid`,
`created_at`, `heartbeat_at`, `ttl_ms`), refreshing `heartbeat_at` before `ttl_ms`
elapses, and unlinking on close.
Short readers complete well within the snapshot GC grace period (`grace_ms`, default
60,000 ms) without creating a lease file.
GC preserves the union of: (a) current head `H`, (b) `retain` most recent generations,
(c) every generation named by an unexpired lease (failing closed if any lease file is
unreadable or corrupt), and (d) any snapshot or staging file with `mtime` younger than
`grace_ms`. When deleting an unprotected generation, GC unlinks the commit manifest
before unlinking its snapshot file (staging through `.trash/`), ensuring no reader ever
observes a dangling manifest.

**Optional `inbox/` coalescing helper:** For bursty multi-writer workloads (such as
parallel agents logging events into a shared NFS knowledge base) where direct CAS
retries would repeatedly copy multi-megabyte snapshots, an optional ~100-line helper
lets producers append immutable JSON envelopes to `inbox/<ulid>-<rand>.json` via
`tmp -> fsync -> rename`. Append requires zero read-modify-write and zero contention.
Any coalescing writer drains pending inbox files in deterministic ULID order inside a
single staged snapshot transaction, records consumed envelope IDs in an
`fsqlite_inbox_applied` table within that snapshot, publishes once via `link()` CAS, and
unlinks the consumed inbox files only after CAS victory.
Crashes between CAS commit and inbox unlink are idempotent because subsequent drains
skip already-recorded envelope IDs.

### Component 4: Hybrid Blob Companion (`blobs`)

**Responsibility:** Keep SQLite databases compact and fast by standardizing when
payloads belong inside SQLite versus on disk, and providing crash-safe, GC-safe blob
primitives that compose with both `wal` and `snapshot` engines.

**Quantitative three-tier storage boundary:**

| Tier | Representation | Quantitative Threshold | Primary Engineering Rationale |
| --- | --- | --- | --- |
| Tier 0 | Flat JSON or JSONL file | `<= 512 KiB` to `1 MiB` total, `<= ~1,000` rows | Whole-file load into RAM with atomic rename; no SQLite overhead warranted |
| Tier 1 | Compact SQLite (`wal` or `snapshot`) | `> 1,000` rows, multi-filter pagination, FTS5, OR tiny `< 2 to 4 KiB` metadata records | Eliminates 40x block-allocation waste from thousands of 100-byte sidecar files on 4 KiB disk blocks; provides indexed sub-millisecond queries |
| Tier 2 | Plain or CAS disk files (`blobs/`) | Payloads `>= 4 to 16 KiB` (documents, transcripts, images, diffs, embeddings) | 4x to 5.6x faster sequential/page-cache blob reads than SQLite overflow pages; keeps SQLite B-trees RAM-resident and prevents WAL and snapshot copy bloat |

**Three explicit authority models:** Every blob directory declares one clear
source-of-truth contract so callers never confuse disposable caches with authoritative
content.

1. **`ProjectionManifest` (Disk Files Authoritative, SQLite Derived Index):** Plain
   caller-managed files on disk (for example, Markdown documents or checked-out
   repository trees) remain the source of truth.
   SQLite stores a derived index backed by a `source_manifest` table (`rel_path`,
   `size_bytes`, `mtime_ns`, `content_sha256`, `indexed_at`). Incremental sync walks
   disk files, skips entries with unchanged `(size_bytes, mtime_ns)`, hashes modified
   files, updates SQLite inside a single transaction, and prunes deleted paths.
   If the index is lost, it rebuilds deterministically from disk.
2. **`CacheBlobs` (SQLite Metadata with Ephemeral Sharded Files):** Stores disposable
   derived artifacts (rendered previews, fetched HTTP payloads, thumbnails) under
   2-hex-char sharded directories (`blobs/<h[0:2]>/<key>`). Writes use atomic
   `<name>.<pid>.<rand>.tmp -> fsync -> replace` so concurrent readers never observe
   partial bytes. SQLite tracks optional freshness metadata (`etag`, `expires_at`,
   `size_bytes`, `last_accessed_at`) for TTL/LRU eviction; missing files simply trigger
   a cache miss.
3. **`CasBlobs` (Content-Addressed Authoritative Blobs Referenced by SQLite):** Stores
   immutable payloads at `blobs/<h[0:2]>/<sha256>` under a strict **Write-Ahead Blob /
   Pointer-Last** commit protocol:
   - **Step 1 (Stage and Hash):** Stream payload to `blobs/.tmp-<uuid>` (`0600`) while
     computing SHA-256 `H`, then flush through the platform durability barrier.
   - **Step 2 (No-Replace Publish and ABA Dedup Guard):** Link `blobs/.tmp-<uuid>` to
     `blobs/<H[0:2]>/<H>`. If `link()` succeeds, unlink the temp file and flush
     `blobs/<H[0:2]>/`. If `link()` returns `EEXIST` (deduplication hit), a concurrent
     GC pass might have just queued `H` for sweep because its prior SQLite reference was
     deleted. The writer MUST execute the **ABA Dedup Guard** before unlinking its temp
     file: refresh the existing target’s timestamp via
     `utimensat(AT_FDCWD, target, now)` to push it inside GC’s active `grace_ms` window,
     then immediately re-`stat` the target.
     If re-`stat` succeeds and confirms `st_nlink >= 1`, the blob is alive and safe to
     reference; if re-`stat` returns `ENOENT` (GC swept it in the window), retry
     `link()` using the intact temp file.
   - **Step 3 (Pointer-Last SQLite Commit):** Insert the row referencing `H` inside a
     `wal` or `snapshot` transaction.
     Because the blob is durable before any pointer commits, SQLite never contains a
     dangling blob hash.
   - **Deferred Mark-and-Sweep GC:** Under `locks/gc.lock/`, GC computes the live mark
     set by querying registered blob-reference columns across
     `list_protected_snapshots()` (for `wal`, the live database; for `snapshot`, the
     union of head, `retain` window, active unexpired leases, and snapshots within
     `grace_ms`). Any blob outside the mark set whose `mtime` is older than `grace_ms`
     is moved atomically into `blobs/.trash/` before final unlinking.

### Component 5: Coarse Directory Locking (`dirlock`)

**Responsibility:** Coordinate long-running, coarse-grained directory operations
(`VACUUM` / `compact()`, garbage collection, full index rebuilds, external Git mirror
refreshes) across processes and hosts without `flock`. `DirLock` is never acquired on
the hot path of normal `wal` reads/writes or `snapshot` CAS commits.

**Protocol design:**

- **Atomic acquisition:** Creates `locks/<name>.lock` with `mkdir(..., 0o700)` (atomic
  across local POSIX disks, NFSv3/v4, SMB, and APFS) and immediately atomically
  publishes `locks/<name>.lock/owner.json` containing `host`, `boot_id`, `pid`,
  `pid_start`, `token` (UUIDv4), `created_at`, `heartbeat_at`, and `ttl_ms`.
- **Instant same-host dead-PID reclaim:** Contenders hitting `EEXIST` read `owner.json`
  (respecting a brief initialization grace window while a new holder finishes publishing
  `owner.json`). When `owner.host` matches the local host, a contender checks liveness
  immediately without waiting for `ttl_ms`: a different `boot_id` (host reboot),
  `kill(pid, 0)` returning `ESRCH`, or a mismatched OS process start time `pid_start`
  (PID recycling) proves the holder is dead.
- **Cross-host heartbeat expiry:** When `owner.host` differs (or same-host proof is
  unavailable), a lock becomes reclaimable only after `heartbeat_at` exceeds `ttl_ms`
  (cross-checked against `owner.json` `mtime` to guard against clock skew).
- **Atomic rename-then-remove reclaim:** To prevent two contenders from racing to delete
  a stale lock and accidentally wiping out a third contender’s brand-new lock,
  contenders verify the stale `token` and call
  `rename("locks/<name>.lock", "locks/<name>.lock.reclaim-<rand>")`. Only the single
  winner of `rename()` removes the renamed directory and loops back to `mkdir()`; losers
  observe `ENOENT` and retry cleanly.
- **Token-verified release and cancellable wait:** Releasing a lock checks that
  `owner.json` still carries the holder’s own `token` before renaming
  `locks/<name>.lock` to `locks/<name>.lock.release-<token>` and removing it.
  Waiters poll with bounded jitter and honor caller timeouts and cancellation tokens on
  every iteration.

### Component 6: Schema-Agnostic Operator CLI

**Responsibility:** Expose every operational, diagnostic, and maintenance primitive
directly from the command line without knowing the caller’s application tables.

The CLI implements no storage logic of its own; every subcommand delegates directly to
core library functions and supports `--json` for structured machine output alongside
strict exit codes (`0` healthy/success, `1` operational or I/O error, `2` `in-flight`,
`3` `corrupt`, `4` `not-a-store` / `invalid` / `unsupported`):

| Subcommand | Core Function | Purpose |
| --- | --- | --- |
| `fsqlite info <dir>` | Store recognition and metadata read | Print `store_id`, `format`, `engine`, `durability`, head generation or `(epoch, revision)`, SQLite version, and active leases |
| `fsqlite validate <dir>` | Deep integrity verification | Classify store state, verify `application_id`, `quick_check`, `foreign_key_check`, and (for `snapshot`) head manifest SHA-256 and byte length |
| `fsqlite stats <dir>` | Storage and bloat telemetry | Report page size, page count, freelist pages, WAL size, snapshot/lease counts, and `blobs/` usage |
| `fsqlite compact <dir>` | `LocalStore.compact()` | Acquire `DirLock`, checkpoint WAL, and `VACUUM` to reclaim B-tree split and freelist bloat |
| `fsqlite seal <dir> <dest>` | `seal(dest)` | Atomically export a standalone, non-WAL single-file SQLite database outside the store |
| `fsqlite gc <dir>` | Snapshot and `CasBlobs` GC | Reclaim unprotected snapshots, stale `.tmp-*` artifacts, and unreferenced CAS blobs after grace periods |
| `fsqlite doctor <dir>` | End-to-end health audit | Combine mount locality, SQLite version guard, recognition state, lock health, and actionable remediation hints |
| `fsqlite fsinspect <path>` | `mount.inspect(path)` | Report resolved path, winning mount point, filesystem type, local vs. non-local verdict, and cache relocation target |

## Data Flow and Interfaces

### Internal Component Contracts

Every language implementation structures its core modules around five narrow internal
interfaces so behavior stays aligned with
[Normative `f2.0` Format Specification](format-spec.md):

1. **`mount.inspect(path) -> MountInfo`:** Pure read-only mount classifier returning
   `resolved_path`, `mount_point`, `fs_type`, `locality`
   (`"local" | "non_local" | "unknown"`), and recommended cache relocation directory.
2. **`durability.sync_file(fd)` and `durability.sync_dir(path)`:** Platform barrier
   abstraction implementing `F_FULLFSYNC -> F_BARRIERFSYNC -> fsync` on Apple platforms
   and `fsync` on Linux/POSIX.
3. **`store.recognize(dir) -> StoreInspection`:** Deterministic read-only classifier
   producing exact `StoreState` (`healthy`, `in-flight`, `corrupt`, `not-a-store`,
   `invalid`, `unsupported`) while propagating `EACCES`/`EIO`.
4. **`LocalStore` and `SnapshotStore`:** Engine implementations sharing a consistent
   transaction boundary (`read()`, `write()`, `revision()`, `seal()`, `validate()`,
   `stats()`, `gc()`, and `list_protected_snapshots()`).
5. **`DirLock` and `Blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`):**
   Composable primitives parameterized by store directory and durability barrier,
   decoupled from caller SQL schemas.

### External API Surface

| Operation | `wal` (`LocalStore`) | `snapshot` (`SnapshotStore`) | Notes |
| --- | --- | --- | --- |
| `init(dir, engine, durability)` | Creates `fsqlite.json`, `data.sqlite`, `fsqlite_revision` | Creates initial snapshot `1`, `commits/000000000001.json`, `fsqlite.json` | Create-only atomic `link()` on `fsqlite.json` |
| `open(dir, expected_schema_version?)` | Mount gate, PRAGMA profile, and connection guard | Mount check and head resolution | Fails closed with `NewerSchemaError` if `user_version > expected` |
| `read(fn)` | Concurrent WAL read snapshot | Read-only open on head snapshot (optional lease) | Never blocks writers |
| `write(fn, bump_revision=True)` | `BEGIN IMMEDIATE`, jittered retry, and revision bump | Stage copy, exclusive SQLite, and `link()` CAS retry | 100% SQLite features in both engines |
| `compact()` | `DirLock`, `wal_checkpoint(TRUNCATE)`, and `VACUUM` | Optional `VACUUM` during next staged write | Reclaims DESC-insert split bloat |
| `seal(dest)` | `VACUUM INTO`, verify, barrier, and `link()` | Copy and verify head snapshot, barrier, and `link()` | Fails closed if `dest` exists or lies inside store |
| `gc(retain, grace_ms)` | Sweeps `CasBlobs` against live DB | Sweeps unprotected generations, `.tmp-*`, and `CasBlobs` | Under `DirLock`, two-phase `.trash/` |

## Trade-Offs and Alternatives

### Decision 1: Hardened WAL vs. Rollback Journal with `flock`

**Chosen approach:** Hardened SQLite WAL (`journal_mode=WAL`, `BEGIN IMMEDIATE`,
`busy_timeout`, jittered retry, per-process connection guard) on verified local disks.

**Alternatives considered:**
- **Rollback journal (`DELETE`/`TRUNCATE`) guarded by external `flock`:** Serializes
  readers behind every writer, blocks long-running UI or agent queries during writes,
  fails silently or hangs across NFS/SMB mounts, and breaks when third-party SQLite
  clients open the file without cooperating on the external `flock`.
- **Plain SQLite WAL with default driver settings:** Leaves applications vulnerable to
  `BEGIN DEFERRED` immediate `SQLITE_BUSY` deadlocks, Unix `fcntl` close-drops-lock
  corruption, silent corruption on NFS-mounted `$HOME`, and unchecked WAL bloat.

**Rationale:** Hardened WAL delivers concurrent readers alongside writers, ~1 to 5 ms
local write latency, standard SQLite crash recovery without an external lock protocol,
and complete elimination of `flock`.

### Decision 2: Lock-Free `link()` CAS Commit Manifests vs. Blind Pointer Rename and Non-Expirable Locks

**Chosen approach:** Monotonically numbered commit manifests (`commits/<12-digit>.json`)
published via POSIX no-replace `link(2)` and resolved via `max(commits/)` plus `N+1`
probing.

**Alternatives considered:**
- **Single mutable `current` pointer updated via `rename(2)` with an external lock
  file:** `rename()` blindly overwrites the target without compare-and-swap semantics.
  Safety therefore depends on an external writer lock; if a writer dies (`SIGKILL`) or
  stalls across a network partition, either the store wedges permanently (non-expirable
  lock) or an expired lock lets a resurrected zombie blindly overwrite newer commits
  with `rename()`.
- **Database server proxy over TCP/Unix sockets:** Adds process lifecycle management,
  port allocation, crash supervision, and daemon deployment overhead that violate the
  server-free goal.

**Rationale:** No-replace `link(2)` turns the filesystem itself into an atomic
compare-and-swap register on both local disks and NFSv3/v4. Crashed writers leave zero
locks behind, and monotonic `max(commits/)` resolution prevents delayed zombie writers
from regressing state.

### Decision 3: Standard SQLite Transactions vs. SQLite Session Extension Changesets

**Chosen approach:** Execute ordinary SQLite transactions directly inside both `wal` and
`snapshot` engines without capturing or replaying Session changesets.

**Alternatives considered:**
- **SQLite Session extension (`sqlite3session`) envelopes replayed into snapshots:**
  Requires SQLite builds compiled with `SQLITE_ENABLE_SESSION` (absent from standard
  Python `sqlite3` builds on several platforms and inconsistent across Node builds),
  prohibits tables without primary keys, breaks or severely restricts FTS5 virtual
  tables, `ALTER TABLE` schema migrations, `AUTOINCREMENT`, triggers, and `ON CONFLICT`
  clauses, and forces a complex reconciliation engine.

**Rationale:** Running ordinary SQLite directly guarantees 100% SQLite feature parity,
eliminates build-flag portability failures, shrinks the codebase dramatically, and lets
callers use any ORM or SQL migration tool unchanged.
For bursty multi-writer NFS workloads, the optional ~100-line `inbox/` queue achieves
write batching at the application-event layer without touching SQLite internals.

### Decision 4: Pure Python and TypeScript Stdlib Engines vs. Mandatory Rust with PyO3 and N-API Wrappers

**Chosen approach:** Independent zero-runtime-dependency implementations in Python
(stdlib `sqlite3`, `fcntl`, `os`) and TypeScript (`node:sqlite`, `node:fs`), alongside a
native Rust crate (`fsqlite-core` over `rusqlite`), unified by a shared black-box
conformance suite (`conformance/`).

**Alternatives considered:**
- **Single Rust core exposed to Python via PyO3 and to TypeScript via N-API:** Requires
  building, signing, and publishing platform-specific native wheels and prebuilds across
  Linux glibc/musl, macOS arm64/x86_64, and Windows, introduces ABI drift with host
  SQLite handles (preventing callers from passing ordinary Python `sqlite3.Connection`
  or `node:sqlite` handles into their existing code), and conflicts with the zero-build
  supply-chain posture in [SUPPLY-CHAIN-SECURITY.md](../SUPPLY-CHAIN-SECURITY.md).

**Rationale:** The `f2.0` protocol is small enough that pure-stdlib Python
(`py3-none-any`) and pure TypeScript implementations are straightforward to audit,
install instantaneously with zero compilation, expose native `sqlite3`/`node:sqlite`
connections directly to callers, and prove bit-for-bit parity by replaying identical
conformance vectors and cross-language round-trips alongside Rust.

### Decision 5: Optional Hybrid Blob Companion vs. Mandatory Blob Splitting

**Chosen approach:** Provide `blobs` (`ProjectionManifest`, `CacheBlobs`, `CasBlobs`) as
an optional companion layer rather than forcing all large columns out of SQLite
automatically.

**Alternatives considered:**
- **Transparent automatic blob interception inside the SQLite wrapper:** Breaks
  single-file portability (calling `seal()` would no longer yield a self-contained
  SQLite file unless it re-inlined blobs), complicates arbitrary SQL queries and ORMs,
  and imposes directory layout coupling on simple metadata-only stores.

**Rationale:** Making `blobs` opt-in keeps single-file `seal()` trivial for pure
relational stores while giving blob-heavy applications a standardized, ABA-safe,
GC-integrated solution whenever payloads cross the 4 to 16 KiB threshold.

## Security and Threat Model

- **Trust boundary:** `fsqlite` assumes cooperative writers operating under the same OS
  user (or trusted POSIX group).
  Processes with write access to the store directory can corrupt files directly;
  `fsqlite` protects against concurrency races, partial writes, crashes, and misuse
  rather than adversarial local writers with identical UID privileges.
- **Owner-only permissions (`0700` / `0600`):** Store directories, `locks/`, `blobs/`,
  staging directories, and relocated cache directories are created with mode `0700`. All
  regular files (`fsqlite.json`, `data.sqlite`, snapshots, manifests, leases,
  `owner.json`, temp files, CAS blobs) are created with mode `0600`. Relocated caches
  under shared temp roots such as `/tmp` verify parent ownership and non-symlink
  directory identity via `lstat()` before opening.
- **Symlink containment (`O_NOFOLLOW`):** Security-sensitive reads and writes
  (`fsqlite.json`, commit manifests, leases, `owner.json`, relocated cache roots, and
  `seal()` target validation) refuse symlinks (`O_NOFOLLOW` or `lstat()` checks) and
  reject path traversal segments (`..`, `/`, `\`) in manifest-referenced filenames.
- **Destination containment in `seal()`:** `seal(dest)` walks resolved ancestor
  `(st_dev, st_ino)` pairs to reject any destination inside the store directory or equal
  to the store root, preventing self-overwrite or snapshot-tree pollution even through
  symlinks.
- **Defensive SQLite configuration:** Enabling `SQLITE_DBCONFIG_DEFENSIVE` on
  connections hardens the database against malformed schema edits and untrusted query
  payloads.
- **Fail-closed error propagation:** Permission errors (`EACCES`, `EPERM`) and hardware
  errors (`EIO`) always propagate as explicit operational failures (`exit 1`) and are
  never downgraded to `not-a-store`, `invalid`, or cache-miss rebuilds.

## Operational Concerns and Scaling Envelope

### Diagnostics and Observability

Operators inspect live stores without mutating state using `fsqlite info --json`,
`fsqlite stats --json`, `fsqlite validate --json`, `fsqlite doctor --json`, and
`fsqlite fsinspect --json`. Key health signals include:

- **WAL health:** `data.sqlite-wal` byte size, freelist page ratio, SQLite version
  `< 3.51.3` advisory, and whether `compact()` is recommended after bulk backfills.
- **Snapshot health:** Active generation count, oldest unexpired reader lease age,
  number of stale `.tmp-*` staging files older than `grace_ms`, and CAS retry rates
  under multi-writer load.
- **Blob health:** Orphaned `blobs/.tmp-*` files, pending `blobs/.trash/` entries, and
  total `blobs/` disk usage relative to SQLite size.

### Scaling Envelope

| Database Size | `wal` Engine (`LocalStore`) | `snapshot` Engine (`SnapshotStore`) | Recommended Practices |
| --- | --- | --- | --- |
| **~1 MiB** (small workspace, agent memory, CLI state) | Sub-ms reads; ~1 to 3 ms writes; instant `compact()` | ~1 to 5 ms writes (even without reflinks); sub-ms reads; effortless multi-host NFS sharing | Both engines feel instantaneous; choose `wal` locally, `snapshot` on NFS or for versioned history |
| **~60 MiB** (medium KB, IDE index, local web app) | Sub-ms indexed reads; ~1 to 5 ms writes; ~150 to 400 ms `compact()` | ~3 to 15 ms writes on APFS/XFS/Btrfs reflinks; ~60 to 250 ms full-copy writes on plain NFS | Offload `>= 4 to 16 KiB` payloads into `blobs/`; use `inbox/` coalescing for bursty NFS writers |
| **1 GiB+** (large archive, heavy analytics, media catalog) | Sub-ms indexed reads; ~2 to 10 ms writes; run `compact()` off-peak (needs 2x free disk for `VACUUM`) | Viable on reflink filesystems or infrequent batch publishes; avoid high-frequency direct writes on non-reflink NFS | Keep SQLite strictly Tier 1 (metadata and FTS5) and store payloads in `CasBlobs` or `ProjectionManifest`; batch `snapshot` commits through `inbox/` |

## References

- [Core Principles, Goals, and Guidelines](design-principles.md)
- [Normative `f2.0` Format Specification](format-spec.md)
- [Polyglot Engineering Guidelines](polyglot-guidelines.md)
- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)
- [Supply-Chain Security](../SUPPLY-CHAIN-SECURITY.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
