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
- **Filesystem-appropriate execution:** Automatically detect mount locality (design
  target under 1 ms) without writing to disk or running `flock` probes, separating
  `local_locks` from `persistent` mounts, running hardened SQLite WAL on verified local
  persistent POSIX disks and lock-free CAS snapshots on qualified shared mounts.
- **SQLite feature parity within guarded transactions:** Run standard SQLite
  transactions without the optional Session extension, preserving FTS5, triggers,
  transactional DDL (`ALTER TABLE`), `AUTOINCREMENT`, `ON CONFLICT`, virtual tables,
  `ANALYZE`, and single-transaction ORM or query-builder execution through guarded `Tx`
  and `ReadTx` handles (rejecting caller-issued nested `SAVEPOINT`/`ROLLBACK TO`/
  `RELEASE` before execution; guarded nested savepoints are deferred out of `f2.0`).
- **Cloud-agent cache resilience:** Automatically relocate disposable
  `durability="cache"` stores off network-mounted `$HOME` paths onto verified owner-only
  `0700` local directories (`FSQLITE_LOCAL_CACHE_ROOT`, `$XDG_RUNTIME_DIR`,
  `$XDG_CACHE_HOME/fsqlite-cache`, or `$TMPDIR`/`/tmp`), fail closed on rejected cache
  roots by default, surface `effective_path` and `sharing_scope`, and keep both private
  local-disk fallback (`allow_private_fallback=True`, `"process-private-disk"`) and
  process-local `:memory:` fallback (`allow_memory_fallback=True`, `"process-memory"`)
  strictly opt-in.
- **First-class hybrid blob storage:** Support clean separation between compact SQLite
  metadata (`Tier 1`) and plain or content-addressed disk files (`Tier 2`, separated
  into `blobs/cas/` and `blobs/cache/`) with persisted authority metadata (disallowing
  `durability="cache"` paired with `blobs_mode="cas"` in `f2.0`), crash-safe commit,
  protected-DB verification before marking, and unified ordered quiescent (Python
  keyword-only `gc(dry_run=False, quiescent=True)` and named options in TypeScript and
  Rust / `--apply --quiescent`) garbage collection (with online concurrent GC deferred
  out of `f2.0`).
- **Polyglot interoperability:** Target identical observable on-disk behavior,
  recognition states, and CLI exit codes across zero-runtime-dependency Python
  (`sqlite3`), zero-runtime-dependency TypeScript (`node:sqlite`, subject to macOS
  feasibility verification before Phase 3 freeze), and native Rust (`rusqlite`).

### Non-Goals

- **High-throughput distributed OLTP across network hops:** `snapshot` handles
  concurrent multi-host writers on qualified shared mounts safely, but full-file
  copy-on-write publication is not a substitute for PostgreSQL or a networked consensus
  store under thousands of writes per second.
- **Row-level multi-master CRDT merging:** Writers serialize through SQLite WAL on local
  disk or optimistic compare-and-swap (with opt-in `write_retryable()` and optional
  `inbox/` coalescing) on snapshot stores; `fsqlite` does not perform automatic semantic
  conflict merging across arbitrary schemas.
- **Transparent network-mount WAL:** `fsqlite` never attempts to emulate `-shm` or POSIX
  byte-range locks over NFS, SMB, 9p, or FUSE; authoritative `wal` stores fail closed on
  non-local or volatile mounts.
- **Untrusted adversarial multi-tenant sandboxing:** Processes with write permissions on
  the store directory are treated as cooperative writers under the host OS permission
  boundary, not mutually hostile tenants.

## System Context

All callers (application libraries, background workers, agents, and the operator CLI)
enter `fsqlite` through the **Mount Locality Gate** (`mount`), which validates
filesystem locality (`local_locks` and `persistent`) against the store’s `engine` and
`durability` policy before touching SQLite.
From there, traffic routes to either the local `wal` engine or the lock-free `snapshot`
CAS engine. Both engines share optional hybrid `blobs` primitives, advisory coarse
`DirLock` maintenance locks, standard read-only SQLite export surfaces
(`read_only_guest()` and database-only `seal()`), and the schema-agnostic operator CLI.

```mermaid
flowchart TB
    Callers["Client Apps, Multi-Server, CLI, and Coding Agents"]
    Gate["Mount Locality Gate (mount: local_locks and persistent)"]
    Wal["wal Engine / LocalStore (Verified Local POSIX Disk)"]
    Snap["snapshot Engine / SnapshotStore (Qualified Shared Mounts, Immutable Generations)"]
    Blobs["Hybrid Blobs (CacheBlobs, CasBlobs, ProjectionManifest)"]
    Lock["Advisory DirLock (atomic rename of owner-token.json dir)"]
    Readers["Standard SQLite Readers (read_only_guest, seal)"]
    Cli["Schema-Agnostic Operator CLI (info, validate, stats, doctor, fsinspect, compact, gc, seal)"]

    Callers --> Gate
    Gate -->|"Local disk or relocated cache"| Wal
    Gate -->|"Shared mount or versioned snapshots"| Snap
    Wal --> Blobs
    Snap --> Blobs
    Wal -.->|"Advisory maintenance (compact, gc)"| Lock
    Snap -.->|"Advisory maintenance (gc, rebuild)"| Lock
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
filesystem and whether that filesystem persists across reboots before opening SQLite,
enforce the `durability` placement policy, and relocate disposable caches off network
mounts deterministically.

**Orthogonal mount properties (`local_locks` vs.
`persistent`):** Mount inspection is strictly read-only (design target under 1 ms),
writes nothing to disk, and never runs a `flock` probe.
Before querying the OS, `mount` resolves the target path (or its nearest existing
ancestor when creating a new store) through `realpath` so symlinks pointing onto an NFS
mount cannot disguise a non-local destination.
Every resolved mount is classified along two separate dimensions:

- **`local_locks`:** Whether the host kernel provides coherent single-host POSIX
  byte-range locks and WAL `-shm` shared memory.
- **`persistent`:** Whether data written through durability barriers survives a host
  reboot. Volatile memory-backed local filesystems (`tmpfs`, `ramfs`) satisfy
  `local_locks=True` and `persistent=False`: they are admitted for `durability="cache"`
  ONLY and fail closed for `durability="authoritative"`.

Platform detection mechanisms:

- **Linux (mount ID / visible mount topology):** A flat longest textual prefix scan over
  `/proc/self/mountinfo` fails when a local mount at `/mnt/sub` is later shadowed by an
  NFS over-mount at `/mnt` that has its own `sub` directory (the hidden child entry has
  a longer path string).
  Linux mount IDs occupy two distinct namespaces: `STATX_MNT_ID` (32-bit mount ID
  matching `/proc/self/mountinfo` field 1) and `STATX_MNT_ID_UNIQUE` (64-bit unique
  mount ID valid ONLY with `statmount(2)`, NEVER joined against `/proc/self/mountinfo`
  field 1). Linux mount resolution therefore uses `statx(2)` with `STATX_MNT_ID` matched
  against `/proc/self/mountinfo` field 1, uses `statx(2)` with `STATX_MNT_ID_UNIQUE`
  paired strictly with `statmount(2)`, or reconstructs the visible mount-ID / parent-ID
  topology tree from `/proc/self/mountinfo` (unescaping octal mount-point sequences such
  as `\040` for spaces), failing closed as `unknown` whenever uncertain.
  The winning filesystem type after `" - "` classifies against:
  - local persistent allowlist (`ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `zfs`, `f2fs`,
    `jfs`), yielding `local_locks=True, persistent=True`;
  - local volatile allowlist (`tmpfs`, `ramfs`), yielding
    `local_locks=True, persistent=False`;
  - network/FUSE denylist (`nfs`, `nfs4`, `cifs`, `smb3`, `smbfs`, `9p`, `fuse`,
    `fuse.*`, `sshfs`, `virtiofs`, `ceph`, `glusterfs`, `lustre`, `afs`, `davfs`),
    yielding `local_locks=False`;
  - `overlay` (classified as `unknown` and fail-closed unless its backing layers are
    explicitly verified local) and unrecognized filesystem types, which classify as
    `unknown` (`local_locks=False, persistent=False`) and fail closed.
- **macOS (`statfs` in Python/Rust; read-only `/sbin/mount` cached per `st_dev` in
  Node):** Python and Rust call `statfs(2)` directly on the resolved ancestor and
  require BOTH the `MNT_LOCAL` (`0x00001000`) flag in `f_flags` AND a clean check
  against the `f_fstypename` denylist (`nfs`, `smbfs`, `afpfs`, `webdav`, `fuse`,
  `macfuse`, `osxfuse`, `fusefs`, `virtiofs`, `9p`, `sshfs`, `cifs`, `autofs`),
  preventing user-space FUSE or virtualized drivers that set `MNT_LOCAL` from bypassing
  the gate. Because Node’s `fs.statfsSync` exposes neither Darwin flags nor
  `f_fstypename`, Node on macOS uses a read-only `/sbin/mount` lookup cached per
  `st_dev` (zero writes, zero `flock`), failing closed on parse uncertainty.
  Separately, bundled libuv’s `fs.fsyncSync` on macOS falls through on any error rather
  than only `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`, which can mask an initial `EIO`;
  see [Polyglot Engineering Guidelines](polyglot-guidelines.md) for the Phase 3
  feasibility gate governing Node/macOS authoritative support.

**Placement policy matrix:**

| Store `engine` | Store `durability` | Verified Local Persistent Mount | Volatile Local Mount (`tmpfs`, `ramfs`) | Qualified Persistent Shared Mount (e.g., NFSv4.1) | Unknown or Unverified Mount (`overlay`, FUSE, `unknown`) |
| --- | --- | --- | --- | --- | --- |
| `wal` | `authoritative` | Open directly in place | **Fail closed** (`persistent=False`) | **Fail closed** (`NonLocalMountError`); never open live WAL | **Fail closed** (`NonLocalMountError`); never open live WAL |
| `wal` | `cache` | Open directly in place | Open directly in place (`local_locks=True`) | **Auto-relocate** to verified `0700` local dir; fail closed on rejected/unavailable roots by default; opt-in `allow_private_fallback=True` or `allow_memory_fallback=True` | **Auto-relocate** to verified `0700` local dir; fail closed on rejected/unavailable roots by default; opt-in `allow_private_fallback=True` or `allow_memory_fallback=True` |
| `snapshot` | `authoritative` | Open directly (reflink-accelerated) | **Fail closed** (`persistent=False`) | Open directly on qualified coherence profile | **Fail closed** (`NonLocalMountError`) |
| `snapshot` | `cache` | Open directly | Open directly | Open directly on qualified coherence profile (or relocate to local disk when caller requests local speed) | **Fail closed** unless caller explicitly opts in (never opens directly by default) |

**Disposable cache relocation and opt-in `:memory:` fallback:** Cloud-agent sandboxes
frequently mount `$HOME` over NFS or 9p while keeping runtime and scratch directories on
local `tmpfs` or NVMe.
When a caller opens a `wal` store with `durability="cache"` under a non-local path,
`mount` canonicalizes `<store_dir>` via `realpath` when the path exists or by resolving
its nearest existing ancestor via `realpath` joined with the remaining normalized path
segments (stripping trailing slashes except `/`) when `<store_dir>` does not yet exist,
preventing symlinked ancestors from producing divergent hashes.
It then computes a canonical relocation hash `sha256(utf8(canonical_path))[:32]` (first
32 lowercase hex characters of the SHA-256 of canonical UTF-8 path bytes) and probes
candidates in strict order:

1. `$FSQLITE_LOCAL_CACHE_ROOT/<path-hash>`: an explicit shared configured root so
   independent processes with differing `$XDG_RUNTIME_DIR`, `$XDG_CACHE_HOME`, or
   `$TMPDIR` values resolve the exact same cache directory rather than silently
   splitting caches.
2. `$XDG_RUNTIME_DIR/fsqlite-cache/<path-hash>`.
3. `$XDG_CACHE_HOME/fsqlite-cache/<path-hash>` (or
   `$HOME/.cache/fsqlite-cache/<path-hash>` when unset; skipped automatically if on a
   non-local mount).
4. `$TMPDIR/fsqlite-cache-<uid>/<path-hash>` (when set and non-empty).
5. `/tmp/fsqlite-cache-<uid>/<path-hash>`.

Every candidate root and target directory MUST resolve to a verified `local_locks=True`
mount, be opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, and pass strict `fstat`
verification confirming `st_uid == geteuid()` and exact owner-only mode `0700`
(preventing `/tmp` pre-creation and symlink hijacking).
Every opened store handle and `info` / `fsinspect` response surfaces `effective_path`,
`relocated`, and `sharing_scope` (`"shared-local"`, `"process-private-disk"`, or
`"process-memory"`).

If candidate cache roots are rejected (wrong owner, mode, symlink, or mount) or no
verified shared local cache root is available, a `durability="cache"` store NEVER falls
back to live WAL on NFS and NEVER silently creates a private `mkdtemp` directory
claiming `"shared-local"`: `open()` **fails closed with `NonLocalMountError` by
default**. Callers may opt into two explicit process-private degraded fallbacks:

- **`allow_private_fallback=True`:** Creates a private `0700` directory via `mkdtemp` on
  a verified `local_locks=True` mount and reports `sharing_scope="process-private-disk"`
  (never `"shared-local"`).
- **`allow_memory_fallback=True`:** Activates an in-process `:memory:` SQLite cache and
  reports `effective_path=":memory:"` and `sharing_scope="process-memory"`.

### Component 2: Hardened Local WAL Engine (`wal` / `LocalStore`)

**Responsibility:** Provide the default high-performance multi-process store on verified
local persistent POSIX disks (design targets until measured: sub-millisecond reads, ~1
to 5 ms serialized writes), automatic crash recovery after `SIGKILL` or `os._exit()`,
and zero `flock`.

**Create-only store initialization (`locks/init.lock/`, immutable `init.intent.json`,
and unified publication order):** Before touching shared payload names, `init()`
validates options (rejecting `durability="cache"` paired with `blobs_mode="cas"` with
`InvalidArgumentError`), acquires `locks/init.lock/`, and publishes `init.intent.json`,
the WAL `data.sqlite` baseline, and the `fsqlite.json` descriptor through ONE unified
create-only publication sequence: stage in the same target directory via `O_CREAT |
O_EXCL` temp file -> `sync_file` -> `close` -> no-replace `link()` ->
`sync_dir(<target_dir>)` BEFORE unlinking the staging temp file, preserving
staging/evidence files on any failed durability barrier or ambiguous failure.
Immutable `init.intent.json` (`0600`, independent of `locks/init.lock/` ownership,
staged at `init.intent.json.tmp.<uuid>`, never direct `O_CREAT | O_EXCL` on
`init.intent.json`) records `store_id` and initialization options (`engine`,
`durability`, `blobs_mode`) and stays on disk until `fsqlite.json` is durably synced so
a second crash during lock reclamation can never erase the original intent.
Compatible retries adopt `init.intent.json`’s `store_id`, verify all options, and
execute `sync_dir(<store_dir>)` after adopting an existing intent before writing any
shared payload, while conflicting options fail closed so a racing loser can never mutate
a winner’s store. `wal` initialization stages `data.sqlite` in `<store_dir>` containing
`PRAGMA application_id = 0x4653514C`, an internal `fsqlite_meta(store_id)` table binding
the database file to the exact store identity, and
`fsqlite_revision(id = 1, epoch, revision, vacuum_state = 0)`, publishes `data.sqlite`
via that same sequence (`sync_dir(<store_dir>)` before unlinking its temp file),
pre-creates and `sync_dir`s `blobs/`, `blobs/.trash/`, and `blobs/cas/` (or
`blobs/cache/`) whenever `blobs_mode` is `"cas"` or `"cache"`, publishes `fsqlite.json`
last via the same sequence (`sync_dir(<store_dir>)` on every creation and adoption path,
including when a concurrent `open_or_create` observes `fsqlite.json` already linked,
before unlinking its temp file or returning success), and unlinks `init.intent.json`
followed by `sync_dir(<store_dir>)` only after `fsqlite.json` is durable (preserving
files on any failed barrier).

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
- `PRAGMA wal_autocheckpoint = 1000;` and `PRAGMA journal_size_limit` act as **soft
  targets** rather than hard bounds: a long-lived reader pins WAL frames and can
  temporarily grow `-wal` past target until readers release and `compact()` checkpoints.
- `SQLITE_DBCONFIG_DEFENSIVE` is enabled wherever the runtime binding exposes it,
  blocking writable-schema corruption and unintended header manipulation.
- `PRAGMA application_id = 0x4653514C;` (`"FSQL"`) and `fsqlite_meta.store_id` are
  verified on open.

**Transaction discipline (`BEGIN IMMEDIATE`, guarded `Tx`, read-only `ReadTx`,
single-invocation `write`, and opt-in `write_retryable`):** Language drivers such as
Python’s `sqlite3` default to implicit `BEGIN DEFERRED` transactions, where two readers
upgrading to writers hit an immediate lock-upgrade deadlock (`SQLITE_BUSY`) bypassing
`busy_timeout`, and where a `BEGIN DEFERRED` read transaction can silently upgrade into
a write. `LocalStore` disables implicit driver transactions (`isolation_level = None` in
Python, explicit statements in TypeScript and Rust), opens every mutating transaction
with `BEGIN IMMEDIATE`, and passes guarded transaction objects to caller callbacks:

- **Guarded `Tx` on `write(fn)` and `write_retryable(fn)`:** Keeps all transaction
  control strictly inside the wrapper, checking `!sqlite3_get_autocommit` /
  `in_transaction` (proving the owned SQLite transaction is still active) before every
  statement, before the `fsqlite_revision` bump, and before `COMMIT`. Executes only a
  single guarded SQL statement per call and explicitly rejects `ATTACH`, `DETACH`,
  `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, and `RELEASE` BEFORE execution
  (enforced consistently without requiring SQLite `setAuthorizer`, keeping compatibility
  with the Node 22 floor where `setAuthorizer` is unavailable), while forbidding raw
  SQLite DB handles escaping the wrapper and Python’s legacy `executescript()`. Keeping
  `ATTACH` outside callbacks preserves an unchanged `database_list` after rollback and
  handle reuse. If SQLite ends the transaction implicitly (for example via a caught
  `INSERT OR ROLLBACK` conflict clause or a trigger executing `RAISE(ROLLBACK)`), `Tx`
  immediately invalidates itself and rejects all further statements, revision bumps, and
  commits with `TransactionAbortedError`, ensuring zero statements ever autocommit
  outside `write()`. If the `fsqlite_revision` bump or `COMMIT` itself fails while
  SQLite still holds an active transaction (for example, a deferred foreign-key
  violation `SQLITE_CONSTRAINT_FOREIGNKEY` under `DEFERRABLE INITIALLY DEFERRED`), the
  wrapper MUST execute `ROLLBACK` if active before releasing connection ownership,
  retire the connection if cleanup cannot be confirmed, preserve the underlying
  constraint error (keeping `WriteConflictError` and `TransactionAbortedError` mappings
  separate), leave rows and revision unchanged, and NEVER retry the callback (including
  in `write_retryable()`).
- **Guarded read-only `ReadTx` on `read(fn)` and `read_latest(fn)`:** Executes single
  guarded SQL statements inside a non-mutating wrapper backed by
  `PRAGMA query_only = ON`, enforcing the exact same pre-execution rejection list
  (`ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`,
  without requiring `setAuthorizer` on Node 22) so attached databases cannot persist
  across rollback or handle reuse, rejecting any DML or DDL statement inside a read
  callback with `ReadOnlyTransactionError` and leaving all rows and the
  `(epoch, revision, vacuum_state)` token unchanged.
  Extends the `!sqlite3_get_autocommit` / `in_transaction` ownership check to reads
  across every statement, execution or iteration error, and callback return: if SQLite
  ends the read transaction via automatic rollback (for example after an allocation
  failure), `ReadTx` permanently invalidates itself and refuses any next statement or
  caught-error return with `TransactionAbortedError`, preventing mixed snapshots across
  concurrent commits.
- **Default `write(fn)` (single-invocation):** Retries `BEGIN IMMEDIATE` lock
  acquisition with bounded full-jitter exponential backoff on transient `SQLITE_BUSY`
  **before** invoking `fn`, then invokes `fn` **at most once**. If a conflict occurs
  after `fn` begins executing (or if `SQLITE_LOCKED` arises from an active statement on
  the same connection, which requires caller action rather than backoff), `write()`
  rolls back cleanly (retiring the connection if cleanup cannot be confirmed) and raises
  `WriteConflictError` instead of silently re-running user code that may have consumed
  iterators or triggered external side effects.
- **Opt-in `write_retryable(fn)`:** Explicit entry point for replay-safe, idempotent
  callbacks that can safely roll back and re-execute on transient post-callback
  conflicts up to the configured retry budget (never retrying constraint errors from a
  failed revision bump or `COMMIT`, `SQLITE_LOCKED`, `NewerSchemaError`, or
  `TransactionAbortedError`).

**Mandatory SQLite `>= 3.51.3` admission:** On open (and before `recognize()`, `info`,
or `doctor` opens `data.sqlite` on a `wal` store), `LocalStore` evaluates mount locality
(`local_locks`) and inspects the actual `libsqlite3` version linked into the runtime
(`sqlite_version()`), requiring patched SQLite `>= 3.51.3` by default and failing closed
with `UnsupportedSqliteVersionError` on unpatched older builds (with `info` and `doctor`
falling back to header-only reporting on disallowed mounts or unpatched builds rather
than opening live WAL on NFS). Historical SQLite `< 3.51.3` WAL-reset races can occur
under concurrent load without requiring `TRUNCATE` or `RESTART`, so `DirLock`-guarded
`PASSIVE` checkpoints do not establish safety on unpatched builds.

**Per-process connection guard, thread ownership, and post-`fork()` rejection:** POSIX
`fcntl` record locks attach to the `(pid, inode)` pair rather than an open file
descriptor, so closing any descriptor referring to that inode releases all process locks
on it. While ordinary connections opened through one `libsqlite3` library coordinate
closes through SQLite’s internal inode tracking, raw file-descriptor `open()`/`close()`
cycles against `data.sqlite` or separately linked SQLite libraries in the same process
bypass that tracking and silently drop active locks.
`LocalStore` enforces three invariants:

1. A process-wide registry keyed by `(st_dev, st_ino)` owns long-lived connections,
   serializes teardown, and forbids ad-hoc raw `open()`/`close()` cycles on
   `data.sqlite` while a store handle is live.
2. Whole-callback thread ownership: a connection executing a `read()`, `write()`, or
   `write_retryable()` callback belongs exclusively to that calling thread until the
   callback returns or unwinds.
3. Registry-level post-`fork()` rejection: the process-wide connection registry itself
   (as well as every store handle) records `creator_pid`. Every path-based entry point
   (`recognize_store`, `validate_store`, `open_store`, `open_read_only_guest`) and every
   handle method checks `creator_pid == os.getpid()` **before acquiring any inherited
   registry lock/mutex or touching SQLite**, failing closed promptly with
   `HandleOwnershipError` in a forked child without touching inherited connections or
   deadlocking on inherited mutexes.

**Transactional `user_version` migrations and per-transaction schema ceiling:**
`PRAGMA user_version` is strictly caller-owned.
`open()` never upgrades the caller schema implicitly.
When a caller declares an expected schema ceiling (`handle.schema_version`), the handle
retains that ceiling and checks `PRAGMA user_version <= handle.schema_version` **inside
every read and write transaction before invoking the caller callback**, raising
`NewerSchemaError` before callback entry if another process has migrated the store
forward. Caller-supplied migrations execute inside a single `BEGIN IMMEDIATE ... COMMIT`
transaction (including DDL and `PRAGMA user_version = N`).

**Built-in `(epoch, revision, vacuum_state)` warm-cache counter:** `LocalStore`
maintains a single-row table `fsqlite_revision(id PRIMARY KEY CHECK (id = 1), epoch
TEXT, revision INTEGER, vacuum_state INTEGER NOT NULL DEFAULT 0)`. Every default write
transaction increments `revision` atomically inside its `BEGIN IMMEDIATE` transaction;
`epoch` (a UUIDv4) rotates on store creation, restore, full cache rebuild, and **both
before (setting `vacuum_state = 1`) and immediately after (resetting `vacuum_state = 0`)
`VACUUM`** inside `compact(vacuum=True)`. `cached_projection` reads projected rows AND
`(epoch, revision, vacuum_state)` inside **one single read transaction** (preventing old
rows from being tagged with a newer revision), **bypasses cache fills and reuse whenever
`vacuum_state != 0`** (closing the crash-mid-`VACUUM` stale-token window completely),
and restricts **all cached values, predicates, and ordering** strictly to
**vacuum-invariant columns** (explicit primary keys and explicit column values, never
implicit renumberable SQLite `rowid`s, including inside aggregate expressions).
High-churn operational tables (heartbeats, telemetry, progress ticks) pass
`bump_revision=False` so routine status writes do not thrash warm domain caches.

**Maintenance, guest reads, and sealing:**

- **`compact(vacuum=False)`:** Default `compact(vacuum=False)` acquires advisory
  `locks/maintenance.lock/` (`DirLock`), executes `PRAGMA optimize;` BEFORE
  `PRAGMA wal_checkpoint(TRUNCATE);` (so refreshed `sqlite_stat1` writes are included in
  the checkpoint), and **inspects the returned `(busy, log, checkpointed)` triple**
  (reporting busy or partial checkpoint outcomes explicitly rather than ignoring them).
  When `vacuum=True` (used after bulk descending-key backfills that leave ~48% B-tree
  leaf bloat and deleted-row freelists), `compact(vacuum=True)`:
  1. Runs `PRAGMA optimize;`, then checkpoints WAL via
     `PRAGMA wal_checkpoint(TRUNCATE);` and checks `(busy, log, checkpointed)`.
  2. Commits a **pre-vacuum `fsqlite_revision.epoch` rotation with `vacuum_state = 1`**
     before `VACUUM` for crash safety (so any concurrent reader or post-crash process
     after an interrupted `VACUUM` bypasses warm-cache fills and reuse until recovery
     completes).
  3. Runs `VACUUM` to rewrite dense B-trees.
  4. Commits a **second `fsqlite_revision.epoch` rotation resetting `vacuum_state = 0`
     immediately after `VACUUM`** to close the concurrent-reader window between the
     pre-vacuum commit and `VACUUM` completion (because SQLite cannot run `VACUUM`
     inside a transaction).
  5. Executes a **second `PRAGMA wal_checkpoint(TRUNCATE);`** afterward (inspecting
     `(busy, log, checkpointed)`) so WAL frames written by `VACUUM` and the post-vacuum
     commit are reclaimed.
- **`read_only_guest()`:** Reserves SQLite’s `immutable=1` URI flag strictly for frozen,
  immutable files (such as published `snapshot` files or sealed exports), NEVER live
  mutable `wal` `data.sqlite` (even when `data.sqlite-wal` appears absent or 0 bytes,
  where concurrent commits and `TRUNCATE` checkpoints can expose torn cross-table
  reads). On a live `wal` store, `read_only_guest()` uses either a normal `mode=ro`
  SQLite read transaction or the SQLite Online Backup API (`sqlite3_backup_*`) where
  safe and permitted. When neither SQLite-coordinated mechanism is permitted (such as a
  read-only directory where live WAL coordination cannot proceed), `read_only_guest()`
  **fails closed with `GuestReadRequiresExportError`**, requiring an owner-produced
  `seal()` export. Raw copies of live `data.sqlite` plus `data.sqlite-wal` are never
  used.
- **Atomic database-only `seal(dest)`:** Produces a standalone, rollback-journal
  (`journal_mode=DELETE`) single-file SQLite database at `dest` readable by any standard
  SQLite client. `seal()` refuses to run if `dest` already exists or resolves anywhere
  inside the store directory (including the store root itself, checked by
  `(st_dev, st_ino)` ancestor comparison).
  It executes `VACUUM INTO` into a staged sibling file, verifies `quick_check`,
  `foreign_key_check`, and `journal_mode=DELETE`, flushes through the platform
  durability barrier (`F_FULLFSYNC` on macOS), publishes via no-replace `link()`,
  flushes the destination parent directory (`sync_dir`) BEFORE unlinking the staging
  file (preserving staging evidence on any failed durability barrier).
  `seal()` exports the SQLite database only (not external `blobs/` files) and surfaces
  `has_external_blobs` when the store references external blobs.

### Component 3: Lock-Free CAS Snapshot Engine (`snapshot` / `SnapshotStore`)

**Responsibility:** Provide lock-free, multi-writer, crash-proof SQLite storage on
qualified shared filesystems and for workflows requiring immutable versioned database
generations. It uses zero `flock`, zero SQLite locks on the shared mount, zero `-shm`,
and zero non-expirable locks.

**Shared-mount coherence scope and read semantics:** Shared-mount correctness depends on
directory-entry and negative-lookup coherence.
Passing the planned two-host NFSv4.1 test harness qualifies **only that tested NFSv4.1
coherence profile**; it does not automatically qualify SMB, 9p, or FUSE mounts, which
remain unsupported for concurrent multi-host `read_latest()` unless independently
qualified (and online concurrent destructive `snapshot` GC is explicitly deferred out of
`f2.0`). `SnapshotStore` exposes two strictly read-only read modes (passing
single-statement guarded read-only `ReadTx` backed by `PRAGMA query_only = ON`,
rejecting `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, and
`RELEASE` before execution without requiring `setAuthorizer` on Node 22, enforcing
`!sqlite3_get_autocommit` / `in_transaction` invalidation across statements, errors, and
callback return, raising `ReadOnlyTransactionError` on any DML/DDL or
`TransactionAbortedError` on automatic read rollback, and writing zero lease files to
disk):

- **`read(fn)`:** Reads a consistent committed snapshot generation, which may be
  slightly behind the global head if a network mount returns a cached directory listing.
  If opening the selected candidate snapshot returns `ENOENT` because the reader held a
  stale cached head (for example, cached head `42` and a cached negative lookup for `43`
  after offline quiescent GC legally retired `42` once `43` committed), the reader runs
  bounded `read_latest` discovery revalidation before reporting `corrupt` (reporting
  inability to establish freshness separately from corruption, while a genuinely missing
  current head still reports `corrupt`).
- **`read_latest(fn)`:** Resolves the fresh head on a qualified mount coherence profile
  by retaining permanent gap-free commit receipts (`commits/1..H` remain monotonically
  occupied from generation 1 even when old snapshot payloads are reclaimed; cold
  discovery lists `commits/1..H` in `O(H)` with receipt count `H` while staying `O(1)`
  in database byte size), probing `stat(commits/000000000001.json)` whenever
  `readdir(commits/)` returns empty (empty-listing probe), iteratively probing
  `stat(commits/<N+1>.json)` until `ENOENT`, and performing bounded revalidation if a
  candidate payload returns `ENOENT` after offline GC (separating inability to establish
  freshness from a truly missing current head).

**Initialization (`locks/init.lock/`, immutable `init.intent.json`, unified publication
order, and generation-1 `EEXIST` reconciliation):** Store initialization rejects
`durability="cache"` paired with `blobs_mode="cas"` (`InvalidArgumentError`), acquires
`locks/init.lock/`, and publishes `init.intent.json`, generation-1 receipt, and
`fsqlite.json` using the unified create-only sequence (same-directory `O_CREAT | O_EXCL`
temp file -> `sync_file` -> `close` -> `link` -> `sync_dir` BEFORE unlinking the temp
file, preserving evidence on any failed durability barrier or ambiguous failure).
Immutable `init.intent.json` (`0600`, independent of `locks/init.lock/` ownership and
retained until `fsqlite.json` is durably synced) carries `store_id` and options
(`engine`, `durability`, `blobs_mode`), and adopting an existing `init.intent.json` MUST
also execute `sync_dir(<store_dir>)` before writing any shared payload.
When `blobs_mode` is `"cas"` or `"cache"`, `init()` pre-creates and `sync_dir`s
`blobs/`, `blobs/.trash/`, and `blobs/cas/` (or `blobs/cache/`). It stages generation-1
snapshot `snapshots/000000000001-<attempt_id>.sqlite` and publishes
`commits/000000000001.json` via create-only `link()`.
- **Receipt-first generation-1 `EEXIST` reconciliation (exact filename binding):** Every
  commit receipt MUST bind `snapshot` to the exact derived filename
  `<12-digit-version>-<attempt_id>.sqlite` (for generation 1,
  `000000000001-<attempt_id>.sqlite`). If `link()` returns `EEXIST` (for example after a
  lost network reply on retry), `init()` parses and validates
  `commits/000000000001.json` FIRST (checking exact filename binding alongside
  `attempt_id` and `store_id` against `init.intent.json` and this attempt) before
  unlinking anything: on an own win it finishes `sync_dir(commits/)` before unlinking
  its temp manifest without deleting its winning payload; only a valid receipt naming
  BOTH a distinct `attempt_id` AND a distinct `snapshot` payload proves loss and
  authorizes cleaning this attempt’s staging files; any inconsistent identity, malformed
  receipt, or unreadable/ambiguous outcome preserves all files, prohibits replay, and
  fails closed (`CommitOutcomeUnknownError`).
- **Pre-link and post-link takeover barriers (Branch B rebuild, no foreign cleanup):**
  On compatible recovery with an intact `init.intent.json` (after executing
  `sync_dir(<store_dir>)`), if `commits/000000000001.json` is absent (Branch B), the
  initializer MUST NOT attempt to clean up payloads from other attempts (since a paused
  remote owner cannot be distinguished from a crash before a receipt exists); it always
  rebuilds generation 1 with a fresh UUID, cleans only a distinct proven loser after
  receipt-first reconciliation, and leaves unknown orphans strictly to quiescent GC. On
  EVERY adoption path (taking over an existing generation-1 receipt or a linked
  `fsqlite.json`), it verifies the receipt and payload (including exact
  `<12-digit-version>-<attempt_id>.sqlite` binding, while distinguishing legally
  reclaimed generation 1 on `open_or_create` once `H > 1` from a damaged file or missing
  HEAD `H`) and completes `sync_dir(commits/)` and `sync_dir(<store_dir>)` before
  publishing `fsqlite.json` (syncing `<store_dir>` before unlinking the temp descriptor)
  or returning success, removing `init.intent.json` + `sync_dir(<store_dir>)` only after
  `fsqlite.json` is durable.

**Commit protocol (predecessor durability, local private staging, base checksum
verification, and irrevocable `link(2)` CAS):** Every committed state is an immutable
SQLite file `snapshots/<12-digit-version>-<attempt_id>.sqlite` referenced by an
immutable JSON commit receipt `commits/<12-digit>.json` carrying `attempt_id` (unique
UUIDv4 per write attempt) and `parent_snapshot` alongside `version`, `snapshot` (bound
strictly to the exact derived filename `<12-digit-version>-<attempt_id>.sqlite`),
`store_id`, `schema_version`, `sha256`, `bytes`, `created_at`, and `writer_id`. To
execute a write transaction:

1. **Resolve head, validate receipt binding, establish predecessor durability, and check
   schema ceiling:** Resolve head `N` (with empty-listing probe and iterative `N+1`
   probing), read and validate `commits/<N>.json` (requiring exact
   `<12-digit-version>-<attempt_id>.sqlite` filename binding), and verify
   `schema_version <= handle.schema_version` before mutating.
   Selecting an observed parent head `N` counts as adopting `N`: after validating `N`,
   the writer MUST execute the predecessor durability barrier **`sync_dir(commits/)`
   BEFORE linking `commits/<N+1>.json`** (aborting without linking any child receipt if
   the parent barrier fails), so a child receipt `N+1` can never survive a crash after
   an unsynced parent receipt `N` is lost.
2. **Stage on a verified local private copy and verify base checksum:** Copy the base
   snapshot to a **verified local private directory** (`0700`) rather than running
   mutable SQLite on the shared mount (because ordinary SQLite `locking_mode=EXCLUSIVE`
   retains POSIX locks rather than disabling lock-manager calls).
   When the store itself resides on a verified local reflink-capable filesystem
   (`clonefile(2)` on macOS APFS, `ioctl(FICLONE)` on Linux XFS/Btrfs), same-filesystem
   reflink cloning accelerates local staging directly.
   **Before invoking user code**, compute and verify the unmodified private local base
   copy’s SHA-256 against `parent_receipt.sha256` (including for reflinked copies),
   aborting immediately with zero callback invocation and zero publication on any
   mismatch so a damaged base file can never be given a fresh valid checksum.
3. **Mutate locally through guarded `Tx` (`journal_mode=DELETE`):** Open the local
   private staged copy with `PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;`.
   Verify `PRAGMA user_version <= handle.schema_version` and agreement with the base
   manifest’s `schema_version` before invoking the caller callback with a
   single-statement guarded `Tx` checking `!sqlite3_get_autocommit` / `in_transaction`
   before every statement, before the `fsqlite_revision` bump, and before `COMMIT`,
   rejecting `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, and
   `RELEASE` before execution (compatible with Node 22 without `setAuthorizer`, ensuring
   zero second-database side effects on a CAS conflict) alongside raw DB handles and
   Python `executescript()` (rejecting post-`OR ROLLBACK`/`RAISE(ROLLBACK)` statements
   with `TransactionAbortedError` and aborting with zero committed changes; `write(fn)`
   is single-invocation, while `write_retryable(fn)` opts into retry on proven CAS
   loss). If the `fsqlite_revision` bump or `COMMIT` fails while SQLite still holds an
   active transaction (such as a deferred foreign-key violation
   `SQLITE_CONSTRAINT_FOREIGNKEY`), execute `ROLLBACK` if active (closing/retiring the
   staged connection if cleanup cannot be confirmed), preserve the underlying constraint
   error without retrying the callback, and skip snapshot transfer and publication.
   Execute standard SQLite features (FTS5, triggers, DDL, `AUTOINCREMENT`,
   `ON CONFLICT`, `ANALYZE`), record `COMMIT` success explicitly, verify
   `application_id`, `quick_check`, and `foreign_key_check`, and **close SQLite
   completely** (zero `-journal` or `-wal` sidecars remaining, zero lock calls on the
   destination mount). **Gate snapshot transfer and publication strictly on recorded
   `COMMIT` success** (because SQLite restores autocommit after `COMMIT` and close).
4. **Transfer, verify, sync, and publish snapshot on destination mount:** Transfer the
   closed immutable SQLite file to `snapshots/.tmp-<attempt_id>.sqlite` (`0600`) on the
   destination mount, verify/compute exact `sha256` and `bytes`, execute `sync_file`,
   rename to `snapshots/<N+1>-<attempt_id>.sqlite`, and execute `sync_dir(snapshots/)`.
5. **Irrevocable atomic CAS commit via `link(2)` with predecessor barrier and exact
   filename reconciliation:** Ensure the predecessor `sync_dir(commits/)` barrier for
   validated parent head `N` has succeeded (a failed parent barrier MUST leave no child
   receipt `N+1`). Write and `sync_file` `commits/.tmp-<attempt_id>.json` (containing
   `attempt_id`, `parent_snapshot`, and exact `snapshot: "<N+1>-<attempt_id>.sqlite"`),
   then call POSIX no-replace
   `link(commits/.tmp-<attempt_id>.json, commits/<N+1>.json)`. Visibility (`link`),
   durability (`sync_dir`), and caller acknowledgement are strictly separated:
   - **On `link()` success (`0`):** Generation `N+1` is **irrevocably committed**. Keep
     the post-link barrier: execute `sync_dir(commits/)` BEFORE unlinking
     `commits/.tmp-<attempt_id>.json` (preserving evidence on failed durability).
     Return `N+1` **even if another writer already read `N+1` and published `N+2`
     (`H > N+1`)**: never delete or replay a winning commit merely because head
     advanced.
   - **On `EEXIST`:** A network server can create the link and lose the reply before
     client retry encounters `EEXIST`. Parse and validate `commits/<N+1>.json`
     (enforcing exact `<12-digit-version>-<attempt_id>.sqlite` filename binding) against
     this attempt’s `attempt_id` and `snapshot` filename BEFORE any cleanup:
     - If `commits/<N+1>.json` is valid and matches BOTH this attempt’s `attempt_id` AND
       its exact `snapshot` filename: this attempt WON. Complete `sync_dir(commits/)`
       BEFORE unlinking `commits/.tmp-<attempt_id>.json`, and return `N+1`.
     - ONLY if `commits/<N+1>.json` is a valid receipt naming BOTH a distinct
       `attempt_id` AND a distinct `snapshot` payload (proven loser): unlink
       `commits/.tmp-<attempt_id>.json` and `snapshots/<N+1>-<attempt_id>.sqlite`, then
       either raise a typed conflict (`write`) or re-resolve head and retry with bounded
       jitter (`write_retryable`).
     - If `commits/<N+1>.json` has inconsistent identity (for example, `snapshot` names
       this attempt while `attempt_id` differs, or `attempt_id` matches while `snapshot`
       differs) or is malformed: **preserve all files, prohibit replay**, and raise
       `CommitOutcomeUnknownError`.
   - **On indeterminate state or post-`link` sync failure:** If `commits/<N+1>.json`
     cannot be read/reconciled or if `sync_dir(commits/)` fails after `link()`,
     **preserve both the manifest and snapshot files** (do not delete and do not blindly
     replay) and raise `CommitOutcomeUnknownError` carrying `attempt_id` as the
     reconciliation ID.

```mermaid
sequenceDiagram
    participant WA as Writer A
    participant Local as Local Private Staging
    participant FS as Store Mount
    participant WB as Writer B

    WA->>FS: Resolve + validate head N=42 (exact filename binding)
    WB->>FS: Resolve + validate head N=42 (exact filename binding)
    WA->>FS: sync_dir(commits/) (predecessor durability barrier for 42)
    WB->>FS: sync_dir(commits/) (predecessor durability barrier for 42)
    WA->>Local: Copy base 42, mutate SQLite (DELETE), verify, close
    WB->>Local: Copy base 42, mutate SQLite (DELETE), verify, close
    WA->>FS: Transfer -> snapshots/.tmp-A.sqlite, sync_file, rename -> 43-A.sqlite, sync_dir
    WB->>FS: Transfer -> snapshots/.tmp-B.sqlite, sync_file, rename -> 43-B.sqlite, sync_dir
    WA->>FS: Write + sync_file commits/.tmp-A.json (attempt_id=A, parent=42)
    WB->>FS: Write + sync_file commits/.tmp-B.json (attempt_id=B, parent=42)
    WA->>FS: link(commits/.tmp-A.json, commits/000000000043.json)
    FS-->>WA: 0 (Irrevocable commit 43!)
    WB->>FS: link(commits/.tmp-B.json, commits/000000000043.json)
    FS-->>WB: EEXIST
    WB->>FS: Read commits/000000000043.json -> validate attempt_id + exact filename (A != B, proven loser)
    WB->>FS: Unlink commits/.tmp-B.json and snapshots/000000000043-B.sqlite
    WA->>FS: Post-link sync_dir(commits/) -> unlink commits/.tmp-A.json -> return 43
    Note over WB: write() raises typed conflict; write_retryable() re-stages on 43 -> links 44
```

**Irrevocable commits and gap-free receipt invariants:** Two design rules eliminate both
the racing-superseded-head bug (where a winning commit at `43` is mistakenly treated as
a loser after Writer B publishes `44`) and slot-reuse ABA:

1. **Permanent gap-free monotonic commit receipts from generation 1:** Quiescent GC
   reclaims old snapshot payloads (`snapshots/<K>-*.sqlite`), NOT occupied commit
   receipt slots; `commits/1..H` remain retained permanently from generation 1 in `f2.0`
   (archival receipt pruning is excluded from `f2.0` because empty-listing discovery
   probes generation 1) so no gap interrupts forward probing and no past slot `K` can
   ever be reused by a delayed writer.
2. **Irrevocable `link()` with `attempt_id` reconciliation:** Once `link()` places
   `commits/<N+1>.json`, generation `N+1` is committed forever.
   Any subsequent writer advancing head to `N+2` builds on `N+1`; the writer of `N+1`
   completes `sync_dir`, returns `N+1`, and never deletes or replays because `H > N+1`.
   On `EEXIST`, only a proven different `attempt_id` cleans up; indeterminate outcomes
   preserve data and raise `CommitOutcomeUnknownError`.

**100% read-only `snapshot` reads and unified ordered quiescent GC
(`--apply --quiescent`):** Online concurrent destructive `snapshot` GC is explicitly
deferred out of `f2.0` (so readers and collectors never race over per-call grace
periods, cached NFS lease attributes, or pre-link `mtime` retirement clocks).
`SnapshotStore` enforces four clean rules in `f2.0`:

1. **Zero-write reads (`leases/` reserved):** Both `read(fn)` and `read_latest(fn)` (as
   well as `seal()` and `validate()`) are **100% read-only** and write zero lease files
   during reads. The `leases/` directory is reserved for a future formally verified
   online-GC revision.
2. **Unambiguous quiescent + apply intent for ALL destructive GC:** Every destructive
   `snapshot` GC operation in `f2.0` (deleting historical snapshots `< H`, cleaning
   final-name orphans `snapshots/<N>-<attempt_id>.sqlite` from crashed pre-`link`
   writers, sweeping unreferenced `CasBlobs`, and removing abandoned `locks/.tmp-*`
   directories) requires BOTH explicit quiescence AND explicit apply intent (Python
   keyword-only `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`
   invoked with `dry_run=False, quiescent=True`, named options in TypeScript and Rust,
   or CLI `fsqlite gc <path> --apply --quiescent`). Bare `fsqlite gc <path>`,
   `--dry-run`, and `--quiescent` alone all preview with zero deletions
   (`dry_run=True`); `--apply` alone fails closed with `QuiescenceRequiredError`; and
   `--dry-run --apply` fails closed with `InvalidArgumentError`.
3. **Freshness guarantee, complete `1..H` receipt verification, and protected present
   history:** After caller quiescence, destructive GC requires at least `read_latest`
   freshness (or an already qualified mount profile guaranteeing fresh directory and
   negative-lookup revalidation), verifies the complete gap-free `commits/1..H` receipt
   inventory through `H` including exact `<12-digit-version>-<attempt_id>.sqlite`
   receipt filename binding on every receipt (failing closed with zero deletions on
   uncertain lookups, malformed receipts, or any gap), executes `sync_dir(commits/)` and
   `sync_dir(snapshots/)`, and protects HEAD `H` (unconditionally required) plus every
   **still-present** historical member of the retention window
   `max(1, H - retain + 1)..H`. Absent historical snapshots `< H` from a prior
   smaller-`retain` GC remain legally reclaimed (so increasing `retain` at the same head
   succeeds), strictly distinguished from a damaged present file or a missing HEAD `H`
   (`CorruptStoreError`). All permanent `commits/1..H` receipts remain intact.
4. **One unified ordered `gc` under `locks/gc.lock/`:** Snapshot retirement and
   `CasBlobs` blob sweep execute as ONE ordered procedure under a single
   `locks/gc.lock/`: (a) preflight all retained/protected databases (HEAD `H` plus
   still-present historical members of the retention window, enforcing exact
   `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding) AND validate
   `fsqlite_blob_refs` registries across all of them first (aborting with zero deletions
   on any failure), (b) compute the live blob set across all retained databases, (c)
   durably retire excluded historical snapshots `< max(1, H - retain + 1)` and
   final-name orphans through `snapshots/.trash/`, and (d) sweep unreferenced
   `blobs/cas/` through `blobs/.trash/` plus abandoned staging files and `locks/.tmp-*`.
   Any standalone blob sweep MUST mark every still-present committed snapshot.

**Optional `inbox/` coalescing helper:** For bursty multi-writer workloads (such as
parallel agents logging events into a shared NFS knowledge base) where direct CAS
retries would repeatedly copy multi-megabyte snapshots, an optional ~100-line helper
lets producers append immutable JSON envelopes to `inbox/<ulid>-<rand>.json` via
`tmp -> fsync -> rename`. Append requires zero read-modify-write and zero contention.
Any coalescing writer drains pending inbox files in deterministic ULID order inside a
single staged snapshot transaction, records consumed envelope IDs in an
`fsqlite_inbox_applied` table within that snapshot, and publishes once via the same
irrevocable `link()` CAS sequence, including explicit predecessor durability: after
validating observed parent head `N`, the coalescer MUST call `sync_dir(commits/)` BEFORE
linking `commits/<N+1>.json` (leaving no child receipt on parent barrier failure) while
keeping the post-link `sync_dir(commits/)` barrier too.
Cleanup and decoding enforce four strict rules:

- **Cross-language JSON numeric profile:** All cross-language JSON payloads (including
  `inbox/` envelope `payload` values) enforce finite IEEE 754 binary64 numbers with
  integral values restricted to the safe integer range `±(2^53 - 1)`
  (`-9007199254740991` to `9007199254740991`), checking the integral range after
  binary64 rounding as well (rejecting literals such as `9007199254740991.5` that round
  to an unsafe integer), normalizing `-0` to `0`, and rejecting overflowing exponents
  across Python, TypeScript, and Rust before callback decoding (encode larger IDs as
  strings).
- **Predecessor + post-link durable receipt and observed-snapshot verification before
  unlink (post-commit and fast-path):** Before linking `commits/<N+1>.json`, execute the
  predecessor `sync_dir(commits/)` barrier for validated parent head `N`; before
  unlinking any `inbox/` envelope after a winning commit, execute the post-link
  `sync_dir(commits/)`. On the fast-path when an envelope ID is already present in
  `fsqlite_inbox_applied` (skipping the verified writer copy), in addition to
  `sync_dir(commits/)`, the coalescer MUST verify the exact observed snapshot’s byte
  length AND full SHA-256 against the same committed receipt before unlinking any input
  file, raising `CorruptStoreError` and leaving inputs queued on any mismatch.
- **Preserve on error and durable inbox cleanup:** Preserve all `inbox/` input files on
  any commit or sync error, and execute `sync_dir(inbox/)` on every cleanup path.
- **Safe `fsqlite_inbox_applied` pruning:** Prune entries from `fsqlite_inbox_applied`
  ONLY after durable `inbox/` absence (`sync_dir(inbox/)`) plus a bounded replay window
  so a crash can never replay an already-applied envelope.

### Component 4: Hybrid Blob Companion (`blobs`)

**Responsibility:** Keep SQLite databases compact and fast by standardizing when
payloads belong inside SQLite versus on disk, and providing crash-safe, GC-safe blob
primitives that compose with both `wal` and `snapshot` engines.

**Quantitative three-tier storage boundary:**

| Tier | Representation | Quantitative Threshold | Primary Engineering Rationale |
| --- | --- | --- | --- |
| Tier 0 | Flat JSON or JSONL file | `<= 512 KiB` to `1 MiB` total, `<= ~1,000` rows | Whole-file load into RAM with atomic rename; no SQLite overhead warranted |
| Tier 1 | Compact SQLite (`wal` or `snapshot`) | `> 1,000` rows, multi-filter pagination, FTS5, OR tiny `< 2 to 4 KiB` metadata records | Eliminates 40x block-allocation waste from thousands of 100-byte sidecar files on 4 KiB disk blocks; provides indexed sub-millisecond query targets |
| Tier 2 | Plain or CAS disk files (`blobs/`) | Payloads `>= 4 to 16 KiB` (documents, transcripts, images, diffs, embeddings) | Faster sequential/page-cache blob reads than SQLite overflow pages; keeps SQLite B-trees RAM-resident and prevents WAL and snapshot copy bloat |

**Separated subtrees and persisted authority metadata:** Authoritative content-addressed
blobs live strictly under **`blobs/cas/<h[0:2]>/<sha256>`** while disposable cache blobs
live strictly under **`blobs/cache/<shard>/<key>`**, preventing cache keys and
authoritative hashes from ever sharing a pathname.
Unified staging files live at `blobs/.tmp-<uuid>` (an explicit same-filesystem staging
exception to same-directory staging, paired with the shard and parent directory barriers
and pointer-last retention below) and two-phase deletion staging lives at
`blobs/.trash/`. Whenever `blobs_mode` is `"cas"` or `"cache"`, `init()` pre-creates and
`sync_dir`s `blobs/`, `blobs/.trash/`, and `blobs/cas/` (or `blobs/cache/`) so
first-blob writes never race against an unsynced parent directory.
Every store using blobs persists `blobs_mode` in `fsqlite.json` (`durability="cache"`
paired with `blobs_mode="cas"` is disallowed in `f2.0`, failing with
`InvalidArgumentError` on `init()` and `invalid` in `recognize()`, because unsynced
`synchronous=NORMAL` WAL frames could roll back on power loss after a CAS blob deletion
persists), and `CasBlobs` stores maintain a versioned, transactionally migrated
**`fsqlite_blob_refs`** registry table inside SQLite recording every authoritative
blob-reference column so any independent process or CLI (across languages, after the
publishing process exits) discovers live references per protected database version.
If `blobs_mode` or `fsqlite_blob_refs` is missing, malformed, or unsupported, GC
**aborts with zero deletions**.

**Three explicit authority models:** Every blob directory declares one clear
source-of-truth contract so callers never confuse disposable caches with authoritative
content.

1. **`ProjectionManifest` (Disk Files Authoritative, SQLite Derived Index):** Plain
   caller-managed files on disk (for example, Markdown documents or checked-out
   repository trees) remain the source of truth.
   SQLite stores a derived index backed by an `fsqlite_source_manifest` table tracking
   `rel_path`, lossless 5-field file identity and change metadata
   `(dev, ino, ctime_ns, size_bytes, mtime_ns)` (storing unsigned `dev` and `ino` as
   8-byte big-endian unsigned `BLOB`s so values above `2^63 - 1` never overflow signed
   SQLite `INTEGER`, and using exact 64-bit stat and SQL integer paths including Node
   `BigInt` stats and `BigInt` SQLite reads for `size_bytes`, `mtime_ns`, and `ctime_ns`
   so adjacent nanoseconds and unsigned IDs on both sides of `2^63` round-trip
   identically across Python, TypeScript, and Rust), `content_sha256`, `indexed_at`, and
   `racy`. Incremental sync walks disk files, skips re-hashing ONLY when `racy == 0`,
   the full lossless `(dev, ino, ctime_ns, size_bytes, mtime_ns)` tuple matches, AND a
   verified pre-read lower bound from the **source filesystem’s clock** (sampled before
   the read that establishes the clean row, explicitly excluding arbitrary observed
   neighbor file `mtime`s such as future-dated files set via `utime`) plus
   timestamp-granularity bound `G` proves the entry is outside the racy window (keeping
   `racy = 1` and re-hashing whenever uncertain, defeating timestamp-preserving renames,
   same-size in-place restores, future-dated neighbor `mtime`s, and source-vs-store
   clock offsets). Modified or `racy == 1` files hash using a **pre-read and post-read
   `stat` stability check with retry** whenever a file changes during hashing/indexing
   (guaranteeing `content_sha256` describes the exact bytes indexed), clearing
   `racy = 0` only after re-hashing outside the verified pre-read source-filesystem racy
   bound, updating SQLite inside a single transaction, and pruning deleted paths.
   If the index is lost, it rebuilds deterministically from disk.
2. **`CacheBlobs` (SQLite Metadata with Ephemeral Sharded Files):** Stores disposable
   derived artifacts (rendered previews, fetched HTTP payloads, thumbnails) under
   2-hex-char sharded directories (`blobs/cache/<shard>/<key>`). Writes stage into
   `blobs/.tmp-<uuid>` (`0600`) and publish via durability barrier -> atomic
   `rename("blobs/.tmp-<uuid>", "blobs/cache/<shard>/<key>")` + `sync_dir` so concurrent
   readers never observe partial bytes.
   SQLite tracks optional freshness metadata (`etag`, `expires_at`, `size_bytes`,
   `last_accessed_at`) for TTL/LRU eviction; missing files simply trigger a cache miss.
3. **`CasBlobs` (Content-Addressed Authoritative Blobs Referenced by SQLite):** Stores
   immutable payloads at `blobs/cas/<h[0:2]>/<sha256>` under a strict **Write-Ahead Blob
   / Pointer-Last** commit protocol using the explicit same-filesystem staging exception
   at `blobs/.tmp-<uuid>`:
   - **Step 1 (Same-Filesystem Stage and Hash):** Stream payload to `blobs/.tmp-<uuid>`
     (`0600`, staged in `blobs/` on the same filesystem outside the 2-hex-char shard
     directory) while computing SHA-256 `H`, execute `sync_file`, and close.
     Ensure `blobs/cas/<H[0:2]>` exists (`0700`, syncing `blobs/cas/` on creation;
     `blobs/`, `blobs/.trash/`, and `blobs/cas/` are already pre-created and synced by
     `init()`).
   - **Step 2 (Full Durability on BOTH New Link and `EEXIST` Dedup Paths):** Attempt
     `link("blobs/.tmp-<uuid>", "blobs/cas/<H[0:2]>/<H>")`. On **BOTH** `0` (new link)
     AND `EEXIST` (deduplication hit, where a racing writer may have linked the name
     without yet syncing its shard or parent directory), establish complete durability
     before touching SQLite: ensure target bytes are synced (`sync_file`), execute
     `sync_dir(blobs/cas/<H[0:2]>)`, AND execute `sync_dir(blobs/cas)` (so newly created
     shard directories are durable).
     Preserve evidence files on any failed barrier, and **retain `blobs/.tmp-<uuid>`
     until AFTER Step 3 commits.**
   - **Step 3 (Pointer-Last SQLite Commit, then Temp Cleanup):** Insert the row
     referencing `H` inside a `wal` or `snapshot` transaction (with the referencing
     column registered in `fsqlite_blob_refs`). ONLY after the SQLite pointer commits,
     unlink `blobs/.tmp-<uuid>`.
   - **Authoritative `CasBlobs` GC (Unified Ordered Quiescent `gc`; Online GC Deferred
     Out of `f2.0`):** `CasBlobs` requires `durability="authoritative"` (disallowed with
     `durability="cache"` in `f2.0`). Online concurrent `CasBlobs` sweeping faces
     replacement-blob durability races across racing writers and snapshot-draining
     constraints for active readers, so online `wal` `CasBlobs` GC is explicitly
     deferred out of `f2.0`. In `f2.0`, ALL `CasBlobs` blob deletion (for both `wal` and
     `snapshot`) executes inside ONE unified ordered `gc` under `locks/gc.lock/`
     requiring BOTH explicit quiescence AND explicit apply intent (Python keyword-only
     `gc(dry_run=False, quiescent=True)` and named options in TypeScript and Rust / CLI
     `fsqlite gc <path> --apply --quiescent`, zero concurrent writers or active
     readers); bare `gc`, `--dry-run`, and `--quiescent` alone preview (`dry_run=True`),
     `--apply` alone fails closed with `QuiescenceRequiredError`, and `--dry-run
     --apply` fails closed with `InvalidArgumentError`. Under `locks/gc.lock/`, unified
     `gc` first verifies `read_latest` freshness and complete `commits/1..H` receipts
     with exact `<12-digit-version>-<attempt_id>.sqlite` binding (on `snapshot`), reads
     `blobs_mode` from `fsqlite.json`, **preflights all protected/retained databases**
     (HEAD `H` plus still-present historical members of the retention window on
     `snapshot`, or `data.sqlite` on `wal`) AND validates `fsqlite_blob_refs` across all
     of them (aborting with zero deletions on any failure), computes the live blob set,
     durably retires excluded historical snapshots via `snapshots/.trash/`, and only
     then moves unreferenced blobs to `blobs/.trash/`, syncs, and unlinks.
     Any standalone blob sweep MUST mark every still-present committed snapshot so deep
     blob validation passes across any crash cut.
     (Any future online `wal` `CasBlobs` GC extension would need both serialized
     target-and-directory durability verification on new/replacement paths and explicit
     draining of snapshots that can still reference retired blobs rather than assuming
     `wal_checkpoint(TRUNCATE)` excludes current database-only readers.)
   - **Database-only `seal()` scope:** `seal(dest)` exports SQLite relational state only
     (not `blobs/cas/` payloads) and reports `has_external_blobs: true` as a warning so
     callers know external blob bytes require separate backup or archive transport.

### Component 5: Advisory Coarse Directory Locking (`dirlock`)

**Responsibility:** Coordinate long-running, coarse-grained directory operations
(`compact()`, garbage collection, full index rebuilds, external Git mirror refreshes)
across processes and hosts without `flock`. `DirLock` is never acquired on the hot path
of normal `wal` reads/writes or `snapshot` CAS commits.

**Explicit advisory classification:** POSIX filesystems do not atomically fence
arbitrary directory mutations against a paused or expired lock holder that wakes after
its last liveness check.
`DirLock` is therefore explicitly classified as an **advisory coordination lock**: it
prevents routine accidental overlap among cooperative jobs, while **all destructive GC
in `f2.0`** (`snapshot` historical/orphan cleanup, `CasBlobs` deletion, and abandoned
`locks/.tmp-*` cleanup) runs as one unified ordered procedure under `locks/gc.lock/`
requiring explicit quiescence AND apply intent (Python keyword-only
`gc(dry_run=False, quiescent=True)`, named options in TypeScript and Rust, or CLI
`fsqlite gc --apply --quiescent`), and bare `gc`, `--dry-run`, and `--quiescent` alone
always preview with zero deletions.

**Protocol design:**

- **Atomic non-empty directory rename acquisition and post-rename sync recovery:** A
  contender creates a private staging directory `locks/.tmp-<token>/` (`0700`), writes
  and syncs a **token-named** owner file `locks/.tmp-<token>/owner-<token>.json`
  (`0600`), syncs the staging directory, and calls
  `rename("locks/.tmp-<token>", "locks/<name>.lock")` followed by `sync_dir(locks/)`.
  Because every active lock directory contains its `owner-<token>.json` file (making it
  non-empty), POSIX `rename` atomically publishes both the lock directory and its owner
  metadata in one step and fails with `ENOTEMPTY`/`EEXIST` whenever an active lock
  already exists. If `sync_dir(locks/)` fails after `rename()` (leaving the staging path
  vanished while `locks/<name>.lock` may already hold this contender’s token),
  acquisition reconciles ambiguous publication by `token` against
  `locks/<name>.lock/owner-<token>.json` and performs token-scoped release (`unlink` +
  `rmdir`) before raising so a transient sync error never strands a live owner.
- **Canonical cross-language owner identity:** `owner-<token>.json` records `host`,
  `boot_id` (Linux `/proc/sys/kernel/random/boot_id` UUID; macOS `kern.bootsessionuuid`
  UUID), `pid_namespace` (Linux decimal inode string parsed from
  `readlink("/proc/self/ns/pid")`), `pid`, `pid_start` paired with explicit
  `pid_start_unit` (`"linux_jiffies"` or `"darwin_epoch_us"`), `token` (UUIDv4),
  `created_at`, `heartbeat_at`, and `ttl_ms`. Missing or incomparable identity fields
  are treated as insufficient evidence of death (fail closed, never reclaim).
- **Same-host dead-PID reclaim and filesystem-clock expiry:** Same-host death proof
  requires matching `host`, matching non-null `boot_id`, and (on Linux) matching
  non-null `pid_namespace` before testing `kill(pid, 0) == ESRCH` or comparing
  `pid_start` (with matching `pid_start_unit`). Cross-host or fallback TTL expiry
  evaluates against the **filesystem clock `fs_now`** rather than local wall clock
  alone.
- **Token-scoped atomic release and stale cleanup:** Checking a token and renaming a
  shared directory pathname are not atomic together (a delayed second reclaimer can
  rename a fresh owner’s directory).
  Release therefore executes `unlink("locks/<name>.lock/owner-<token>.json")` followed
  by `rmdir("locks/<name>.lock")`: unlinking a token-named file affects ONLY that exact
  ownership generation, and `rmdir` succeeds ONLY while the directory is empty.
  Stale reclaim similarly removes only the specific observed `owner-<stale_token>.json`
  before calling `rmdir`, so a racing reclaimer can never evict a fresh owner’s
  `owner-<new_token>.json`.
- **Quiescent-only cleanup of abandoned `locks/.tmp-*` directories:** Lock staging
  directories `locks/.tmp-<token>/` are left strictly to their owner during online
  operation (removing `owner-<token>.json` online before a waiter’s `rename()` could
  publish an empty lock directory, violating the non-empty lock invariant).
  Abandoned `locks/.tmp-*` staging directories are collected ONLY under explicit
  `quiescent=True`.
- **Cancellable wait:** Waiters poll with bounded jitter and honor caller timeouts and
  cancellation tokens on every iteration.

### Component 6: Schema-Agnostic Operator CLI

**Responsibility:** Expose every operational, diagnostic, and maintenance primitive
directly from the command line without knowing the caller’s application tables.

The CLI implements no storage logic of its own; every subcommand delegates directly to
core library functions and supports `--json` across the consistent subcommand set
(`info`, `validate`, `stats`, `doctor`, `fsinspect`, `compact`, `gc`, `seal`) with
complete normalized `--json` envelopes across every exit code `0`-`4` (emitting explicit
`null` for unavailable fields such as `descriptor`, `checks`, or `error` so all runtimes
agree structurally) alongside strict exit codes (`0` healthy/success, `1` operational,
argument, or `IoError` including `SQLITE_IOERR`, `2` `in-flight`, `3` `corrupt`, `4`
`not-a-store` / `invalid` / `unsupported`):

| Subcommand | Core Function | Purpose |
| --- | --- | --- |
| `fsqlite info <dir>` | Structural `recognize()` and metadata read | Perform `O(1)` work in database byte size (`O(H)` in permanent receipt count on `snapshot`), evaluate mount locality (`local_locks`) and linked SQLite `>= 3.51.3` before opening `wal` `data.sqlite` (falling back to header-only reporting on disallowed mounts rather than opening live WAL on NFS), classify `durability="cache"` + `blobs_mode="cas"` as `invalid`, remain 100% read-only on `snapshot`, and print `store_id`, `format`, `engine`, `durability`, `blobs_mode`, `effective_path`, `sharing_scope`, `depth: "structural"`, head generation or `(epoch, revision, vacuum_state)`, and SQLite version |
| `fsqlite validate <dir> [--deep] [--blobs]` | Structural or deep verification | Supports four explicit combinations: (1) default (`deep=False, blobs=False`): structural layout (`depth: "structural"`); (2) `--deep` (`deep=True, blobs=False`): verifies `application_id`, `fsqlite_meta(store_id)`, `quick_check`, `foreign_key_check`, permanent `commits/1..H` receipts (enforcing exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding), HEAD snapshot `H` plus all still-present historical snapshots `< H` (absent `< H` legally reclaimed), and ALWAYS validates `fsqlite_blob_refs` structure and target columns when `blobs_mode == "cas"` (`depth: "deep"`); (3) `--deep --blobs`: requires `blobs_mode == "cas"` (fails with argument error `exit 1` otherwise) and additionally hashes every referenced `blobs/cas/` payload; (4) `--blobs` without `--deep`: fails with argument error (`exit 1`). Separates `IoError` / `SQLITE_IOERR` (`exit 1`) from `corrupt` (`exit 3`) |
| `fsqlite stats <dir>` | Storage and bloat telemetry | Report page size, page count, freelist pages, WAL size vs. soft target, snapshot and gap-free receipt counts, and `blobs/cas/` plus `blobs/cache/` usage |
| `fsqlite doctor <dir>` | End-to-end health audit | Evaluate mount locality (`local_locks` and `persistent`) and patched SQLite `>= 3.51.3` before opening `wal` `data.sqlite` (falling back to header-only reporting on disallowed mounts rather than opening live WAL on NFS), remain 100% read-only on `snapshot`, audit recognition state and advisory lock health, and emit actionable remediation hints |
| `fsqlite fsinspect <path>` | `mount.inspect(path)` | Strictly mount-only (`store: null` ALWAYS, including on an existing store directory; use `fsqlite info` for store inspection), succeeding with `exit 0` and zero writes on empty directories, missing child paths, and existing stores; reports resolved path, mount ID / visible mount point, filesystem type, `resolution_method` (validated and normalized as `<RESOLUTION_METHOD>` in goldens), `local_locks`, `persistent`, locality verdict, `effective_path`, and `sharing_scope` (`"shared-local"`, `"process-private-disk"`, or `"process-memory"`) |
| `fsqlite compact <dir> [--vacuum]` | `LocalStore.compact(vacuum=...)` | Default (`vacuum=False`): advisory `DirLock`, `PRAGMA optimize;`, then `PRAGMA wal_checkpoint(TRUNCATE);` inspecting `(busy, log, checkpointed)`; `--vacuum`: pre-vacuum `epoch` rotation + `vacuum_state = 1`, `VACUUM`, immediate post-vacuum `epoch` rotation + `vacuum_state = 0`, and second `PRAGMA wal_checkpoint(TRUNCATE);` |
| `fsqlite gc <dir> [--apply] [--dry-run] [--quiescent] [--retain N]` | Unified ordered quiescent snapshot, `CasBlobs`, and orphan GC | Bare `fsqlite gc <dir>`, `--dry-run`, and `--quiescent` alone all preview (`dry_run=True`, zero deletions); `--apply` alone fails closed with `QuiescenceRequiredError`; `--dry-run --apply` fails closed with `InvalidArgumentError`; ONLY `--apply --quiescent` executes deletions. Runs ONE ordered procedure under `locks/gc.lock/`: verify `read_latest` freshness and complete `commits/1..H` receipts (enforcing exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding) + `sync_dir` -> preflight HEAD `H`, still-present retained historical snapshots `< H`, and `fsqlite_blob_refs` -> compute live blob set -> durably retire excluded snapshots and final-name orphans -> sweep unreferenced `blobs/cas/` and abandoned staging / `locks/.tmp-*` (aborts with zero deletions on any preflight failure; standalone blob sweep marks all still-present committed snapshots) |
| `fsqlite seal <dir> <dest>` | `seal(dest)` | Atomically export a standalone, non-WAL single-file SQLite database outside the store (database-only scope; surfaces `has_external_blobs` warning when external blobs exist) |

## Data Flow and Interfaces

### Internal Component Contracts

Every language implementation structures its core modules around five narrow internal
interfaces so behavior stays aligned with
[Normative `f2.0` Format Specification](format-spec.md):

1. **`mount.inspect(path) -> MountInfo`:** Pure read-only mount classifier returning
   `resolved_path`, `mount_point`, `fs_type`, `resolution_method` (validated and
   normalized to `<RESOLUTION_METHOD>` in cross-runtime goldens), `local_locks`,
   `persistent`, `locality` (`"local" | "non_local" | "unknown"`), `effective_path`, and
   `sharing_scope` (`"shared-local" | "process-private-disk" | "process-memory"`),
   powering strictly mount-only `fsinspect` (`exit 0`, `store: null` always, including
   on existing stores).
2. **`durability.sync_file(fd)` and `durability.sync_dir(path)`:** Platform barrier
   abstraction implementing strict `F_FULLFSYNC (51) -> F_BARRIERFSYNC (85) -> fsync`
   falling through only on `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` (never masking `EIO`)
   on Apple platforms in Python and Rust, and `fsync` on Linux/POSIX (with explicit
   Node/macOS feasibility gating documented in
   [Polyglot Engineering Guidelines](polyglot-guidelines.md)).
3. **`store.recognize(dir)` and `store.validate(dir, deep=False, blobs=False)`:**
   Deterministic read-only classifiers that check registry `creator_pid == os.getpid()`
   before locks or SQLite (`HandleOwnershipError`), separate structural inspection
   (`depth="structural"`, `O(1)` in database byte size and `O(H)` in permanent receipt
   count `H` on `snapshot` stores) from deep integrity verification (`depth="deep"`),
   classify `durability="cache"` + `blobs_mode="cas"` as `invalid`, enforce all four
   `(deep, blobs)` combinations (`blobs=True` requires `deep=True` and
   `blobs_mode == "cas"`), always validate `fsqlite_blob_refs` structure and target
   columns under `deep=True` when `blobs_mode == "cas"`, verify `commits/1..H` (with
   exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding) + HEAD + all
   still-present `< H` snapshots, evaluate mount locality (`local_locks`) and linked
   SQLite `>= 3.51.3` before opening `wal` `data.sqlite` (failing closed on disallowed
   mounts/builds, while `info` and `doctor` fall back to header-only reporting), produce
   exact `StoreState` (`healthy`, `in-flight`, `corrupt`, `not-a-store`, `invalid`,
   `unsupported`) with complete normalized JSON envelopes across exits `0`-`4`, and
   strictly separate `IoError` (`EACCES`, `EIO`, `SQLITE_IOERR`, `exit 1`) from
   `corrupt` (`exit 3`).
4. **`LocalStore` and `SnapshotStore`:** Engine implementations sharing a consistent
   transaction boundary (`read()` / `read_latest()` with read-only `ReadTx`, `write()`
   single-invocation and `write_retryable()` with guarded `Tx`, `revision()`, `seal()`,
   `validate(deep=False, blobs=False)`, `stats()`, `compact(vacuum=False)`, Python
   keyword-only `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`
   with named options in TypeScript and Rust, and `list_protected_snapshots()`).
5. **Advisory `DirLock` and `Blobs` (`CacheBlobs`, `CasBlobs`, `ProjectionManifest`):**
   Composable primitives parameterized by store directory, persisted `blobs_mode` /
   `fsqlite_blob_refs`, and durability barrier, decoupled from caller SQL schemas.

### External API Surface

| Operation | `wal` (`LocalStore`) | `snapshot` (`SnapshotStore`) | Notes |
| --- | --- | --- | --- |
| `init(dir, engine, durability, blobs_mode?)` | Rejects `durability="cache"` + `blobs_mode="cas"` (`InvalidArgumentError`); `locks/init.lock/` + unified staging (`O_CREAT \| O_EXCL` same-dir temp -> `sync_file` -> `close` -> `link` -> `sync_dir` before `unlink`, preserving evidence on failure) across `init.intent.json` (plus `sync_dir` on adoption), `data.sqlite` (`fsqlite_meta(store_id)`, `fsqlite_revision`), and `fsqlite.json` last before unlinking `init.intent.json` | Rejects `durability="cache"` + `blobs_mode="cas"` (`InvalidArgumentError`); `locks/init.lock/` + unified `sync_dir`-before-`unlink` publication for `init.intent.json` (+ `sync_dir` on adoption), generation-1 snapshot and `commits/000000000001.json` (exact `<12-digit-version>-<attempt_id>.sqlite` binding on `EEXIST` reconciliation and Branch B fresh-UUID rebuild with zero foreign cleanup), `sync_dir(commits/)` + `sync_dir(<store_dir>)` on every adoption path, `fsqlite.json` last | Compatible resume survives double crashes; refuses conflicting options |
| `open(dir, expected_schema_version?, allow_private_fallback=False, allow_memory_fallback=False)` | Registry `creator_pid` check, mount gate (`local_locks`, `persistent`), patched SQLite `>= 3.51.3`, PRAGMA profile, connection guard | Registry `creator_pid` check, mount check, head resolution, schema ceiling stored on handle | Fails closed on rejected cache roots by default; surfaces `effective_path`/`sharing_scope`; per-tx `NewerSchemaError` before callback |
| `read(fn)` / `read_latest(fn)` | Concurrent WAL read snapshot passing single-statement guarded read-only `ReadTx` (`PRAGMA query_only = ON`, rejecting `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE` before execution without requiring `setAuthorizer` on Node 22, `!sqlite3_get_autocommit` / `in_transaction` invalidation across statements, errors, and callback return, verifies `user_version` ceiling) | 100% read-only `read()` / freshness-probed `read_latest()` passing single-statement guarded `ReadTx` with zero lease writes (`leases/` reserved) and bounded `read_latest` revalidation on stale-cached-head `ENOENT` after offline GC before reporting `corrupt` | Never blocks writers; rejects DML/DDL with `ReadOnlyTransactionError` and automatic read rollback with `TransactionAbortedError` |
| `write(fn, bump_revision=True)` | `BEGIN IMMEDIATE` (retries acquisition only), single-statement guarded `Tx` (rejecting `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`, raw DB handles, Python `executescript()`), single-invocation `fn`, revision bump; failed bump/`COMMIT` rolls back if active (retiring connection if unconfirmed) and preserves constraint errors without retry | Validate parent `N` (exact filename binding) + predecessor `sync_dir(commits/)` before `link(N+1)`, local private `DELETE` copy verified against `parent_receipt.sha256` before `fn`, single-statement guarded `Tx`, failed bump/`COMMIT` rolls back and skips publication, publication gated on recorded `COMMIT` success, transfer, irrevocable `link()` CAS (exact `<12-digit-version>-<attempt_id>.sqlite` reconciliation) + post-link `sync_dir(commits/)` before unlink | Single-invocation; raises `TransactionAbortedError`, constraint error, typed conflict, or `CommitOutcomeUnknownError` |
| `write_retryable(fn, bump_revision=True)` | Opt-in retryable `BEGIN IMMEDIATE` with guarded `Tx` for replay-safe callbacks (never retrying constraint errors from failed bump/`COMMIT`) | Opt-in retryable CAS with predecessor `sync_dir(commits/)`, base checksum verification, guarded `Tx`, recorded-`COMMIT` gate, and retry strictly on proven loser (distinct `attempt_id` AND distinct payload) | Caller guarantees idempotent/replay-safe `fn` |
| `compact(vacuum=False)` | Advisory `DirLock`, `PRAGMA optimize;`, then `PRAGMA wal_checkpoint(TRUNCATE);` inspecting `(busy, log, checkpointed)`; `vacuum=True` sets `vacuum_state = 1` + pre-vacuum `epoch`, runs `VACUUM`, resets `vacuum_state = 0` + post-vacuum `epoch` + second `TRUNCATE` | Optional `VACUUM` during next local staged write | Honest soft-target WAL compaction; `cached_projection` bypasses fills/reuse while `vacuum_state != 0` |
| `seal(dest)` | `VACUUM INTO`, verify, barrier, no-replace `link()`, `sync_dir(parent)` before `unlink` | Verify head snapshot (100% read-only), barrier, no-replace `link()`, `sync_dir(parent)` before `unlink` | Database-only export; surfaces `has_external_blobs`; rejects inside-store/existing `dest` |
| `validate(deep=False, blobs=False)` | Structural checks by default; `deep=True` runs `quick_check`, `foreign_key_check`, `fsqlite_meta`, and `fsqlite_blob_refs` (when CAS); `blobs=True` requires `deep=True` and `blobs_mode == "cas"` | Structural checks by default; `deep=True` verifies `commits/1..H` (enforcing exact `<12-digit-version>-<attempt_id>.sqlite` binding), HEAD + still-present `< H` SHA-256/bytes, SQLite checks, and `fsqlite_blob_refs` (when CAS); `blobs=True` requires `deep=True` and `blobs_mode == "cas"` | Always reports `depth`; separates `IoError` (`exit 1`) from `corrupt` (`exit 3`) |
| `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` (Python keyword-only; named options in TS and Rust) | Unified `locks/gc.lock/`: preflights `data.sqlite` + `fsqlite_blob_refs`, sweeps `blobs/cas/` and abandoned `locks/.tmp-*` ONLY with `dry_run=False, quiescent=True` (`--apply --quiescent`; online `wal` `CasBlobs` GC deferred out of `f2.0`) | Unified ordered `locks/gc.lock/` with `read_latest` freshness + complete `commits/1..H` verification (exact `<12-digit-version>-<attempt_id>.sqlite` binding) + `sync_dir`: preflights HEAD `H`, still-present historical members of `max(1, H - retain + 1)..H`, and `fsqlite_blob_refs` -> computes live blob set -> durably retires excluded `< H` snapshots and final-name orphans -> sweeps `blobs/cas/` and abandoned staging / `locks/.tmp-*` ONLY with `dry_run=False, quiescent=True` (`--apply --quiescent`; standalone blob sweep marks all still-present committed snapshots) | Rejects positional booleans in Python before I/O; bare `gc`, `--dry-run`, and `--quiescent` alone preview; `--apply` alone raises `QuiescenceRequiredError`; `--dry-run --apply` raises `InvalidArgumentError`; aborts with zero deletions on any preflight failure |

## Trade-Offs and Alternatives

### Decision 1: Hardened WAL vs. Rollback Journal with `flock`

**Chosen approach:** Hardened SQLite WAL requiring patched SQLite `>= 3.51.3` by default
(`journal_mode=WAL`, `BEGIN IMMEDIATE`, single-invocation `write()` with opt-in
`write_retryable()`, `busy_timeout`, per-process connection guard with post-`fork()`
rejection) on verified local persistent disks.

**Alternatives considered:**
- **Rollback journal (`DELETE`/`TRUNCATE`) guarded by external `flock`:** Serializes
  readers behind every writer, blocks long-running UI or agent queries during writes,
  fails silently or hangs across NFS/SMB mounts, and breaks when third-party SQLite
  clients open the file without cooperating on the external `flock`.
- **Plain SQLite WAL with default driver settings:** Leaves applications vulnerable to
  `BEGIN DEFERRED` immediate `SQLITE_BUSY` deadlocks, raw-FD or dual-library `fcntl`
  close-drops-lock corruption, silent corruption on NFS-mounted `$HOME`, unpatched
  SQLite `< 3.51.3` WAL-reset races, and unchecked WAL bloat.

**Rationale:** Hardened WAL targets concurrent readers alongside writers, ~1 to 5 ms
local write latency (design target until measured), standard SQLite crash recovery
without an external lock protocol, and complete elimination of `flock`.

### Decision 2: Irrevocable `link()` CAS Commit Receipts vs. Blind Pointer Rename and Non-Expirable Locks

**Chosen approach:** Monotonically numbered, gap-free commit manifests
(`commits/<12-digit>.json` carrying `attempt_id` and `parent_snapshot`) published via
irrevocable POSIX no-replace `link(2)` from closed local private SQLite staging copies,
resolved via `max(commits/)` plus empty-listing and `N+1` probing.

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

**Rationale:** Irrevocable no-replace `link(2)` with gap-free commit receipts and
`attempt_id` reconciliation turns the filesystem into an atomic compare-and-swap
register on local disks and qualified NFSv4.1 mounts while isolating SQLite locking to
local private staging.
Crashed writers leave zero locks behind, winning commits are never mistakenly unlinked
when head advances, and indeterminate outcomes fail safely with
`CommitOutcomeUnknownError`.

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

**Rationale:** Running ordinary SQLite directly guarantees full SQLite feature parity
(FTS5, triggers, transactional `ALTER TABLE`, `AUTOINCREMENT`, `ON CONFLICT`, virtual
tables, `ANALYZE`), eliminates build-flag portability failures, and shrinks the codebase
dramatically.
ORM and query-builder integration is scoped cleanly to the guarded `Tx` and
`ReadTx` API: `fsqlite` retains sole ownership of transaction boundaries (`BEGIN`,
`COMMIT`, `ROLLBACK`) and rejects caller-issued nested `SAVEPOINT`, `ROLLBACK TO`, and
`RELEASE` (alongside `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, and `ROLLBACK`)
before execution, so ORM workflows that compile SQL statements and execute them inside
one `store.write(fn)` or `store.read(fn)` callback work directly, while ORM unit-of-work
layers requiring nested savepoints wait for a future guarded nested-savepoint API
deferred out of `f2.0`.

Supported single-transaction ORM / query-builder pattern (for example, compiling SQL
expressions with SQLAlchemy Core, Drizzle, or SeaQuery and executing each single
parameterized statement through `tx`):

```python
stmt = items_table.insert().values(id=item_id, title=title)
compiled = stmt.compile(dialect=sqlite.dialect())

def insert_item(tx: Tx) -> None:
    tx.execute(str(compiled), compiled.params)

store.write(insert_item)
```

For bursty multi-writer NFS workloads, the optional ~100-line `inbox/` queue achieves
write batching at the application-event layer without touching SQLite internals.

### Decision 4: Pure Python and TypeScript Stdlib Engines vs. Mandatory Rust with PyO3 and N-API Wrappers

**Chosen approach:** Independent zero-runtime-dependency implementations in Python
(stdlib `sqlite3`, `fcntl`, `os`) and TypeScript (`node:sqlite`, `node:fs`), alongside a
native Rust crate (`fsqlite-core` over `rusqlite`), unified by a shared black-box
conformance suite (`conformance/`). Node/macOS mount inspection and libuv `fsyncSync`
error-handling constraints are verified by an explicit feasibility probe before freezing
Phase 3 rather than relaxing durability or adding native dependencies.

**Alternatives considered:**
- **Single Rust core exposed to Python via PyO3 and to TypeScript via N-API:** Requires
  building, signing, and publishing platform-specific native wheels and prebuilds across
  Linux glibc/musl, macOS arm64/x86_64, and Windows, introduces ABI drift and dual
  linked `libsqlite3` hazards with host SQLite runtimes, and conflicts with the
  zero-build supply-chain posture in
  [SUPPLY-CHAIN-SECURITY.md](../SUPPLY-CHAIN-SECURITY.md).

**Rationale:** The `f2.0` protocol is small enough that pure-stdlib Python
(`py3-none-any`) and pure TypeScript implementations are straightforward to audit,
install instantaneously with zero compilation, build directly over the host runtime’s
native `sqlite3` / `node:sqlite` SQLite engine while keeping all caller SQL strictly
inside single-statement guarded `Tx` / `ReadTx` wrappers (never exposing raw DB handles,
Python `executescript()`, or forbidden transaction/attachment statements such as
`ATTACH`, `DETACH`, `SAVEPOINT`, or `END`), and prove observable parity by replaying
identical conformance vectors and cross-language round-trips alongside Rust.

### Decision 5: Optional Hybrid Blob Companion vs. Mandatory Blob Splitting

**Chosen approach:** Provide `blobs` (`ProjectionManifest`, `CacheBlobs`, `CasBlobs`) as
an optional companion layer with persisted `blobs_mode` and transactional
`fsqlite_blob_refs` rather than forcing all large columns out of SQLite automatically.

**Alternatives considered:**
- **Transparent automatic blob interception inside the SQLite wrapper:** Breaks
  single-file portability (calling `seal()` would no longer yield a self-contained
  SQLite file unless it re-inlined blobs), complicates arbitrary SQL queries and ORMs,
  and imposes directory layout coupling on simple metadata-only stores.

**Rationale:** Making `blobs` opt-in keeps single-file database-only `seal()` trivial
for pure relational stores (surfacing `has_external_blobs` whenever external blobs
exist) while giving blob-heavy applications a standardized, separated (`blobs/cas/` vs.
`blobs/cache/`), crash-durable, GC-integrated solution whenever payloads cross the 4 to
16 KiB threshold.

## Security and Threat Model

- **Trust boundary:** `fsqlite` assumes cooperative writers operating under the same OS
  user (or trusted POSIX group).
  Processes with write access to the store directory can corrupt files directly;
  `fsqlite` protects against concurrency races, partial writes, crashes, and misuse
  rather than adversarial local writers with identical UID privileges.
- **Owner-only permissions (`0700` / `0600`):** Store directories, `locks/`, `blobs/`,
  staging directories, and relocated cache directories are created with mode `0700`. All
  regular files (`fsqlite.json`, `init.intent.json`, `data.sqlite`, snapshots,
  manifests, `owner-<token>.json`, temp files, CAS blobs) are created with mode `0600`
  (`leases/` is reserved for future online GC). Relocated caches under
  `FSQLITE_LOCAL_CACHE_ROOT`, `$XDG_RUNTIME_DIR`, `$XDG_CACHE_HOME/fsqlite-cache`,
  `$TMPDIR`, or `/tmp` open with `O_DIRECTORY | O_NOFOLLOW` and verify
  `st_uid == geteuid()` and exact mode `0700` via `fstat` before opening.
- **Symlink containment (`O_NOFOLLOW`):** Security-sensitive reads and writes
  (`fsqlite.json`, `init.intent.json`, commit manifests, `owner-<token>.json`, relocated
  cache roots, and `seal()` target validation) refuse symlinks (`O_NOFOLLOW` or
  `lstat()` checks) and reject path traversal segments (`..`, `/`, `\`) in
  manifest-referenced filenames.
- **Destination containment in `seal()`:** `seal(dest)` walks resolved ancestor
  `(st_dev, st_ino)` pairs to reject any destination inside the store directory or equal
  to the store root, preventing self-overwrite or snapshot-tree pollution even through
  symlinks.
- **Defensive SQLite configuration:** Enabling `SQLITE_DBCONFIG_DEFENSIVE` on
  connections hardens the database against malformed schema edits and untrusted query
  payloads.
- **Fail-closed error propagation:** Permission errors (`EACCES`, `EPERM`) and hardware
  or SQLite I/O errors (`EIO`, `SQLITE_IOERR`) always propagate as explicit operational
  failures (`IoError`, `exit 1`) and are never misclassified as `corrupt` (`exit 3`),
  `not-a-store`, `invalid`, or cache-miss rebuilds.

## Operational Concerns and Scaling Envelope

### Diagnostics and Observability

Operators inspect live stores without mutating state using `fsqlite info --json`,
`fsqlite validate --json` (structural, `--deep`, or `--deep --blobs`),
`fsqlite stats --json`, `fsqlite doctor --json`, and `fsqlite fsinspect --json`
(strictly mount-only, succeeding with `exit 0` and `store: null` always, including on
existing stores; `compact`, `gc`, and `seal` likewise emit the canonical normalized
`--json` envelope across exits `0`-`4`). Key health signals include:

- **WAL health:** `data.sqlite-wal` byte size against soft checkpoint targets, freelist
  page ratio, patched SQLite `>= 3.51.3` compliance, `effective_path` and
  `sharing_scope`, `vacuum_state`, and whether `compact(vacuum=True)` is recommended
  after bulk backfills.
- **Snapshot health:** Active generation count, permanent gap-free `commits/1..H`
  receipt count, historical snapshot and final-name orphan backlog (reclaimable via
  `gc --apply --quiescent`), and CAS conflict/retry rates under multi-writer load.
- **Blob health:** Persisted `blobs_mode`, `fsqlite_blob_refs` validity, orphaned
  `blobs/.tmp-*` files, pending `blobs/.trash/` entries, and `blobs/cas/` plus
  `blobs/cache/` disk usage relative to SQLite size.

### Scaling Envelope (Design Targets Until Measured)

All latency and throughput numbers below are **design targets until measured** by the
conformance and validation benchmarks:

| Database Size | `wal` Engine (`LocalStore`) | `snapshot` Engine (`SnapshotStore`) | Recommended Practices |
| --- | --- | --- | --- |
| **~1 MiB** (small workspace, agent memory, CLI state) | Target: sub-ms reads; ~1 to 3 ms writes; instant `compact()` | Target: ~1 to 5 ms writes (even without reflinks); sub-ms reads; multi-host sharing on qualified NFSv4.1 | Choose `wal` on local persistent disk, `snapshot` on qualified shared mounts or for versioned history |
| **~60 MiB** (medium KB, IDE index, local web app) | Target: sub-ms indexed reads; ~1 to 5 ms writes; ~150 to 400 ms `compact(vacuum=True)` | Target: ~3 to 15 ms writes on APFS/XFS/Btrfs reflinks; ~60 to 250 ms full-copy writes on plain NFS | Offload `>= 4 to 16 KiB` payloads into `blobs/cas/` or `blobs/cache/`; use `inbox/` coalescing for bursty shared-mount writers |
| **1 GiB+** (large archive, heavy analytics, media catalog) | Target: sub-ms indexed reads; ~2 to 10 ms writes; run `compact(vacuum=True)` off-peak (needs 2x free disk for `VACUUM`) | Viable on local reflink filesystems or infrequent batch publishes; avoid high-frequency direct writes on non-reflink NFS | Keep SQLite strictly Tier 1 (metadata and FTS5) and store payloads in `CasBlobs` or `ProjectionManifest`; batch `snapshot` commits through `inbox/` |

## References

- [Core Principles, Goals, and Guidelines](design-principles.md)
- [Normative `f2.0` Format Specification](format-spec.md)
- [Polyglot Engineering Guidelines](polyglot-guidelines.md)
- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)
- [Supply-Chain Security](../SUPPLY-CHAIN-SECURITY.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
