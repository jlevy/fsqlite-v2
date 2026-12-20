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
   every `fcntl` byte-range lock held by the calling process on that inode.
   While ordinary connections opened through one `libsqlite3` library coordinate closes
   through SQLite’s internal inode tracking, opening and closing a raw file descriptor
   on `data.sqlite` (to hash bytes or inspect headers) or opening a separately linked
   SQLite library in the same process bypasses that tracking, silently drops another
   thread’s SQLite lock, and risks corruption.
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
7. **Guest read-only opens creating sidecar files or returning torn state:** Opening a
   live WAL database with standard read-only flags still attempts to coordinate `-shm`
   and `-wal` state, failing on read-only directories (`EACCES`, `EROFS`), while opening
   a live mutable database with `immutable=1` or copying raw main and `-wal` files
   across a checkpoint can silently return inconsistent rows that never committed.
8. **Mixed blob and metadata anti-patterns:** Storing multi-kilobyte or megabyte
   payloads inside SQLite creates overflow-page chains, inflates WAL frames and backups,
   and evicts index pages from cache.
   Storing thousands of tiny 100-byte JSON sidecar files on a 4 KiB-block filesystem
   wastes up to 40x disk space and turns directory scans into thousands of `stat`
   syscalls.

`fsqlite` addresses all eight failure modes behind one language-neutral directory
contract (`f2.0`), targeting identical semantics across Python, TypeScript, and Rust
subject to conformance verification and platform feasibility gates.

## Goals and Explicit Non-Goals

### Goals

- **Fast multi-process local concurrency:** Design targets (until measured) of
  sub-millisecond reads and ~1 to 5 ms multi-process writes on verified local persistent
  POSIX disks without a database server or `flock`.
- **Network-mount safety without data loss:** Lock-free atomic snapshot publication
  (`snapshot` engine) for NFS, 9p, SMB, and versioned exports, plus automatic local-disk
  relocation for disposable caches on network-backed `$HOME`.
- **Complete SQLite compatibility within guarded transactions:** Native access to FTS5,
  triggers, transactional `ALTER TABLE` migrations, `AUTOINCREMENT`, `ON CONFLICT`,
  virtual tables, `ANALYZE`, and single-transaction query-builder or ORM execution
  through guarded `Tx` and `ReadTx` handles (rejecting caller-issued nested
  `SAVEPOINT`/`ROLLBACK TO`/`RELEASE` before execution; guarded nested savepoints are
  deferred out of `f2.0`).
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
  Callers write their own SQL or execute compiled single-transaction query-builder or
  ORM statements inside guarded `Tx` and `ReadTx` callbacks while `fsqlite` owns the
  transaction boundary.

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
- Coarse directory maintenance uses advisory `DirLock` (atomically renamed non-empty
  staging directory containing a token-named `owner-<token>.json`).

### P2: Right Physical Engine for the Filesystem

One logical `f2.0` directory contract supports two physical engines matched to
filesystem physics:

- **`wal` (default on verified local POSIX disk):** Direct SQLite WAL requiring patched
  SQLite `>= 3.51.3` by default (failing closed with `UnsupportedSqliteVersionError` on
  unpatched builds), `BEGIN IMMEDIATE`, single-invocation `write()` with opt-in
  `write_retryable()`, single-statement guarded `Tx` (checking `!sqlite3_get_autocommit`
  / `in_transaction` before every statement, revision bump, and `COMMIT`, rejecting
  `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`, raw
  DB handles, and Python `executescript()` before execution without requiring
  `setAuthorizer` on the Node 22 floor, raising `TransactionAbortedError` after implicit
  rollback, and rolling back any failed revision bump or `COMMIT` that still holds an
  active transaction such as a deferred FK `SQLITE_CONSTRAINT_FOREIGNKEY` while retiring
  the connection if cleanup cannot be confirmed and preserving the constraint error
  without retrying the callback), single-statement guarded read-only `ReadTx`
  (`PRAGMA query_only = ON`, the same pre-execution rejection list including `ATTACH`,
  raising `ReadOnlyTransactionError` on DML/DDL, and permanently invalidating via
  `!sqlite3_get_autocommit` / `in_transaction` across statements, errors, and callback
  return if SQLite automatically rolls back the read), `busy_timeout`, per-process
  connection registry guards (with whole-callback thread ownership and path-level
  post-`fork()` rejection via `HandleOwnershipError`), and soft WAL checkpoint targets.
  Local disk never pays the write amplification of full-database copy-on-write per
  transaction.
- **`snapshot` (for qualified shared mounts or immutable versioned artifacts):** Local
  private SQLite staging (`journal_mode=DELETE`, verifying unmodified base-copy SHA-256
  against `parent_receipt.sha256` before user code, gating snapshot publication on
  recorded `COMMIT` success of guarded `Tx` while rolling back active transactions and
  skipping publication on failed revision bump or `COMMIT`, and closing SQLite before
  transfer so SQLite never takes locks on the shared mount), irrevocable lock-free
  compare-and-swap publication via no-replace `link(2)` on permanent gap-free commit
  manifests (`commits/1..H` carrying `attempt_id` and `parent_snapshot`, bound strictly
  to exact filename `snapshots/<12-digit-version>-<attempt_id>.sqlite` across
  reconciliation, validation, and GC preflight) with explicit predecessor durability
  (`sync_dir(commits/)` after validating observed parent head `N` and BEFORE linking
  `commits/<N+1>.json`, keeping the post-link barrier too), 100% read-only `read()` and
  `read_latest()` with zero lease files written during reads (`leases/` reserved for
  future online GC) and bounded `read_latest` revalidation on stale-cached-head `ENOENT`
  after offline GC before reporting `corrupt`, unified ordered quiescent GC (Python
  keyword-only `gc(dry_run=False, quiescent=True)` and named options in TypeScript and
  Rust / CLI `fsqlite gc --apply --quiescent`, requiring `read_latest` freshness and
  complete `commits/1..H` receipt verification while protecting still-present retained
  history; online concurrent destructive GC deferred out of `f2.0`), reflink copy on
  local reflink filesystems, and an optional append-only `inbox/` for coalescing bursty
  writes with cross-language safe-integer binary64 JSON payloads plus predecessor and
  post-link `sync_dir(commits/)` and observed-snapshot length/SHA-256 verification
  before fast-path envelope unlink.

Read-only OS mount detection separates **`local_locks`** (POSIX locks and WAL `-shm`
coherence) from **`persistent`** (survives reboot).
On Linux, mount resolution uses kernel mount IDs strictly within their matching
namespace (`statx` `STATX_MNT_ID` matched against `/proc/self/mountinfo` field 1, or
`STATX_MNT_ID_UNIQUE` paired strictly with `statmount(2)`) or visible parent-ID mount
topology from `/proc/self/mountinfo` rather than a flat longest textual prefix (which
can match a hidden child mount shadowed by a parent over-mount).
Volatile local filesystems (`tmpfs`, `ramfs`) satisfy `local_locks=True` and
`persistent=False`: they are admitted for `durability="cache"` only and fail closed for
`durability="authoritative"`. On macOS, native bindings verify `statfs` `MNT_LOCAL` and
the filesystem-type denylist (while Node on macOS uses a read-only `/sbin/mount` lookup
cached per `st_dev`, verified before freezing Phase 3). When a caller opens a disposable
`durability="cache"` store on a non-local mount (such as NFS `$HOME`), `fsqlite`
auto-relocates the live `wal` database onto a verified `0700` local directory
(`FSQLITE_LOCAL_CACHE_ROOT`, `$XDG_RUNTIME_DIR`, `$XDG_CACHE_HOME/fsqlite-cache`, or
`$TMPDIR`/`/tmp` keyed by `sha256(utf8(canonical_path))[:32]`), surfaces
`effective_path` and `sharing_scope`, and fails closed on rejected or unavailable cache
roots by default unless the caller explicitly opts into `allow_private_fallback=True`
(`sharing_scope: "process-private-disk"`, never `"shared-local"`) or
`allow_memory_fallback=True` (`sharing_scope: "process-memory"`).

### P3: SQLite Feature Parity Within Guarded Transactions

Both engines execute ordinary SQLite statements directly and never require SQLite’s
optional Session extension (`SQLITE_ENABLE_SESSION`).

The Session extension is omitted from many system Python and embedded SQLite builds,
rejects DDL replay, interacts poorly with triggers and virtual tables, and restricts
table designs. By keeping standard SQLite at the core of both `wal` and `snapshot`,
`fsqlite` guarantees full support for FTS5 full-text indexes, triggers, transactional
`ALTER TABLE` schema migrations, `AUTOINCREMENT`, `ON CONFLICT` upserts, virtual tables,
generated columns, `ANALYZE`, and custom SQL functions.
Query-builder and ORM integration is scoped strictly to the guarded `Tx` and `ReadTx`
API: callers compile queries or ORM statements and execute each single guarded statement
inside `store.write(fn)` or `store.read(fn)` while `fsqlite` owns `BEGIN`, `COMMIT`, and
`ROLLBACK` and rejects caller-issued nested `SAVEPOINT`, `ROLLBACK TO`, and `RELEASE`
(alongside `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, and `ROLLBACK`) before
execution. Guarded nested savepoints are deferred out of `f2.0`.

### P4: Instant, Automatic Crash Recovery Under `os._exit()` and `SIGKILL`

No normal read or write operation may hold a non-expirable lockfile that leaves the
store wedged after an abrupt crash (`os._exit()`, `SIGKILL`, OOM kill, or dropped
terminal session).

- **`wal`:** SQLite (`>= 3.51.3`) recovers uncommitted WAL frames automatically on the
  next connection open without operator intervention.
- **`snapshot`:** A writer validates observed parent head `N` (enforcing exact
  `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding), adopts `N` by
  executing the predecessor durability barrier `sync_dir(commits/)` BEFORE linking
  `commits/<N+1>.json` (aborting with no child receipt on parent barrier failure, across
  both ordinary commits and `inbox/` coalescing), copies the base snapshot locally,
  verifies the unmodified private copy’s SHA-256 against `parent_receipt.sha256` before
  invoking user code, mutates it through a guarded `Tx` (rolling back if active,
  retiring the connection if unconfirmed, preserving constraint errors without retry,
  and skipping publication on any failed revision bump or `COMMIT`, gating publication
  strictly on recorded `COMMIT` success), closes SQLite, transfers and syncs the
  immutable snapshot file on the destination mount, performs one **irrevocable**
  lock-free `link(2)` of `commits/<N+1>.json` carrying `attempt_id` and
  `parent_snapshot`, and completes the post-link `sync_dir(commits/)` barrier before
  unlinking the temp manifest.
  Publication visibility (`link`), durability (`sync_dir`), and caller acknowledgement
  are distinct events: a writer never deletes or replays a winning commit merely because
  head advanced (`H > N+1`), reconciles `EEXIST` against BOTH `attempt_id` and exact
  `<12-digit-version>-<attempt_id>.sqlite` filename before any cleanup (only a valid
  receipt naming a distinct attempt AND a distinct payload proves loss; inconsistent
  identity preserves all files and prohibits replay), and preserves files while raising
  `CommitOutcomeUnknownError` on indeterminate or post-link sync failures.
  Crashed pre-link writers leave invisible staging files, and readers are 100% read-only
  with zero lease or lock files written during reads (`leases/` is reserved for future
  online GC).
- **Advisory `DirLock` and explicit quiescence:** Directory-level maintenance operations
  (`compact`, mirror refreshes, rebuilds, GC) use `DirLock` as an **advisory
  coordination lock**. A holder writes a token-named `owner-<token>.json` (carrying
  canonical wire identity: `boot_id`, Linux `pid_namespace`, `pid`, `pid_start` plus
  `pid_start_unit`, and filesystem-clock expiry `fs_now`) inside `locks/.tmp-<token>/`,
  atomically renames that non-empty directory to `locks/<name>.lock`, reconciles any
  post-rename `sync_dir(locks/)` error by `token` with token-scoped release so a live
  owner is never stranded, and releases via atomic `unlink(owner-<token>.json)` followed
  by `rmdir`. Same-host dead-PID reclaim checks `boot_id`, `pid_namespace`,
  `kill(pid, 0) == ESRCH`, and `pid_start` (failing closed whenever identity fields are
  missing or incomparable).
  Because an advisory lock cannot fence a suspended or expired holder from resuming
  unless the protected resource enforces atomic generation checks, **all destructive GC
  in `f2.0`** (`snapshot` historical snapshot deletion, `snapshot` final-name orphan
  cleanup, `CasBlobs` blob deletion, and abandoned `locks/.tmp-*` cleanup) runs as one
  unified ordered procedure under `locks/gc.lock/` requiring BOTH explicit quiescence
  AND explicit apply intent (Python keyword-only
  `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` called with
  `dry_run=False, quiescent=True`, named options in TypeScript and Rust, or CLI
  `fsqlite gc <path> --apply --quiescent`) plus `read_latest` freshness and complete
  `commits/1..H` receipt verification (including exact
  `<12-digit-version>-<attempt_id>.sqlite` binding).
  Bare `fsqlite gc <path>`, `--dry-run`, and `--quiescent` alone preview
  (`dry_run=True`), `--apply` alone fails closed with `QuiescenceRequiredError`,
  `--dry-run --apply` fails closed with `InvalidArgumentError`, and online concurrent
  destructive `snapshot` GC and online `wal` `CasBlobs` GC are explicitly deferred out
  of `f2.0`.

### P5: Fail-Closed Store Recognition and Forward Compatibility

Opening or inspecting a directory classifies it into exactly one of six mutually
exclusive states defined in [format-spec.md](format-spec.md): `not-a-store`, `invalid`,
`unsupported`, `corrupt`, `in-flight`, or `healthy`, while keeping operational and I/O
failures (`IoError`, `exit 1`, including `SQLITE_IOERR`) strictly separate from storage
`corrupt` (`exit 3`). Structural `recognize()` (performing `O(1)` work in database byte
size, and `O(H)` in permanent receipt count `H` on `snapshot` stores) is separated from
deep integrity verification `validate(deep=True)` (which always validates
`fsqlite_blob_refs` structure and targets when `blobs_mode == "cas"`, verifies permanent
`commits/1..H` receipts, HEAD snapshot `H`, and all still-present historical snapshots
`< H` while distinguishing legally reclaimed `< H` snapshots from damaged files or
missing `H`, and requires both `--deep` and `blobs_mode == "cas"` for `--blobs`).
Invalid option combinations such as `durability="cache"` paired with `blobs_mode="cas"`
fail closed (`InvalidArgumentError` on `init()`, `invalid` in `recognize()`). Every
inspection emits a complete normalized JSON envelope across exits `0`-`4` (with explicit
`null` for unavailable fields; `fsinspect` is strictly mount-only with `store: null`
always) and reports its verification `depth` so unchecked bytes are never described as
verified.

- Destructive maintenance (`compact`, `gc`, cache replacement) refuses to operate on
  `not-a-store`, `invalid`, `unsupported`, or ambiguous directories and fails closed.
  Automated store repair is out of scope for `f2.0`.
- Store initialization acquires `locks/init.lock/` and publishes `init.intent.json`,
  baseline payloads (`data.sqlite` or generation-1 snapshot and receipt), and
  `fsqlite.json` through ONE unified create-only publication sequence: stage in the same
  target directory via `O_CREAT | O_EXCL` temp file -> `sync_file` -> `close` -> `link`
  -> `sync_dir(<target_dir>)` BEFORE unlinking the staging temp file, preserving
  staging/evidence files on any failed durability barrier or ambiguous failure.
  Immutable `init.intent.json` (independent of lock ownership, retaining `store_id` and
  options until `fsqlite.json` is durably synced) executes `sync_dir(<store_dir>)` after
  adopting an existing intent as well before writing any shared payload.
  It binds `data.sqlite` or snapshot generation 1 via `fsqlite_meta(store_id)`, enforces
  exact `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding on
  generation-1 `EEXIST` reconciliation (and across all validation and GC preflight
  paths), never deletes other attempts’ payloads during pre-receipt Branch B takeover
  (always rebuilding with a fresh UUID and leaving unknown orphans strictly to quiescent
  GC), distinguishes legally reclaimed generation 1 from corruption during
  `open_or_create` once `H > 1`, completes `sync_dir(commits/)` and
  `sync_dir(<store_dir>)` on every adoption path before publishing `fsqlite.json` or
  returning success, and removes `init.intent.json` only after `fsqlite.json` is durably
  synced.
- Normal `open()` never silently upgrades the `f2.0` store format or alters the caller’s
  application schema.
- `PRAGMA application_id` belongs exclusively to `fsqlite` for format recognition;
  `PRAGMA user_version` belongs exclusively to the caller.
- Callers declare an expected schema ceiling (`handle.schema_version`) retained on the
  store handle and verified against `PRAGMA user_version` inside every read (`ReadTx`)
  and write (`Tx`) transaction before invoking the caller callback (including on
  `snapshot` retries, where manifest `schema_version` must agree with SQLite
  `user_version`). Any excess raises `NewerSchemaError` before callback entry.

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
| Tier 0 | `<= 512 KiB to 1 MiB` total and `<= ~1,000` rows | Single atomic JSON file (not `fsqlite`) | Minimal overhead; readable and diffable without a database |
| Tier 1 | `> 1,000` rows, indexed queries, or tiny `< 2 to 4 KiB` records | Compact SQLite (`wal` or `snapshot`) | Avoids ~40x block waste of 100-byte files on 4 KiB blocks and replaces thousands of `stat` calls with B-tree lookups |
| Tier 2 | Large payloads `>= 4 to 16 KiB` (documents, diffs, transcripts, images, HTTP bodies) | Plain or content-addressed disk files (`blobs`) | Prevents SQLite overflow-page bloat, keeps WAL frames and backups small, and preserves B-tree cache density |

Whenever a store combines SQLite with disk blobs, it persists `blobs_mode` in
`fsqlite.json`, keeps authoritative CAS blobs (`blobs/cas/<h[0:2]>/<sha256>`) separate
from disposable cache blobs (`blobs/cache/<shard>/<key>`), disallows pairing
`durability="cache"` with `blobs_mode="cas"` in `f2.0` (`InvalidArgumentError` on
`init()`, `invalid` in `recognize()`), and picks exactly one of three explicit authority
models rather than an ambiguous dual-master layout:

1. **Model 1 (`ProjectionManifest`: Canonical Files -> Projection):** Plain files on
   disk are the source of truth.
   SQLite stores a rebuildable query index synchronized against file paths, lossless
   5-field identity and change metadata `(dev, ino, ctime_ns, size_bytes, mtime_ns)`
   (storing unsigned `dev` and `ino` as 8-byte big-endian unsigned `BLOB`s and using
   exact 64-bit / Node `BigInt` stat and SQL integer paths for `size_bytes`, `mtime_ns`,
   and `ctime_ns`), and content hashes, using pre-read and post-read `stat` stability
   checks with retry so stored digests match the exact bytes indexed, and evaluating
   `racy` strictly against a verified pre-read source-filesystem-clock lower bound
   sampled before the read establishing the clean row (excluding arbitrary neighbor file
   `mtime`s, and keeping `racy = 1` to re-hash whenever uncertain).
   Deleting and rebuilding the SQLite index loses zero canonical data.
2. **Model 2 (`CacheBlobs`: Upstream API -> Dual Disposable Cache):** A remote API or
   upstream service is the source of truth.
   Both SQLite metadata and `blobs/cache/` disk files are a disposable local cache that
   can be invalidated, relocated off NFS, or wiped cleanly without data loss.
3. **Model 3 (`CasBlobs`: SQLite Pointer Authority -> Write-Ahead CAS Blobs):** SQLite
   (strictly under `durability="authoritative"`, never `durability="cache"`) is the
   authoritative state holding content-addressed digests (`sha256`) and a versioned,
   transactionally migrated `fsqlite_blob_refs` registry table so any independent
   process or CLI discovers live references across protected versions (verifying
   protected databases before marking live references and aborting GC with zero
   deletions if metadata is missing, malformed, or unsupported).
   As an explicit same-filesystem staging exception to same-directory temp staging,
   writers stage payloads in `blobs/.tmp-<uuid>` (outside the 2-hex-char shard),
   establish full durability (`sync_file`, `sync_dir(shard)`, and `sync_dir(blobs/cas)`)
   on BOTH new `link()` publication AND `EEXIST` deduplication hits (preserving evidence
   on barrier failure), and retain `blobs/.tmp-<uuid>` until after the SQLite pointer
   commits. Authoritative `CasBlobs` GC in `f2.0` runs inside one unified ordered `gc`
   under `locks/gc.lock/` (preflight all retained DBs and registries -> compute live
   blob set -> durably retire excluded snapshots -> sweep blobs; standalone blob sweep
   marks every still-present committed snapshot) and always requires explicit quiescence
   AND apply intent (Python keyword-only `gc(dry_run=False, quiescent=True)` and named
   options in TypeScript and Rust / CLI `--apply --quiescent`, while bare `gc`,
   `--dry-run`, and `--quiescent` alone preview, `--apply` alone raises
   `QuiescenceRequiredError`, and `--dry-run --apply` raises `InvalidArgumentError`);
   online `wal` `CasBlobs` GC is explicitly deferred out of `f2.0`. `seal()` exports the
   SQLite database only and surfaces `has_external_blobs` whenever external blobs exist.

### P8: Bounded Storage and Predictable Performance

Disk usage and query latency must stay predictable across long-lived processes and large
imports:

- **Soft WAL growth targets and honest compaction:** `journal_size_limit` and
  `wal_autocheckpoint` are configured as **soft targets** rather than hard bounds,
  because a pinned reader can temporarily retain WAL frames past target.
  `compact(vacuum=False)` runs `PRAGMA optimize;` first (so refreshed planner statistics
  writes are checkpointed), then runs `PRAGMA wal_checkpoint(TRUNCATE);` and inspects
  the returned `(busy, log, checkpointed)` triple explicitly (surfacing busy or partial
  checkpoints rather than ignoring them).
- **Automatic planner hygiene:** Run `PRAGMA optimize` on clean close and periodic
  maintenance so SQLite refreshes table statistics automatically.
- **Crash-safe post-backfill compaction:** Bulk backfills fetched in reverse
  chronological order (`DESC`) leave roughly 50% empty space inside B-tree leaf pages
  due to split heuristics.
  `compact(vacuum=True)` rotates `fsqlite_revision.epoch` and sets `vacuum_state = 1` in
  a committed transaction **before** running `VACUUM` (for crash safety if compaction
  aborts mid-flight), runs `VACUUM`, rotates `fsqlite_revision.epoch` and resets
  `vacuum_state = 0` **again immediately after `VACUUM`** (closing the concurrent-reader
  and mid-`VACUUM` crash windows), and executes a **second
  `PRAGMA wal_checkpoint(TRUNCATE);`** afterward to reclaim WAL frames written by
  `VACUUM` and the post-vacuum commit.
- **Cross-process warm RAM caches:** Stores expose a monotonic
  `(epoch, revision, vacuum_state)` token (`fsqlite_revision`). `cached_projection`
  reads projected rows and `(epoch, revision, vacuum_state)` inside **one single read
  transaction**, bypasses cache fills and reuse whenever `vacuum_state != 0` (including
  after a crash mid-`VACUUM`), restricts all cached values, predicates, and ordering
  strictly to **vacuum-invariant columns** (explicit primary keys and explicit column
  values, never implicit renumberable `rowid`s), and defines connection-local
  `data_version` comparisons and `bump_revision=False` opt-outs explicitly so
  multi-process caches invalidate accurately across commits and compactions.

### P9: The CLI Invents Nothing; Every Implementation Gives the Same Answer

Every operational capability (`info`, `validate`, `stats`, `doctor`, `fsinspect`,
`compact`, `gc`, `seal`) lives in the core library first.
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

- **`snapshot` write scaling, receipt discovery, and local staging:** Every `snapshot`
  commit copies and verifies an unmodified local private SQLite base against
  `parent_receipt.sha256` before mutating, closes it, transfers it, and publishes a new
  immutable SQLite snapshot file, so commit I/O scales as $O(S)$ with database byte size
  $S$. Structural recognition and `info` stay $O(1)$ in database byte size $S$ while
  listing permanent `commits/1..H` receipts costs $O(H)$ in permanent receipt count $H$.
  Copy-on-write reflinks (`FICLONE` / `clonefile`) reduce copy cost on local supporting
  filesystems, and the optional `inbox/` coalesces bursty multi-writer updates into
  batched snapshot publications (enforcing finite binary64 JSON payloads with safe
  integers in `±(2^53 - 1)` after binary64 rounding and `-0` normalization, predecessor
  `sync_dir(commits/)` before linking `N+1` plus post-link `sync_dir(commits/)`, and
  observed-snapshot length/SHA-256 verification against the committed receipt before
  fast-path unlink). `snapshot` intentionally trades higher write amplification for
  lock-free shared-mount safety and 100% read-only lock-free reads.
- **Cross-host network verification and scoped qualification:** Single-host loopback
  mounts do not reproduce real NFS attribute caching, close-to-open consistency delays,
  negative lookup caching, or multi-client `link(2)` races.
  `snapshot` distinguishes `read()` (possibly stale cached head) from `read_latest()`
  (freshness-probed head), performs bounded `read_latest` revalidation on
  stale-cached-head `ENOENT` after offline GC before reporting `corrupt` (reporting
  inability to establish freshness separately from a genuinely missing current head),
  requires at least `read_latest` freshness plus complete `commits/1..H` receipt
  verification before destructive GC, and two-host NFSv4.1 validation qualifies only
  that tested coherence profile rather than automatically qualifying SMB, 9p, or FUSE
  mounts.
- **Locality versus persistence (`local_locks` vs.
  `persistent`):** Filesystems such as `tmpfs` and `ramfs` provide coherent local
  locking and satisfy every `fsync`, yet lose all data on reboot.
  Authoritative `wal` stores require both `local_locks=True` and `persistent=True`;
  authoritative `snapshot` stores require `persistent=True` (admitting verified local
  persistent mounts and qualified persistent shared mounts such as tested NFSv4.1, and
  failing closed on unverified or volatile mounts).
  Volatile local mounts (`local_locks=True`, `persistent=False`) serve
  `durability="cache"` stores only.
- **Explicit write-replay and trust boundaries:** Default `write(fn)` is
  single-invocation so callbacks with external side effects or consumed iterators are
  never silently re-run; callers opt into `write_retryable(fn)` only for replay-safe
  callbacks. `f2.0` assumes cooperative processes obeying the protocol under standard OS
  permissions: `validate(deep=True)` and `doctor` detect crash remnants, accidental
  misuse, and bit-level corruption rather than providing cryptographic tamper-proofing
  against a hostile local writer.

## Workload Selection Guide

Use the table below to pick the right engine, durability mode, or non-`fsqlite`
alternative before creating a store.
Latency figures are design targets until measured.

| Workload and Environment | Recommended Choice | Why |
| --- | --- | --- |
| Small local config or state (`<= 512 KiB to 1 MiB`, `<= ~1,000` rows) | Single atomic JSON file (not `fsqlite`) | Lower operational surface; diffable and inspectable without SQLite |
| Multi-process local app, RPC server, desktop shell, CLI, or coding agent on local persistent disk | `fsqlite` (`wal`) | Design targets of sub-millisecond reads and ~1 to 5 ms writes, zero `flock`, automatic crash recovery |
| Disposable local cache where `$HOME` may sit on NFS or 9p (cloud-agent sandbox) | `fsqlite` (`wal`, `durability="cache"`) | Read-only mount detection relocates live WAL onto verified `0700` local disk (including `tmpfs`/`ramfs`), fails closed on rejected roots by default, with opt-in `allow_private_fallback=True` (`"process-private-disk"`) or `allow_memory_fallback=True` (`"process-memory"`) |
| Durable store on a qualified shared mount (initially NFSv4.1) with low-to-moderate write frequency, or immutable versioned artifacts | `fsqlite` (`snapshot`) | Local private SQLite staging with base checksum verification plus irrevocable `link(2)` CAS commits; 100% read-only reads (zero leases), unified ordered quiescent GC (`--apply --quiescent`), zero `-shm`, zero `flock`, zero shared-mount SQLite locks |
| Bursty concurrent writers sharing a qualified shared mount | `fsqlite` (`snapshot` with `inbox/`) | Writers append small safe-integer binary64 JSON batch envelopes and coalesce snapshots to amortize $O(S)$ database-copy cost |
| Structured metadata paired with payloads `>= 4 to 16 KiB` (documents, diffs, transcripts, media, HTTP responses) | `fsqlite` (`wal` or `snapshot`) with `blobs` | Keeps SQLite compact and fast while storing bodies in separated `blobs/cas/` or `blobs/cache/` trees under persisted authority metadata |
| Read-only inspection by tools, backups, or guests on a `wal` directory | `read_only_guest()` (when SQLite coordination is permitted) or owner-produced `seal()` | Never uses `immutable=1` or raw file copies on live WAL; fails closed with `GuestReadRequiresExportError` when read-only export is required |
| High-throughput multi-host OLTP or multi-tenant server state | PostgreSQL or dedicated service (not `fsqlite`) | Requires server-coordinated locking and network replication beyond shared-filesystem physics |
| Live database inside Dropbox, iCloud Drive, OneDrive, or Google Drive | Unsupported; keep live store local and export via `seal()` | Consumer sync clients break atomic rename and link semantics and create conflicted file forks |

### Choosing a Hybrid Blob Authority Model

When your store uses `blobs` for payloads `>= 4 to 16 KiB`, choose the authority model
by asking which store owns ground truth:

- **Files on disk are already authoritative** (for example, workspace source files,
  Markdown notes, or downloaded artifacts edited directly on disk): use **Model 1
  (`ProjectionManifest`)** so SQLite stays a disposable, rebuildable index verified with
  pre/post `stat` stability checks, lossless 5-field
  `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage (`dev`/`ino` as 8-byte
  big-endian unsigned `BLOB`s and exact 64-bit / Node `BigInt` values for sizes and
  timestamps), and a verified pre-read source-filesystem-clock lower bound for `racy`
  re-hashing (excluding arbitrary neighbor `mtime`s).
- **An upstream API or remote store is authoritative** (for example, cached GitHub
  responses, synced package metadata, or rendered previews): use **Model 2
  (`CacheBlobs`)** under `blobs/cache/` so both SQLite and disk blobs evict and rebuild
  together.
- **Local application mutations are authoritative** (for example, local history,
  captured transcripts, or versioned attachments created by the app): use **Model 3
  (`CasBlobs`)** under `blobs/cas/` strictly with `durability="authoritative"`
  (`durability="cache"` + `blobs_mode="cas"` is disallowed in `f2.0`), persisted
  `blobs_mode`, transactional `fsqlite_blob_refs`, dual-path durability barriers with
  the `blobs/.tmp-<uuid>` same-filesystem staging exception, protected-DB verification
  before marking, and unified ordered quiescent GC (Python keyword-only
  `gc(dry_run=False, quiescent=True)` and named options in TypeScript and Rust /
  `--apply --quiescent`; online `wal` `CasBlobs` GC deferred out of `f2.0`) so dangling
  references and silent data loss cannot occur.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
