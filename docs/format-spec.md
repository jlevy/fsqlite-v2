# Normative f2.0 Store Format and Concurrency Specification

**Format Version:** `f2.0`

**Status:** Normative

This specification defines the on-disk directory layout, JSON schemas, durability
barriers, state recognition rules, concurrency protocols, and conformance requirements
for `fsqlite` stores.
Independent implementations in Python, TypeScript, and Rust MUST satisfy every normative
requirement in this document and pass identical black-box conformance tests against the
same store directories.

For architectural rationale, component diagrams, and scaling guidance, see
[System Architecture](architecture.md).

## Conventions and Identifiers

### Requirement Levels

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`,
`SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be
interpreted as described in RFC 2119.

### Core Identifiers and Data Types

- **Format version (`format`):** The ASCII string `"f2.0"`. Implementations MUST reject
  any unknown format string as `unsupported` and MUST NOT silently upgrade or downgrade
  on-disk formats during normal `open()`.
- **SQLite application ID (`app_id`):** The 32-bit signed big-endian integer
  `0x4653514C` (decimal `1179865420`, ASCII `"FSQL"`). Every SQLite database file
  managed by `fsqlite` MUST set `PRAGMA application_id = 1179865420;` at creation and
  verify it on open and validation.
  `PRAGMA application_id` belongs exclusively to `fsqlite`.
- **Caller schema version (`user_version`):** SQLite’s `PRAGMA user_version` signed
  32-bit integer belongs exclusively to the caller’s application schema.
  Normal `open()` MUST NOT mutate `user_version`. When a caller opens a store with an
  `expected_schema_version` ceiling and on-disk
  `user_version > expected_schema_version`, `open()` MUST fail closed with
  `NewerSchemaError`.
- **Store identifier (`store_id`):** A lowercase canonical RFC 4122 UUIDv4 string
  matching `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`.
  Generated once at store initialization and immutable for the lifetime of the store.
- **Generation numbers:** Strictly positive monotonic integers formatted in filenames as
  zero-padded 12-digit ASCII decimal strings matching `^[0-9]{12}$` (range
  `000000000001` through `999999999999`, i.e., `1` to `999_999_999_999`). Generation
  `000000000000` is reserved and MUST NOT be published as a committed generation.
  Because `999_999_999_999 < 2^53 - 1` (IEEE-754 `Number.MAX_SAFE_INTEGER`), all
  generation arithmetic is exact across Python `int`, JavaScript/TypeScript `number`,
  and Rust `u64`/`i64`.
- **Timestamps:** RFC 3339 UTC strings with trailing `Z` (for example,
  `"2026-12-15T23:00:00.000Z"`).
- **SHA-256 digests:** Lowercase 64-character hexadecimal ASCII strings matching
  `^[0-9a-f]{64}$`.
- **Path containment:** Any filename referenced inside JSON metadata (such as `snapshot`
  in a commit manifest) MUST be a single path segment containing no `/`, `\`, NUL byte,
  or `..` traversal component.
  Security-sensitive file opens MUST refuse symlinks (`O_NOFOLLOW` or `lstat()`
  verification).
- **Modes and permissions:** Store directories, subdirectories, lock directories, and
  private temporary directories MUST be created with mode `0700` (owner
  read/write/execute only).
  Store files, staging files, manifests, leases, and blobs MUST be created with mode
  `0600` (owner read/write only).

## Store Directory Layout and Descriptor Schema

### Directory Layouts

An `fsqlite` store is a caller-provided directory rooted at `<store_dir>` and identified
by `<store_dir>/fsqlite.json`.

#### `wal` Engine Layout

```text
<store_dir>/
  fsqlite.json                       # Store descriptor (required, <= 64 KiB)
  data.sqlite                        # Primary SQLite WAL database
  data.sqlite-wal                    # SQLite-managed WAL sidecar (transient)
  data.sqlite-shm                    # SQLite-managed SHM index (transient)
  locks/                             # Optional coarse DirLock directory
    <name>.lock/
      owner.json
  blobs/                             # Optional hybrid blob companion
    <h[0:2]>/<sha256 | key>
    .tmp-<uuid>
    .trash/
```

#### `snapshot` Engine Layout

```text
<store_dir>/
  fsqlite.json                       # Store descriptor (required, <= 64 KiB)
  commits/                           # Immutable CAS commit manifests
    <12-digit>.json                  # Committed manifest (<= 16 KiB)
    .tmp-<uuid>.json                 # Staging manifest before link(2)
  snapshots/                         # Immutable published SQLite files
    <12-digit>-<uuid>.sqlite         # Committed snapshot file
    .tmp-<uuid>.sqlite               # Staging file during write tx
  leases/                            # Lock-free reader pins
    <uuid>.json                      # Active reader lease (<= 16 KiB)
  inbox/                             # Optional append-only event queue
    <ulid>-<rand>.json               # Appended immutable envelope
    .tmp-<uuid>.json                 # Staging envelope before rename(2)
  locks/                             # Optional coarse DirLock (GC/admin only)
    <name>.lock/
      owner.json
  blobs/                             # Optional hybrid blob companion
    <h[0:2]>/<sha256 | key>
    .tmp-<uuid>
    .trash/
```

### `fsqlite.json` Schema

`<store_dir>/fsqlite.json` MUST be a UTF-8 JSON object containing the following required
fields:

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `format` | `string` | MUST equal `"f2.0"`. Any other string classifies the store as `unsupported`. |
| `store_id` | `string` | MUST be a canonical lowercase UUIDv4 string. |
| `engine` | `string` | MUST be `"wal"` or `"snapshot"`. |
| `durability` | `string` | MUST be `"authoritative"` or `"cache"`. |
| `app_id` | `integer` | MUST equal `1179865420` (`0x4653514C`). |
| `created_at` | `string` | MUST be a valid RFC 3339 UTC timestamp ending in `Z`. |

Example `fsqlite.json`:

```json
{
  "format": "f2.0",
  "store_id": "550e8400-e29b-41d4-a716-446655440000",
  "engine": "wal",
  "durability": "authoritative",
  "app_id": 1179865420,
  "created_at": "2026-12-15T23:00:00.000Z"
}
```

### Strict Parsing and Error Classification Rules

When reading `<store_dir>/fsqlite.json`, implementations MUST enforce all of the
following rules:

1. **Symlink rejection:** Open with `O_NOFOLLOW` (or verify `lstat()` is a regular file
   prior to read). A symlink, directory, FIFO, or device at `fsqlite.json` MUST classify
   as `invalid`.
2. **Bounded read (`<= 64 KiB`):** Implementations MUST NOT read unbounded bytes.
   Read at most `65537` bytes (or check `fstat().st_size <= 65536`); any file larger
   than `65536` bytes MUST classify as `invalid`.
3. **OS I/O error propagation:** Permission and hardware errors (`EACCES`, `EPERM`,
   `EIO`, `EMFILE`, `ENFILE`, `ENOTDIR` when inspecting a file parent) MUST propagate as
   operational I/O errors (`exit 1`) and MUST NOT be downgraded to `not-a-store` or
   `invalid`.
4. **JSON and field validation order:**
   - Invalid UTF-8, malformed JSON syntax, or a non-object JSON root MUST classify as
     `invalid`.
   - If the JSON root is an object containing a string `format` field whose value is NOT
     `"f2.0"`, the store MUST classify as `unsupported` (even if other fields differ in
     a future format version).
   - If `format` is missing or non-string, or if `format == "f2.0"` and any required
     field (`store_id`, `engine`, `durability`, `app_id`, `created_at`) is missing,
     wrong type, or fails its value constraint, the store MUST classify as `invalid`.
   - Implementations SHOULD ignore unknown additional keys only when explicitly
     permitted by minor extensions; for `f2.0`, strict parsers MUST validate all
     required fields and MUST reject malformed types.

### Atomic Create-Only Publication of `fsqlite.json`

Store initialization MUST publish `fsqlite.json` using create-only link semantics so two
concurrent initializers can never overwrite each other’s `store_id`:

1. Write the serialized JSON to `<store_dir>/fsqlite.json.tmp.<uuid>` with mode `0600`.
2. Execute the file durability barrier on the open file descriptor and close it.
3. Call POSIX `link("<store_dir>/fsqlite.json.tmp.<uuid>", "<store_dir>/fsqlite.json")`.
   Implementations MUST NOT use `rename()` for initial `fsqlite.json` publication.
4. Regardless of success or `EEXIST`, unlink `<store_dir>/fsqlite.json.tmp.<uuid>`.
5. On `link()` success, execute the directory durability barrier on `<store_dir>`. On
   `EEXIST`, fail initialization cleanly with `StoreAlreadyExistsError` (or re-open if
   called in idempotent `open_or_create` mode).

For `snapshot` store initialization, the initial snapshot
`snapshots/000000000001-<uuid>.sqlite` and commit manifest `commits/000000000001.json`
MUST be durably published BEFORE linking `fsqlite.json`. For `wal` store initialization,
`data.sqlite` (with `application_id` and `fsqlite_revision` initialized) MUST be durably
created BEFORE linking `fsqlite.json`.

## Store Recognition State Machine and CLI Exit Codes

Every conforming implementation MUST classify any target path `<dir>` into one of six
recognition states or raise an operational/I/O error, following this exact evaluation
sequence:

1. **OS access and path check:** `lstat(<dir>)`:
   - `ENOENT` -> `not-a-store`.
   - `EACCES`, `EPERM`, `EIO`, or other OS error -> operational/I/O error (`exit 1`).
   - Non-directory (regular file, FIFO, or symlink whose target is not a directory) ->
     `not-a-store`.
2. **Descriptor lookup:** Inspect `<dir>/fsqlite.json`:
   - `EACCES`, `EPERM`, `EIO` -> operational/I/O error (`exit 1`).
   - `ENOENT`: scan `<dir>` for store initialization artifacts (`fsqlite.json.tmp.*`,
     `locks/init.lock`, or partial `data.sqlite.tmp.*` / `commits/.tmp-*.json`):
     - If any initialization artifact is present -> `in-flight`.
     - Otherwise -> `not-a-store`.
   - Present: apply the strict `fsqlite.json` parser above -> may terminate immediately
     as `unsupported` or `invalid`.
3. **Engine baseline verification (valid `f2.0` descriptor):**
   - For `engine == "wal"`:
     - If `data.sqlite` is missing: if `locks/init.lock/` or `data.sqlite.tmp.*` exists
       -> `in-flight`; otherwise -> `corrupt`.
     - Verify `data.sqlite` is a regular non-symlink SQLite database,
       `PRAGMA application_id == 1179865420`, `PRAGMA quick_check` returns `"ok"`,
       `PRAGMA foreign_key_check` returns zero rows, and `fsqlite_revision` contains row
       `id = 1`. Any mismatch or SQLite corruption error (`SQLITE_CORRUPT`,
       `SQLITE_NOTADB`) -> `corrupt`.
   - For `engine == "snapshot"`:
     - If `commits/` or `snapshots/` is missing: if `locks/init.lock/` exists ->
       `in-flight`; otherwise -> `corrupt`.
     - Resolve head generation `H` via `max(commits/)` and iterative `H + 1` probing.
     - If zero committed `<12-digit>.json` manifests exist: if `commits/.tmp-*.json`,
       `snapshots/.tmp-*.sqlite`, or `locks/init.lock/` exists -> `in-flight`; otherwise
       -> `corrupt`.
     - Parse `commits/<H>.json` strictly (`<= 16 KiB`), verify `version == H`,
       `store_id == descriptor.store_id`, `snapshot` filename validity, existence of
       `snapshots/<snapshot>`, exact byte length `== bytes`, exact SHA-256 `== sha256`,
       `PRAGMA application_id == 1179865420`, `PRAGMA quick_check == "ok"`, and
       `PRAGMA foreign_key_check` empty.
       Any violation -> `corrupt`.
     - Note: Concurrent `.tmp-*` staging files for future generation `H+1` alongside a
       valid head `H` are normal live activity and MUST classify as `healthy`, NOT
       `in-flight`.
4. If all checks pass -> `healthy`.

### Normative State and Exit-Code Table

| Recognition State / Outcome | CLI Exit Code | Meaning |
| --- | --- | --- |
| `healthy` | `0` | Valid `f2.0` store passing descriptor and engine integrity invariants |
| Operational / I/O error | `1` | OS permission or hardware failure (`EACCES`, `EPERM`, `EIO`), non-local mount refusal, lock timeout, `SQLITE_BUSY` exhaustion, `NewerSchemaError`, or invalid CLI arguments |
| `in-flight` | `2` | Store initialization or top-level descriptor creation is incomplete (`fsqlite.json.tmp.*` or pre-first-commit staging artifacts present) |
| `corrupt` | `3` | Valid `f2.0` descriptor, but required database/manifest/checksum/SQLite integrity checks fail |
| `not-a-store` | `4` | Directory does not exist or contains no `fsqlite.json` and no initialization markers |
| `invalid` | `4` | `fsqlite.json` exists but is a symlink, exceeds `64 KiB`, contains malformed JSON, or violates `f2.0` field constraints |
| `unsupported` | `4` | `fsqlite.json` is valid JSON with a string `format` other than `"f2.0"` |

```mermaid
stateDiagram-v2
    [*] --> CheckDir: Inspect target path
    CheckDir --> OperationalError: EACCES or EIO (exit 1)
    CheckDir --> NotAStore: ENOENT or non-dir (exit 4)
    CheckDir --> CheckDescriptor: Dir accessible

    CheckDescriptor --> OperationalError: EACCES or EIO (exit 1)
    CheckDescriptor --> InFlight: No fsqlite.json with init markers (exit 2)
    CheckDescriptor --> NotAStore: No fsqlite.json and no markers (exit 4)
    CheckDescriptor --> Invalid: Symlink, >64 KiB, bad JSON/schema (exit 4)
    CheckDescriptor --> Unsupported: Valid JSON, format != f2.0 (exit 4)
    CheckDescriptor --> VerifyEngine: Valid f2.0 descriptor

    VerifyEngine --> InFlight: Missing baseline with init markers (exit 2)
    VerifyEngine --> Corrupt: Missing baseline, bad checksum, or SQLite error (exit 3)
    VerifyEngine --> Healthy: All engine checks pass (exit 0)
```

## Durability Barriers Contract

Every durable file publication in `fsqlite` MUST follow this POSIX barrier sequence:

1. Create and write the complete payload into a temporary file in the SAME directory as
   the final destination (guaranteeing same mount/device), mode `0600`.
2. Execute `sync_file(fd)` on the open file descriptor.
3. Close the file descriptor and verify close succeeded (propagating `EIO` or `ENOSPC`).
4. Publish atomically into the target name:
   - **Create-only / CAS publication:** `link(tmp_path, dest_path)` followed by
     `unlink(tmp_path)`.
   - **Atomic replacement:** `rename(tmp_path, dest_path)`.
5. Open the parent directory with `O_RDONLY | O_DIRECTORY`, execute `sync_dir(dir_fd)`,
   and close `dir_fd`.

### Normative Apple / Darwin Durability Requirement

On Apple/Darwin operating systems (macOS, iOS), POSIX `fsync(2)` flushes kernel buffers
to the storage controller’s volatile write cache without issuing a physical disk flush
command; committed files can be lost or zero-filled upon sudden power failure.
Therefore, **bare Python `os.fsync()` (and bare `fsync(2)` in any language) does NOT
satisfy this specification on macOS.**

On Apple/Darwin platforms, both `sync_file(fd)` and `sync_dir(dir_fd)` MUST implement
this exact fallback ladder:

1. Attempt `fcntl(fd, F_FULLFSYNC)` (constant `51` on Darwin).
2. If `F_FULLFSYNC` fails with `ENOTSUP`, `EINVAL`, or `ENOTTY` (as occurs on certain
   virtual, external, or network filesystems), attempt `fcntl(fd, F_BARRIERFSYNC)`
   (constant `85` on Darwin).
3. If `F_BARRIERFSYNC` also fails with `ENOTSUP`, `EINVAL`, or `ENOTTY`, fall back to
   `fsync(fd)`.
4. Any other error (`EIO`, `ENOSPC`, `EBADF`, `EACCES`) MUST be propagated immediately
   and MUST NOT be suppressed.

On Linux and other POSIX platforms, `sync_file(fd)` and `sync_dir(dir_fd)` MUST invoke
`fsync(fd)` (or `fdatasync(fd)` only when file size and metadata are unchanged, though
`fsync(fd)` is REQUIRED for newly created files and directories).

## WAL Engine Contract

### Mandatory Mount-Locality Admission

Before opening SQLite in `engine == "wal"`, implementations MUST run read-only OS mount
detection (`< 1 ms`, zero subprocess forks, zero `flock` probes, zero writes):

- Resolve the store path (or nearest existing ancestor) via `realpath`.
- **Linux:** Parse `/proc/self/mountinfo`, unescape octal mount-point escapes, match
  directory-boundary prefixes, and select the winning mount using
  **`mount.length >= best.mount.length`** (never strict `>`, so later over-mounts shadow
  earlier mounts at the same path).
  Classify the filesystem type after `" - "` as `local`, `non_local`, or `unknown`.
- **macOS:** Call `statfs(2)` on the resolved ancestor; classify as `local` ONLY when
  `(f_flags & MNT_LOCAL) != 0` AND `f_fstypename` is not on the network/FUSE denylist
  (`nfs`, `smbfs`, `afpfs`, `webdav`, `fuse`, `macfuse`, `osxfuse`, `fusefs`,
  `virtiofs`, `9p`, `sshfs`, `cifs`, `autofs`).
- **Admission policy:**
  - `durability == "authoritative"` on `non_local` or `unknown` mount: MUST fail closed
    with `NonLocalMountError` (`exit 1`).
  - `durability == "cache"` on `non_local` or `unknown` mount: MUST auto-relocate to a
    verified local `0700` directory (`$XDG_RUNTIME_DIR/fsqlite-cache/<hash>`, then
    `$TMPDIR`/`/tmp` `fsqlite-cache-<uid>/<hash>` verified non-symlink and
    `st_uid == geteuid()`). If no verified local mount exists anywhere on the host, MUST
    degrade to caller-selected `:memory:` or atomic-replace read-only cache and MUST
    NEVER open live WAL on a non-local mount.

### PRAGMA Profile and Transaction Rules

Every `wal` connection MUST apply these settings immediately upon open, before any
caller SQL executes:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;        -- FULL when durability="authoritative"; NORMAL when durability="cache"
PRAGMA fullfsync = ON;            -- Required on Apple/Darwin when durability="authoritative"
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA wal_autocheckpoint = 1000;
```

Implementations MUST enable `SQLITE_DBCONFIG_DEFENSIVE` whenever exposed by the SQLite
binding, and MUST verify `PRAGMA application_id == 1179865420`.

Write transaction rules:

- Implicit language-driver transactions MUST be disabled (`isolation_level = None` in
  Python; explicit SQL transaction statements in TypeScript and Rust).
- Every mutating transaction MUST begin with `BEGIN IMMEDIATE` (NEVER `BEGIN` or
  `BEGIN DEFERRED`).
- On `SQLITE_BUSY` (`5`), `SQLITE_BUSY_SNAPSHOT` (`517`), or `SQLITE_LOCKED` (`6`),
  implementations MUST issue `ROLLBACK` (if a transaction is active) and retry with
  full-jitter exponential backoff (RECOMMENDED defaults: base `10 ms`, cap `250 ms`,
  deadline `10_000 ms`).

### SQLite Version Guard (`>= 3.51.3`)

On open, `wal` implementations MUST inspect `sqlite_version()`:

- If `sqlite_version() >= 3.51.3`: full WAL checkpoint operations (`PASSIVE`, `RESTART`,
  `TRUNCATE`) are permitted.
- If `sqlite_version() < 3.51.3`: implementations MUST surface a warning diagnostic in
  `info` and `doctor`, MUST NOT run unguarded `TRUNCATE` or `RESTART` checkpoints on
  shared connections, and MUST restrict maintenance checkpoints to
  coarse-`DirLock`-guarded `PRAGMA wal_checkpoint(PASSIVE)` (or fail closed when
  strict-version mode is enabled by the caller).

### Per-Process Connection Guard

To prevent the Unix POSIX `fcntl` close-drops-lock bug (where closing any file
descriptor on an inode releases every `fcntl` lock held by that process on that inode),
implementations MUST maintain a process-wide registry keyed by `(st_dev, st_ino)` for
open `wal` stores. The registry MUST manage long-lived connections, serialize connection
closure against active handles on the same inode within the process, and MUST NOT
perform ad-hoc `open()`/`close()` operations on `data.sqlite` while a store handle is
active.

### Built-In `fsqlite_revision` Counter Contract

Every `wal` store MUST initialize and maintain the 1-row revision table:

```sql
CREATE TABLE IF NOT EXISTS fsqlite_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0
);
```

- Row `id = 1` MUST be inserted during store initialization with `epoch = <UUIDv4>` and
  `revision = 0`.
- Default write transactions MUST execute
  `UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;` inside the same
  `BEGIN IMMEDIATE ... COMMIT` transaction.
- Write transactions explicitly opting out (`bump_revision=False`) for high-churn
  operational tables MAY skip incrementing `revision`.
- `epoch` MUST rotate to a new UUIDv4 whenever the store undergoes a restore or full
  non-incremental cache rebuild.

### `read_only_guest()`, `compact()`, and `seal(dest)`

- **`read_only_guest()`:** Inspect `data.sqlite-wal` via `lstat()`:
  - If `data.sqlite-wal` does not exist OR has `st_size == 0`: open `data.sqlite`
    directly with SQLite URI `mode=ro&immutable=1` (zero sidecars created, zero locks
    taken).
  - If `data.sqlite-wal` exists AND has `st_size > 0`: MUST NOT open `data.sqlite` with
    `immutable=1` directly (which would silently omit committed WAL frames).
    Instead, materialize a consistent private copy into an owner-only `0700` temporary
    directory (via SQLite online backup or `VACUUM INTO` when a normal read connection
    is permitted, or verified copy of `data.sqlite` and `data.sqlite-wal` validated with
    `PRAGMA quick_check` when the store directory is read-only) and serve read-only
    queries from the private copy, cleaning it up on close.
- **`compact()`:** MUST acquire `locks/maintenance.lock/` (`DirLock`), run
  `PRAGMA wal_checkpoint(TRUNCATE)` (or `PASSIVE` if SQLite `< 3.51.3`), execute
  `VACUUM`, and fail closed on any error without deleting live data.
- **`seal(dest)`:**
  - `dest` MUST NOT already exist (`lstat(dest)` MUST return `ENOENT`, failing closed
    otherwise).
  - `dest` MUST NOT resolve inside `<store_dir>` or equal `<store_dir>` itself.
    Implementations MUST verify this by resolving `<store_dir>` and `dirname(dest)` via
    `realpath`, then walking every ancestor of `dirname(dest)` up to filesystem root and
    asserting that NO ancestor `(st_dev, st_ino)` equals `<store_dir>`'s
    `(st_dev, st_ino)`.
  - Stage via `VACUUM INTO` into `<dest_parent>/.<dest_name>.tmp.<uuid>` (`0600`),
    verify `PRAGMA quick_check == "ok"`, `PRAGMA foreign_key_check` empty, and
    `PRAGMA journal_mode = DELETE`, execute `sync_file(staged_fd)`, publish via
    create-only `link(staged, dest)` and `unlink(staged)`, and execute
    `sync_dir(dest_parent)`.

## Snapshot Engine Contract

### Commit Manifest Schema (`commits/<12-digit>.json`)

Every committed generation `N` is represented by an immutable UTF-8 JSON file at
`<store_dir>/commits/<12-digit-N>.json` (`<= 16384` bytes, mode `0600`, non-symlink):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `version` | `integer` | MUST equal the integer generation parsed from the `<12-digit>.json` filename (`>= 1`, `<= 999999999999`). |
| `snapshot` | `string` | Single-segment filename inside `snapshots/` matching `^[0-9]{12}-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.sqlite$`, whose leading 12-digit prefix MUST equal `version`. MUST NOT contain `/`, `\`, or `..`. |
| `store_id` | `string` | MUST equal `fsqlite.json.store_id`. |
| `schema_version` | `integer` | Snapshot’s `PRAGMA user_version` at commit time (32-bit signed integer). |
| `sha256` | `string` | Lowercase 64-hex SHA-256 digest of the snapshot file bytes. |
| `bytes` | `integer` | Exact byte length of the snapshot file (`> 0`). |
| `created_at` | `string` | RFC 3339 UTC timestamp ending in `Z`. |
| `writer_id` | `string` | Non-empty opaque diagnostic identifier (RECOMMENDED format `<host>:<pid>:<uuid-prefix>`). |

Bounded parser rule: implementations MUST reject any commit manifest larger than `16384`
bytes (`16 KiB`), non-regular/symlink files (`O_NOFOLLOW`), malformed JSON, or schema
mismatches as `corrupt` when at head.

Example `commits/000000000043.json`:

```json
{
  "version": 43,
  "snapshot": "000000000043-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d.sqlite",
  "store_id": "550e8400-e29b-41d4-a716-446655440000",
  "schema_version": 3,
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "bytes": 65536,
  "created_at": "2026-12-15T23:00:00.000Z",
  "writer_id": "worker-01:4821:9b1deb4d"
}
```

### Head Resolution and ABA Safety Invariant

To determine the current committed head generation `H`:

1. List `<store_dir>/commits/` and collect all entries strictly matching
   `^[0-9]{12}\.json$` (ignoring `.tmp-*.json` and any other hidden/temporary names).
2. Let `H` be the numeric maximum of matching filenames (or `None` if empty).
3. **NFS `readdir` cache freshness probe:** While `H` is not `None`, iteratively call
   `stat("<store_dir>/commits/<12-digit-(H+1)>.json")`: whenever `stat` succeeds,
   increment `H = H + 1` and repeat until `ENOENT`. (A direct lookup by exact name
   bypasses stale NFS directory listing caches.)
4. Open and validate `commits/<12-digit-H>.json`.

**ABA safety invariants:**

- Garbage collection MUST NEVER delete the current head commit manifest
  (`commits/<12-digit-H>.json`) or its snapshot file.
- Because readers always choose `max(commits/)` plus forward `H+1` probing, any stale
  manifest `K < H` linked later by a paused zombie writer whose old slot `K` was
  previously GC’d is strictly `< H`, is ignored by all readers, and is swept by the next
  GC cycle.
- Immediately after `link()` succeeds on generation `N+1`, a writer MUST re-check head
  (`resolve_head()`): if the resolved head exceeds `N+1`, the writer has detected a
  zombie ABA resurrection, MUST unlink its stale `commits/<N+1>.json` and
  `snapshots/<N+1>-<uuid>.sqlite`, and MUST retry against the new head.

### Staging and Atomic CAS Commit Sequence

A mutating `snapshot` transaction MUST execute these steps in exact order:

1. Resolve current head `N` and base snapshot path `snapshots/<base_snapshot>`.
2. Generate a fresh attempt UUIDv4 `<attempt_uuid>`. Copy the base snapshot to
   `snapshots/.tmp-<attempt_uuid>.sqlite` (mode `0600`). Implementations SHOULD attempt
   copy-on-write reflink cloning (`clonefile(2)` on macOS APFS, `ioctl(FICLONE)` on
   Linux) and fall back transparently to a regular byte copy if unsupported (`ENOTSUP`,
   `EXDEV`, `EINVAL`, `EOPNOTSUPP`).
3. Open `snapshots/.tmp-<attempt_uuid>.sqlite` exclusively
   (`PRAGMA locking_mode = EXCLUSIVE; PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;`).
   Execute the caller’s SQL transaction.
   Verify `PRAGMA application_id == 1179865420`, `PRAGMA quick_check == "ok"`, and
   `PRAGMA foreign_key_check` empty.
   Read `PRAGMA user_version` as `schema_version`. Close SQLite cleanly (ensuring no
   `-journal` or `-wal` sidecars remain).
4. Execute `sync_file` on `snapshots/.tmp-<attempt_uuid>.sqlite`, compute exact `sha256`
   and `bytes`, rename to `snapshots/<12-digit-(N+1)>-<attempt_uuid>.sqlite`, and
   execute `sync_dir` on `snapshots/`.
5. Write `commits/.tmp-<attempt_uuid>.json` (mode `0600`), execute `sync_file`, and
   close.
6. Execute atomic CAS commit:
   `link("commits/.tmp-<attempt_uuid>.json", "commits/<12-digit-(N+1)>.json")`
   - **On success (`0`):** Execute `sync_dir` on `commits/`, unlink
     `commits/.tmp-<attempt_uuid>.json`, and confirm `resolve_head() == N+1` (handling
     ABA detection above).
     Return committed generation `N+1`.
   - **On `EEXIST`:** Unlink `commits/.tmp-<attempt_uuid>.json` and
     `snapshots/<12-digit-(N+1)>-<attempt_uuid>.sqlite`, wait with bounded jitter,
     re-resolve head, and retry from Step 1 up to the configured attempt/deadline bound.
   - **On any other error or crash:** Clean up `.tmp-*` artifacts on best effort;
     unlinked or orphaned files are invisible to readers and swept by GC after
     `grace_ms`.

### Reader Leases (`leases/<uuid>.json`) and Grace-Period GC

Long-running readers pin a snapshot generation by atomically writing
(`leases/.tmp-<uuid>.json -> sync_file -> rename`)
`<store_dir>/leases/<lease_uuid>.json` (`<= 16384` bytes, mode `0600`):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `version` | `integer` | Committed generation number (`>= 1`) pinned by this reader. |
| `host` | `string` | Reader hostname. |
| `pid` | `integer` | Positive OS process ID of the reader. |
| `created_at` | `string` | RFC 3339 UTC timestamp when lease was created. |
| `heartbeat_at` | `string` | RFC 3339 UTC timestamp refreshed periodically by the reader. |
| `ttl_ms` | `integer` | Positive lease lifetime in milliseconds (`>= 1000`). |

**Protected snapshot set (`list_protected_snapshots()`):** Garbage collection computes
the union of generations that MUST be retained:

1. Current head generation `H` (unconditional).
2. The `retain` most recent committed generations (`max(1, H - retain + 1) .. H`, where
   `retain >= 1`, default `retain = 2`).
3. Every generation `version` referenced by any lease in `leases/*.json` whose
   `heartbeat_at + ttl_ms > now` OR whose file `mtime + ttl_ms > now` (clock-skew
   guard). **Fail-closed rule:** If any non-temp file in `leases/` cannot be read or
   parsed (except `ENOENT` from concurrent lease release), GC MUST fail closed and abort
   deletion rather than risking live reader snapshot removal.
4. Any committed or staged snapshot file whose `mtime > now - grace_ms` (default
   `grace_ms = 60_000`).

**GC deletion order and two-phase safety:**

- GC MUST acquire `locks/gc.lock/` (`DirLock`).
- For each unprotected committed generation `K < H`:
  1. Unlink `commits/<12-digit-K>.json` FIRST and execute `sync_dir` on `commits/`.
     (Never delete a snapshot while its commit manifest still exists.)
  2. Move `snapshots/<12-digit-K>-*.sqlite` into `snapshots/.trash/` (or prefix
     `.gc-<uuid>-`), then unlink from `.trash/` and `sync_dir` on `snapshots/`.
- Unreferenced staging files (`snapshots/.tmp-*`, `commits/.tmp-*`) and expired lease
  files older than `grace_ms` are moved to `.trash/` and unlinked.

### Optional `inbox/` Coalescing Envelope Contract

When used for bursty multi-writer batching, producers write immutable JSON envelopes to
`<store_dir>/inbox/<ulid>-<rand>.json` (`<ulid>` is a 26-char Crockford Base32 ULID;
`<rand>` is 8 lowercase hex chars) via `inbox/.tmp-<uuid>.json -> sync_file -> rename`
and `sync_dir(inbox/)`:

```json
{
  "id": "01JFA3K8P2V7R9M4N6Q8W1X2Y3-a1b2c3d4",
  "created_at": "2026-12-15T23:00:00.000Z",
  "producer": "agent-07:9102",
  "kind": "note.append",
  "payload": {}
}
```

Coalescing contract:

1. Read pending `inbox/*.json` files (ignoring `.tmp-*`) in lexicographical filename
   order.
2. Inside one staged snapshot transaction, ensure table
   `fsqlite_inbox_applied(envelope_id TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`
   exists; skip any envelope whose `id` is already present, apply new envelopes
   deterministically, and insert their `id`s into `fsqlite_inbox_applied`.
3. Commit the staged snapshot using the standard `link()` CAS protocol.
4. ONLY after the CAS commit succeeds, unlink the consumed `inbox/<ulid>-<rand>.json`
   files.

### `seal(dest)` on `snapshot` Stores

`SnapshotStore.seal(dest)` MUST enforce the identical destination non-existence and
`(st_dev, st_ino)` ancestor containment rules as `wal` `seal(dest)` (rejecting any
`dest` that exists, equals `<store_dir>`, or resolves inside `<store_dir>`). It MUST
resolve head generation `H`, verify `sha256` and `bytes` of `snapshots/<snapshot>`,
stage a standalone copy (`0600`) at `<dest_parent>/.<dest_name>.tmp.<uuid>`, verify
`PRAGMA quick_check == "ok"`, `PRAGMA foreign_key_check` empty, and
`PRAGMA journal_mode = DELETE`, execute `sync_file`, publish via create-only
`link(staged, dest)` and `unlink(staged)`, and execute `sync_dir(dest_parent)`.

## Directory Lock Contract

Coarse directory locks live under `<store_dir>/locks/<name>.lock/` where `<name>` MUST
match `^[a-z0-9][a-z0-9._-]{0,63}$`. `DirLock` MUST NOT use `flock(2)`.

### `owner.json` Schema

Immediately after atomic `mkdir("<store_dir>/locks/<name>.lock", 0o700)` succeeds, the
acquirer MUST publish `<store_dir>/locks/<name>.lock/owner.json` (`<= 16384` bytes, mode
`0600`) via atomic temp-file write, `sync_file`, and `rename` inside the lock directory:

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `host` | `string` | Non-empty host identifier (`hostname` / `uname -n`). |
| `boot_id` | `string \| null` | OS boot identifier (`/proc/sys/kernel/random/boot_id` on Linux, `sysctl kern.boottime` on macOS, or `null` if unavailable). |
| `pid` | `integer` | Positive OS process ID of the lock holder. |
| `pid_start` | `integer \| null` | OS process start timestamp/ticks for PID-reuse detection (`/proc/<pid>/stat` field 22 on Linux, `KERN_PROC_PID` `p_starttime` on macOS, or `null` if unavailable). |
| `token` | `string` | Lowercase UUIDv4 unique to this lock acquisition. |
| `created_at` | `string` | RFC 3339 UTC timestamp of initial acquisition. |
| `heartbeat_at` | `string` | RFC 3339 UTC timestamp updated periodically by the holder. |
| `ttl_ms` | `integer` | Positive cross-host stale timeout in milliseconds (RECOMMENDED default `60_000`). |

### Stale Detection, Atomic Reclaim, and Token-Verified Release

When `mkdir` returns `EEXIST`:

1. Read `locks/<name>.lock/owner.json`. If `owner.json` is absent (`ENOENT`), inspect
   the lock directory’s `mtime`: tolerate an initialization grace window (RECOMMENDED
   `2_000 ms`) for a newly created lock whose owner is still writing `owner.json`. If
   the empty lock directory is older than the grace window, treat it as stale.
2. **Same-host dead-PID determination (instant reclaim):** When
   `owner.host == local_host`:
   - If both `owner.boot_id` and `local_boot_id` are non-null and
     `owner.boot_id != local_boot_id` -> stale (host rebooted).
   - Else if `kill(owner.pid, 0)` fails with `ESRCH` -> stale (process dead).
   - Else if both `owner.pid_start` and the OS-observed start time for `owner.pid` are
     non-null and differ -> stale (PID recycled by another process).
3. **Cross-host determination:** When `owner.host != local_host` (or same-host proof is
   inconclusive), treat as stale ONLY when BOTH `now - heartbeat_at > ttl_ms` AND
   `now - stat(owner.json).mtime > ttl_ms`.
4. **Atomic stale reclaim:** To reclaim a stale lock, a contender MUST NOT
   `rm -rf locks/<name>.lock` directly.
   Instead:
   - Re-read `owner.json` to verify `token` still matches the observed stale owner (or
     remains absent past grace).
   - Execute `rename("locks/<name>.lock", "locks/<name>.lock.reclaim-<rand>")`.
   - If `rename` succeeds: recursively remove `locks/<name>.lock.reclaim-<rand>` and
     retry `mkdir`.
   - If `rename` fails with `ENOENT`: another contender already reclaimed it; retry
     `mkdir`.
5. **Token-verified release:** On release, the holder MUST read
   `locks/<name>.lock/owner.json`, verify `owner.token == self.token` (if mismatched or
   missing, abort release without deleting another holder’s lock), atomically
   `rename("locks/<name>.lock", "locks/<name>.lock.release-<token>")`, and recursively
   remove the renamed directory.
6. **Wait polling:** Contenders waiting on an active lock MUST poll with bounded jitter
   (RECOMMENDED `25 ms` to `250 ms`) and check caller deadlines and cancellation signals
   on every sleep cycle.

## Hybrid Blobs Contract

### `CacheBlobs`

- Sharded under `<store_dir>/blobs/<shard>/<key>` where `<shard>` is the first 2
  lowercase hex characters of `sha256(key)` (or caller-provided 2-char hex bucket) and
  `<key>` is a single safe path segment.
- Writes MUST stage to `<store_dir>/blobs/<shard>/<key>.<pid>.<rand>.tmp` (`0600`),
  flush via durability barrier (when `durability == "authoritative"` or caller requests
  durable cache writes), and atomically replace via `rename(tmp, target)`.
- Missing cache files MUST be treated as cache misses rather than store corruption.
  Optional SQLite freshness tables (`etag`, `expires_at`, `size_bytes`,
  `last_accessed_at`) MAY drive LRU or TTL eviction.

### `CasBlobs` (`blobs/<h[0:2]>/<sha256>`)

Content-addressed blobs are immutable regular files stored at
`<store_dir>/blobs/<H[0:2]>/<H>`, where `H` is the lowercase 64-hex SHA-256 of the
blob’s exact bytes.

#### 3-Step Write-Ahead Blob / Pointer-Last Commit Protocol

1. **Stage and hash:** Stream blob bytes to `<store_dir>/blobs/.tmp-<uuid>` (`0600`)
   while computing SHA-256 `H`. Execute `sync_file` on the open temp descriptor and
   close it. Ensure `<store_dir>/blobs/<H[0:2]>` exists (`0700`).
2. **Publish with Mandatory ABA Dedup Guard:** Attempt
   `link("blobs/.tmp-<uuid>", "blobs/<H[0:2]>/<H>")`:
   - **On success (`0`):** Execute `sync_dir` on `blobs/<H[0:2]>`, then unlink
     `blobs/.tmp-<uuid>`. Proceed to Step 3.
   - **On `EEXIST` (deduplication hit):** Do NOT unlink `blobs/.tmp-<uuid>` yet.
     Execute the **ABA Dedup Guard**:
     1. Call
        `utimensat(AT_FDCWD, "blobs/<H[0:2]>/<H>", [UTIME_NOW, UTIME_NOW], AT_SYMLINK_NOFOLLOW)`
        (or explicit current timestamp `[now, now]`) to refresh `mtime` into the active
        GC grace window.
     2. Immediately call `lstat("blobs/<H[0:2]>/<H>")`.
     3. If `lstat` succeeds, confirms a regular file with `st_nlink >= 1`, and confirms
        `st_mtime` lies within the active `grace_ms` window (tolerating coarse
        filesystem timestamp granularity): unlink `blobs/.tmp-<uuid>` and proceed to
        Step 3.
     4. If `utimensat` or `lstat` fails with `ENOENT` (concurrent GC swept the
        unreferenced blob between `EEXIST` and `utimensat`): loop back and retry
        `link("blobs/.tmp-<uuid>", "blobs/<H[0:2]>/<H>")` using the intact temp file.
3. **Pointer-Last SQLite commit:** Execute the `wal` or `snapshot` transaction inserting
   the database row that references `H`. A blob hash MUST NEVER be committed to SQLite
   before Step 2 completes.

#### `CasBlobs` Mark-and-Sweep GC Contract

1. Acquire `locks/gc.lock/` (`DirLock`).
2. Record `sweep_start = now()`.
3. Compute the **complete live mark set**:
   - In `wal` engine: open a read transaction on `data.sqlite` and collect every
     non-null SHA-256 referenced by registered blob columns.
   - In `snapshot` engine: call `list_protected_snapshots()`, open every protected
     snapshot read-only, and take the union of all SHA-256 hashes referenced across ALL
     protected snapshots.
     (If any protected snapshot cannot be read, fail closed and abort GC.)
4. Walk `blobs/<xx>/<sha256>` across all 256 hex shards:
   - Skip `.tmp-*` (unless older than `grace_ms`) and `.trash/`.
   - Any blob `<sha256>` NOT in the live mark set AND with
     `stat().st_mtime < sweep_start - grace_ms` MUST be moved atomically via `rename` to
     `blobs/.trash/<sha256>-<uuid>`, followed by `sync_dir` on the shard directory,
     before final `unlink` from `blobs/.trash/`.

### `ProjectionManifest`

When caller-owned disk files are authoritative and SQLite stores a derived index,
implementations MUST maintain this manifest table:

```sql
CREATE TABLE IF NOT EXISTS source_manifest (
    rel_path TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    indexed_at TEXT NOT NULL
);
```

Incremental sync invariant: walking the source tree skips hashing any file whose
`(size_bytes, mtime_ns)` matches `source_manifest` (unless full-verification mode is
requested), hashes new or modified files, updates derived domain/FTS5 tables and
`source_manifest` atomically within a single `BEGIN IMMEDIATE` (or staged `snapshot`)
transaction, and deletes rows whose `rel_path` no longer exists on disk.

## Conformance Requirements

Every conforming `fsqlite` implementation (Python, TypeScript, and Rust) MUST pass the
complete language-neutral black-box conformance suite (`conformance/`). At minimum, the
suite MUST verify all nine test categories below with identical outputs and exit codes:

| Category | Required Black-Box Verification Vectors |
| --- | --- |
| **1. Store recognition and exit codes** | Empty/missing dir (`not-a-store`, `4`), symlink/`>64 KiB`/malformed/missing-field `fsqlite.json` (`invalid`, `4`), unknown `format` string such as `"f3.0"` (`unsupported`, `4`), corrupt SQLite/wrong `app_id`/bad manifest SHA-256 (`corrupt`, `3`), incomplete init `fsqlite.json.tmp.*` or pre-first-commit staging (`in-flight`, `2`), healthy `wal` and `snapshot` stores (`healthy`, `0`). |
| **2. OS error propagation (`EACCES`)** | Mode-`000` `fsqlite.json` and unreadable store directory MUST return operational error (`exit 1`) and MUST NEVER be misclassified as `not-a-store` or `invalid` (gated on non-root permission-bit verification). |
| **3. Mount-locality classifier** | Linux `/proc/self/mountinfo` fixtures covering exact-path over-mounts (`>=` shadowing), octal-escaped mount paths (`\040`), NFS/9p/FUSE denylists, and unknown fstype fail-closed; macOS `MNT_LOCAL` and fstype denylist fixtures; automatic `durability="cache"` relocation and `durability="authoritative"` non-local refusal. |
| **4. `wal` concurrency and API** | Multi-process concurrent readers and writers hammering `BEGIN IMMEDIATE` and jittered retry with zero lost updates; `NewerSchemaError` fail-closed when `user_version > expected`; `(epoch, revision)` increments and `bump_revision=False`; `read_only_guest()` on both empty and non-empty `-wal`; `compact()` reclaiming bloat; `seal()` failing closed on existing dest, inside-store dest, symlink-into-store dest, and store-root dest. |
| **5. `snapshot` CAS races and `SIGKILL`** | `N` concurrent writer processes racing on `link()` CAS with zero lost transactions; `SIGKILL` fault injection after staging copy, after snapshot rename, after manifest write, and after `link()`; simulated zombie writer linking a GC’d generation `< head` verifying zero regression and self-detection; active reader lease pinning across GC; unreadable lease fail-closed abort. |
| **6. `inbox/` coalescing** | Concurrent producers appending envelopes; crash between CAS commit and inbox unlink verifying idempotent replay via `fsqlite_inbox_applied`. |
| **7. `DirLock` safety** | Multi-process mutual exclusion; instant same-host reclaim after `SIGKILL` (`ESRCH`); recycled-PID detection via `pid_start`; cross-host heartbeat expiry; concurrent double-reclaim race via atomic `rename`; stale-token holder prevented from deleting a newer holder’s lock on release. |
| **8. `CasBlobs` crash and ABA** | Crash before SQLite commit leaving orphan swept only after `grace_ms`; concurrent `EEXIST` dedup race executing `utimensat` and re-`stat` while GC sweeps unreferenced hash; multi-snapshot GC preserving every hash in `list_protected_snapshots()`. |
| **9. Cross-language round-trips** | Matrix of init -> write -> validate -> compact/gc -> seal across Python, TypeScript, and Rust on shared `wal`, `snapshot`, `DirLock`, and `CasBlobs` stores verifying identical SQLite rows, manifests, and CLI `--json` outputs. |

## References

- [System Architecture](architecture.md)
- [Core Principles, Goals, and Guidelines](design-principles.md)
- [Polyglot Engineering Guidelines](polyglot-guidelines.md)
- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
