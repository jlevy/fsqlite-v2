# Normative f2.0 Store Format and Concurrency Specification

**Format Version:** `f2.0`

**Status:** Normative

This specification defines the on-disk directory layout, JSON schemas, durability
barriers, state recognition rules, concurrency protocols, error taxonomy, and
conformance requirements for `fsqlite` stores.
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
  verify it on open, recognition, and validation.
  `PRAGMA application_id` belongs exclusively to `fsqlite`.
- **Reserved SQLite table prefix (`fsqlite_*`):** The `fsqlite_` identifier prefix is
  reserved exclusively for `fsqlite` internal tables, indexes, views, and triggers.
  Callers MUST NOT create, alter, or drop any SQLite object whose name begins with
  `fsqlite_` (case-insensitive).
  Format `f2.0` defines five internal tables:
  - `fsqlite_meta`: store identity and format binding (`store_id`, `format`, `engine`,
    `blobs_mode`), present in every `wal` and `snapshot` database.
  - `fsqlite_revision`: monotonic `(epoch, revision)` change counter in `wal` databases.
  - `fsqlite_blob_refs`: versioned authoritative blob reference registry in stores with
    `blobs_mode == "cas"`.
  - `fsqlite_inbox_applied`: idempotent envelope tracking table in `snapshot` stores
    using `inbox/`.
  - `fsqlite_source_manifest`: source-file indexing manifest for `ProjectionManifest`
    stores (`blobs_mode == "projection"`).
- **Caller schema version (`user_version`) and retained ceiling:** SQLite’s
  `PRAGMA user_version` signed 32-bit integer belongs exclusively to the caller’s
  application schema. Normal `open()` MUST NOT mutate `user_version`. When a caller opens
  a store with a `schema_version` ceiling (`expected_schema_version`), every open store
  handle MUST retain that ceiling for the lifetime of the handle:
  - Implementations MUST verify `PRAGMA user_version <= handle.schema_version` inside
    the same SQLite transaction as every read and every write, BEFORE invoking caller
    callbacks.
  - For `snapshot` stores, implementations MUST verify
    `PRAGMA user_version <= handle.schema_version` on every newly resolved snapshot base
    (including every retry attempt in `write_retryable`) BEFORE invoking caller
    callbacks, AND MUST verify `manifest.schema_version == PRAGMA user_version` (any
    disagreement between commit manifest `schema_version` and the snapshot database’s
    `PRAGMA user_version` classifies the snapshot as `corrupt`).
  - Whenever `PRAGMA user_version > handle.schema_version`, implementations MUST abort
    the active transaction (`ROLLBACK` if in a write transaction) and fail closed with
    `NewerSchemaError` (`exit 1`) without entering caller code.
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
  `"2026-12-15T23:00:00.000Z"`), matching
  `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`.
- **SHA-256 digests:** Lowercase 64-character hexadecimal ASCII strings matching
  `^[0-9a-f]{64}$`.
- **Path containment:** Any filename referenced inside JSON metadata (such as `snapshot`
  or `parent_snapshot` in a commit manifest) MUST be a single path segment containing no
  `/`, `\`, NUL byte, or `..` traversal component.
  Internal file opens (`fsqlite.json`, `data.sqlite`, manifests, snapshots, leases, lock
  owner files, blobs, and inbox envelopes) MUST refuse symlinks (`O_NOFOLLOW` or
  `lstat()` regular-file verification).
- **Modes and permissions:** Store directories, subdirectories, lock directories, and
  private temporary directories MUST be created with mode `0700` (owner
  read/write/execute only).
  Store files, staging files, manifests, leases, lock owner files, and blobs MUST be
  created with mode `0600` (owner read/write only).

### Strict JSON Acceptance Rules

To guarantee identical cross-language recognition and parsing across Python, TypeScript,
and Rust, ALL `f2.0` JSON files (`fsqlite.json`, `commits/<12-digit>.json`,
`leases/<uuid>.json`, `locks/<name>.lock/owner-<token>.json`, and
`inbox/<ulid>-<rand>.json`) MUST satisfy every rule below:

1. **Regular non-symlink bounded read:** Open with `O_NOFOLLOW` (verifying regular file
   via `fstat`). Enforce the per-artifact byte bound BEFORE parsing (`<= 65536` bytes
   for `fsqlite.json`, `<= 16384` bytes for commit manifests, reader leases, and lock
   owner files, and `<= 1048576` bytes for inbox envelopes).
   Read at most `limit + 1` bytes so oversized files are rejected without unbounded
   allocation.
2. **Strict UTF-8 without BOM:** Bytes MUST decode as valid UTF-8 with no UTF-8 byte
   order mark (`0xEF 0xBB 0xBF`) and no lone surrogates or NUL bytes in string values.
3. **Duplicate object key rejection:** Parsers MUST reject JSON objects containing
   duplicate keys wherever detectable (for example, via `object_pairs_hook` in Python, a
   custom `serde` `MapAccess` visitor in Rust, and a pre-parse or streaming JSON token
   scanner in TypeScript).
   A file containing `{"format": "f3.0", "format": "f2.0"}` MUST be rejected rather than
   accepting first-wins or last-wins semantics.
4. **Strict primitive types and exact integer encoding:** No implicit type coercion is
   permitted. Booleans MUST NOT satisfy integer fields; strings MUST NOT satisfy numeric
   or boolean fields. Every integer-typed schema field (`app_id`, `version`,
   `schema_version`, `bytes`, `pid`, `pid_start`, `ttl_ms`) MUST be encoded in the raw
   JSON text as an exact JSON integer token matching `^-?(0|[1-9][0-9]*)$` (no
   fractional `.0`, no `e`/`E` exponent, no string quotes).
   In particular, `app_id` MUST appear as the exact JSON integer `1179865420` (rejecting
   `"1179865420"`, `1179865420.0`, and `1.17986542e9`).
5. **Unknown field rejection in `f2.0`:** For every `f2.0` root object (`fsqlite.json`
   when `format == "f2.0"`, commit manifests, reader leases, lock owner files, and
   top-level inbox envelopes), any unrecognized key MUST be rejected so cross-language
   parsers never diverge on unexpected fields.
   (The `payload` value inside an inbox envelope is caller-defined JSON and is exempt
   from schema key restrictions.)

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
  locks/                             # Advisory DirLock directory
    init.lock/                       # Transient initialization intent lock
      owner-<token>.json
    <name>.lock/                     # Maintenance / GC advisory lock
      owner-<token>.json
    .tmp-<token>/                    # Atomic staging directory before rename(2)
  blobs/                             # Optional hybrid blob companion
    cas/<h[0:2]>/<sha256>            # Authoritative content-addressed blobs
    cache/<shard>/<key>              # Evictable cache blobs
    .tmp-<uuid>                      # Unified staging file before link/rename
    .trash/                          # Two-phase deletion staging directory
```

#### `snapshot` Engine Layout

```text
<store_dir>/
  fsqlite.json                       # Store descriptor (required, <= 64 KiB)
  commits/                           # Immutable gap-free CAS commit manifests
    <12-digit>.json                  # Committed manifest / receipt (<= 16 KiB)
    .tmp-<attempt_id>.json           # Staging manifest before link(2)
  snapshots/                         # Immutable published SQLite files
    <12-digit>-<attempt_id>.sqlite   # Committed snapshot file
    .tmp-<attempt_id>.sqlite         # Staging file on destination mount
    .trash/                          # Two-phase deletion staging directory
  leases/                            # Lock-free reader pins
    <uuid>.json                      # Active reader lease (<= 16 KiB)
  inbox/                             # Optional append-only event queue
    <ulid>-<rand>.json               # Appended immutable envelope (<= 1 MiB)
    .tmp-<uuid>.json                 # Staging envelope before rename(2)
    .quarantine/                     # Optional quarantine for malformed envelopes
  locks/                             # Advisory DirLock directory (init/GC/admin)
    init.lock/
      owner-<token>.json
    <name>.lock/
      owner-<token>.json
    .tmp-<token>/
  blobs/                             # Optional hybrid blob companion
    cas/<h[0:2]>/<sha256>            # Authoritative content-addressed blobs
    cache/<shard>/<key>              # Evictable cache blobs
    .tmp-<uuid>                      # Unified staging file before link/rename
    .trash/                          # Two-phase deletion staging directory
```

### `fsqlite.json` Schema

`<store_dir>/fsqlite.json` MUST be a UTF-8 JSON object conforming to the Strict JSON
Acceptance Rules above and containing exactly the following required fields (no unknown
keys):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `format` | `string` | MUST equal `"f2.0"`. Any other string classifies the store as `unsupported`. |
| `store_id` | `string` | MUST be a canonical lowercase UUIDv4 string. |
| `engine` | `string` | MUST be `"wal"` or `"snapshot"`. |
| `durability` | `string` | MUST be `"authoritative"` or `"cache"`. |
| `blobs_mode` | `string` | MUST be `"none"`, `"cache"`, `"cas"`, or `"projection"`. |
| `app_id` | `integer` | MUST be the exact JSON integer `1179865420` (`0x4653514C`). |
| `created_at` | `string` | MUST be a valid RFC 3339 UTC timestamp ending in `Z`. |

Example `fsqlite.json`:

```json
{
  "format": "f2.0",
  "store_id": "550e8400-e29b-41d4-a716-446655440000",
  "engine": "wal",
  "durability": "authoritative",
  "blobs_mode": "cas",
  "app_id": 1179865420,
  "created_at": "2026-12-15T23:00:00.000Z"
}
```

### Descriptor Parsing and Error Classification Order

When reading `<store_dir>/fsqlite.json`, implementations MUST enforce this exact order:

1. **OS I/O error propagation:** Permission and hardware errors (`EACCES`, `EPERM`,
   `EIO`, `EMFILE`, `ENFILE`, `ENOTDIR` when inspecting a file parent) MUST propagate as
   `IoError` (`exit 1`) and MUST NOT be downgraded to `not-a-store` or `invalid`.
2. **Symlink and size checks:** Open with `O_NOFOLLOW` and verify via `fstat()` that the
   entry is a regular file with `st_size <= 65536`. A symlink, directory, FIFO, device,
   or file larger than `65536` bytes MUST classify as `invalid`.
3. **JSON syntax and duplicate-key checks:** Invalid UTF-8, UTF-8 BOM, malformed JSON
   syntax, duplicate object keys, or a non-object JSON root MUST classify as `invalid`.
4. **Format dispatch:**
   - If the JSON root object contains a string `format` field whose value is NOT
     `"f2.0"`, the store MUST classify immediately as `unsupported` (even if other
     fields differ or unknown keys exist in a future format version).
   - If `format` is missing or non-string -> `invalid`.
   - If `format == "f2.0"` and any required field (`store_id`, `engine`, `durability`,
     `blobs_mode`, `app_id`, `created_at`) is missing, has a non-conforming primitive or
     numeric token encoding, violates its value constraint, OR any unknown top-level key
     is present -> `invalid`.

### Store Identity Binding (`fsqlite_meta`)

Every SQLite database created or managed by `fsqlite` (both `wal` `data.sqlite` and
every `snapshot` `.sqlite` file) MUST contain the reserved `fsqlite_meta` table:

```sql
CREATE TABLE IF NOT EXISTS fsqlite_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

At initialization, `fsqlite` MUST insert and commit these four immutable binding rows:

- `('format', 'f2.0')`
- `('store_id', '<store_id>')`
- `('engine', 'wal' | 'snapshot')`
- `('blobs_mode', 'none' | 'cache' | 'cas' | 'projection')`

Every `open()`, structural `recognize()`, and deep `validate()` MUST verify that
`fsqlite_meta` exists and that its `format`, `store_id`, `engine`, and `blobs_mode` rows
match `fsqlite.json` exactly.
Any mismatch or missing row classifies the store as `corrupt` (`exit 3`).

### Initialization Ownership and Create-Only Publication

Store initialization MUST establish exclusive durable ownership BEFORE creating or
modifying any shared payload path (`data.sqlite`, `commits/`, `snapshots/`, `leases/`,
`inbox/`, `blobs/`, `fsqlite.json`):

1. **Pre-check existing store:** If `<store_dir>/fsqlite.json` already exists:
   - Non-idempotent `init()` MUST fail closed with `StoreAlreadyExistsError` (`exit 1`)
     without modifying any file.
   - Idempotent `open_or_create()` MUST validate `fsqlite.json`: if `engine`,
     `durability`, `blobs_mode`, and `app_id` match the requested options, open the
     existing store; if any requested option conflicts with the existing descriptor,
     fail closed with `IncompatibleStoreOptionsError` (`exit 1`).
2. **Acquire durable create-only `locks/init.lock/` and execute mandatory post-lock
   re-check:** Ensure `<store_dir>` (`0700`) and `<store_dir>/locks/` (`0700`) exist
   (syncing parents on creation).
   Acquire `locks/init.lock/` using the atomic `DirLock` publication protocol (defined
   under Directory Lock Contract below), recording an `intent` object inside
   `locks/init.lock/owner-<token>.json`:
   ```json
   {
     "store_id": "<uuidv4>",
     "format": "f2.0",
     "engine": "wal",
     "durability": "authoritative",
     "blobs_mode": "cas",
     "app_id": 1179865420
   }
   ```
   Execute `sync_file` on `owner-<token>.json`, `sync_dir` on the staging directory,
   atomic `rename` to `locks/init.lock/`, and `sync_dir` on `locks/` BEFORE creating any
   shared payload name.
   **IMMEDIATELY after acquiring `locks/init.lock/`** (before creating any engine
   directory, blob directory, or payload file):
   - **Re-check `<store_dir>/fsqlite.json`:** If `fsqlite.json` now exists (because a
     racing winner completed initialization and released `locks/init.lock/` between Step
     1 and Step 2), release `locks/init.lock/` cleanly (compare-and-delete plus
     `sync_dir(locks/)`) without creating or modifying any files, then apply Step 1
     (`StoreAlreadyExistsError` for strict `init()`; open existing store on matching
     options or raise `IncompatibleStoreOptionsError` on conflicting options for
     `open_or_create()`).
   - **Inspect surviving baseline artifacts:** Check `<store_dir>` for pre-existing
     baseline artifacts (`data.sqlite`, `commits/`, `snapshots/`,
     `commits/000000000001.json`) left by an interrupted prior initializer:
     - If artifacts of a **conflicting engine** exist (for example, `data.sqlite` when
       initializing `snapshot`, or `commits/`/`snapshots/` when initializing `wal`),
       release `locks/init.lock/` cleanly and fail closed (`StoreAlreadyExistsError` for
       strict `init()`; `IncompatibleStoreOptionsError` for `open_or_create()`) without
       creating or mutating any files.
     - If a same-engine baseline already exists without `fsqlite.json`: for strict
       `init()`, release `locks/init.lock/` cleanly and fail closed with
       `StoreAlreadyExistsError`. For idempotent `open_or_create()`, validate the
       surviving baseline’s SQLite header and `fsqlite_meta` (`format == "f2.0"`,
       matching `engine`, `blobs_mode`, and `app_id`, plus for `snapshot` a valid
       `commits/000000000001.json` whose `store_id` equals its snapshot’s
       `fsqlite_meta.store_id`); if compatible, adopt the surviving baseline’s
       `fsqlite_meta.store_id` so Step 5’s `fsqlite.json.store_id` matches it exactly
       and proceed to complete any missing directories and Step 5; otherwise release
       `locks/init.lock/` cleanly and fail closed (`IncompatibleStoreOptionsError` on
       option conflict, or `corrupt`/`IoError` on an invalid or unreadable baseline).
3. **Contention, compatible resume, and conflicting-option refusal:** If
   `locks/init.lock/` already exists:
   - If held by a live initializer, wait up to the caller’s deadline (`LockTimeoutError`
     if exceeded), then re-check `fsqlite.json` per Step 1.
   - If `locks/init.lock/` is confirmed stale and `fsqlite.json` is still absent: read
     the stale owner’s `intent` object.
     - **Compatible resume:** Permitted ONLY when `fsqlite.json` is absent AND the
       caller invoked idempotent `open_or_create()` with options (`engine`,
       `durability`, `blobs_mode`, `app_id`) matching the recorded `intent` (and
       matching any already-created baseline’s `fsqlite_meta`). Reclaim `init.lock`,
       re-run Step 2’s mandatory post-lock re-check, adopt any surviving baseline’s
       `fsqlite_meta.store_id` (or the recorded `intent.store_id` if no baseline exists
       yet), complete missing baseline steps, and publish `fsqlite.json` last.
     - **Conflicting-option refusal:** If requested options conflict with the recorded
       `intent` or an existing baseline’s `fsqlite_meta`, fail closed with
       `IncompatibleStoreOptionsError` (or `StoreAlreadyExistsError` for strict
       `init()`), NEVER overwriting or mutating existing baseline files.
4. **Pre-create blob directories and publish engine baseline via create-only `link()`:**
   - **Pre-create `blobs/` directories (`blobs_mode` in `{"cas", "cache"}`):** Whenever
     `blobs_mode` is `"cas"` or `"cache"`, pre-create (`0700`) and durably sync parent
     directories for `<store_dir>/blobs/` (`sync_dir(<store_dir>)`),
     `<store_dir>/blobs/.trash/` (`sync_dir(blobs/)`), and `<store_dir>/blobs/cas/`
     (when `blobs_mode == "cas"`) or `<store_dir>/blobs/cache/` (when
     `blobs_mode == "cache"`) (`sync_dir(blobs/)`) before publishing `fsqlite.json`.
   - **For `wal` stores:** Initialize a temporary database at
     `<store_dir>/data.sqlite.tmp.<uuid>` (`0600`) with
     `PRAGMA application_id = 1179865420;`, `fsqlite_meta` (carrying the adopted or
     freshly generated `store_id`), `fsqlite_revision`
     (`id = 1, epoch = <uuidv4>, revision = 0`), and `fsqlite_blob_refs` (when
     `blobs_mode == "cas"`). Close SQLite cleanly (no orphan sidecars), execute
     `sync_file`, and publish via **create-only
     `link("<store_dir>/data.sqlite.tmp.<uuid>", "<store_dir>/data.sqlite")`** followed
     by `unlink` of the temp file and `sync_dir(<store_dir>)`. Implementations MUST NOT
     use `rename()` to publish `data.sqlite` so a racing loser can NEVER overwrite a
     winner’s live database.
     - **On `EEXIST`:** Unlink `<store_dir>/data.sqlite.tmp.<uuid>` without touching the
       existing `data.sqlite`. Re-check `fsqlite.json` (if present, release
       `locks/init.lock/` cleanly and apply Step 1). Otherwise inspect existing
       `data.sqlite`’s header and `fsqlite_meta`: on compatible `open_or_create()`
       resume (`format == "f2.0"`, matching `engine == "wal"`, `blobs_mode`, and
       `app_id`), adopt `data.sqlite`’s `fsqlite_meta.store_id` for Step 5 so
       `fsqlite.json.store_id` matches it exactly; otherwise (strict `init()`,
       conflicting options, or invalid/unreadable baseline), release `locks/init.lock/`
       cleanly and fail closed (`StoreAlreadyExistsError`,
       `IncompatibleStoreOptionsError`, or `corrupt`/`IoError`).
   - **For `snapshot` stores:** Create `commits/`, `snapshots/`, and `leases/` (`0700`)
     with `sync_dir(<store_dir>)`. Build the initial generation-1 database locally (with
     `PRAGMA application_id = 1179865420;`, `fsqlite_meta` carrying the adopted or
     freshly generated `store_id`, and `fsqlite_blob_refs` when `blobs_mode == "cas"`),
     transfer and `sync_file` to `snapshots/000000000001-<attempt_id>.sqlite` +
     `sync_dir(snapshots/)`, write and `sync_file` `commits/.tmp-<attempt_id>.json`
     (`parent_snapshot: null`), and publish via create-only
     `link("commits/.tmp-<attempt_id>.json", "commits/000000000001.json")`. On `link()`
     success, execute `sync_dir(commits/)` and unlink `commits/.tmp-<attempt_id>.json`.
     - **On `EEXIST` for `commits/000000000001.json`:** Unlink ONLY this attempt’s own
       `commits/.tmp-<attempt_id>.json` and `snapshots/000000000001-<attempt_id>.sqlite`
       (NEVER touching the existing `commits/000000000001.json` or its referenced
       snapshot). Re-check `fsqlite.json` (if present, release `locks/init.lock/` cleanly
       and apply Step 1). Otherwise strictly parse the existing
       `commits/000000000001.json` and inspect its referenced snapshot’s header and
       `fsqlite_meta`: on compatible `open_or_create()` resume (`format == "f2.0"`,
       matching `engine == "snapshot"`, `blobs_mode`, `app_id`, and
       `manifest.store_id == fsqlite_meta.store_id`), adopt that surviving baseline’s
       `fsqlite_meta.store_id` for Step 5; otherwise (strict `init()`, conflicting
       options, or invalid/unreadable baseline), release `locks/init.lock/` cleanly and
       fail closed (`StoreAlreadyExistsError`, `IncompatibleStoreOptionsError`, or
       `corrupt`/`IoError`).
5. **Publish `fsqlite.json` strictly LAST:** Write serialized `fsqlite.json` (whose
   `store_id` MUST equal the published or adopted baseline’s `fsqlite_meta.store_id`) to
   `<store_dir>/fsqlite.json.tmp.<uuid>` (`0600`), execute `sync_file` and close, call
   create-only `link("<store_dir>/fsqlite.json.tmp.<uuid>", "<store_dir>/fsqlite.json")`
   (NEVER `rename()`), and unlink the temp file regardless of outcome:
   - **On `link()` success:** Execute `sync_dir(<store_dir>)`, then release
     `locks/init.lock/` cleanly.
   - **On `EEXIST`:** Release `locks/init.lock/` cleanly without modifying the existing
     `fsqlite.json`, then apply Step 1 (`StoreAlreadyExistsError` for strict `init()`;
     open existing store on matching options or raise `IncompatibleStoreOptionsError` on
     conflicting options for `open_or_create()`).
   - **On any other error:** Release `locks/init.lock/` cleanly (if still held by this
     token) and propagate the error without deleting any published baseline.

## Store Recognition, Deep Verification, and Error Taxonomy

### Structural Recognition vs. Deep Verification

Implementations MUST separate fast structural recognition (`depth: "structural"`) from
deep cryptographic and B-tree verification (`depth: "deep"`), and MUST report `depth`
and explicit verification flags in all structured results so unchecked data is NEVER
presented as verified.

#### Fast Structural Recognition (`recognize()`, `open()`, `info`, `doctor`; `depth: "structural"`)

Structural recognition performs `O(1)` metadata checks whose bytes read do NOT scale
linearly with database or snapshot size.
Every conforming implementation MUST classify any target path `<dir>` following this
exact sequence:

1. **OS access and path check (`stat`):** Call **`stat(<dir>)`** (NOT `lstat(<dir>)`, so
   a symlink whose target is a valid store directory is followed and inspected):
   - `ENOENT` (including a dangling symlink) -> `not-a-store` (`exit 4`).
   - `EACCES`, `EPERM`, `EIO`, or other OS error -> operational `IoError` (`exit 1`).
   - Non-directory (regular file, FIFO, socket, device) -> `not-a-store` (`exit 4`).
2. **Descriptor lookup:** Inspect `<dir>/fsqlite.json` using the Descriptor Parsing and
   Error Classification Order above:
   - `EACCES`, `EPERM`, `EIO` -> operational `IoError` (`exit 1`).
   - `ENOENT`: scan `<dir>` (and `locks/`, `commits/`, `snapshots/` if present) for
     initialization markers OR orphaned baseline files: `locks/init.lock/`,
     `fsqlite.json.tmp.*`, `data.sqlite`, `data.sqlite.tmp.*`,
     `commits/000000000001.json`, any `commits/<12-digit>.json`, `commits/.tmp-*.json`,
     `snapshots/<12-digit>-*.sqlite`, or `snapshots/.tmp-*.sqlite`.
     - If ANY initialization marker or orphaned baseline file is present without
       `fsqlite.json` -> **`in-flight` (`exit 2`)**.
     - Otherwise -> **`not-a-store` (`exit 4`)**.
   - Present: parse strictly -> may terminate immediately as `unsupported` (`exit 4`) or
     `invalid` (`exit 4`).
3. **Structural engine baseline check (valid `f2.0` descriptor):** Because
   `fsqlite.json` is published strictly LAST, any missing required engine baseline when
   `fsqlite.json` is present MUST classify as **`corrupt` (`exit 3`)** (never
   `in-flight`):
   - **For `engine == "wal"`:**
     - If `data.sqlite` is missing, a symlink, or not a regular file -> `corrupt`.
     - **In-process `fcntl` safety:** If the current process already holds an open `wal`
       connection for `data.sqlite`’s `(st_dev, st_ino)` in the process connection
       registry, structural checks MUST reuse that open connection (never opening and
       closing a separate raw file descriptor or second SQLite library connection on the
       same inode).
     - **Pre-SQLite mount-locality and SQLite version gates:** Whenever no
       already-admitted in-process registry connection exists, `recognize()`, `open()`,
       `validate()`, `info`, and `doctor` MUST evaluate mount locality (`local_locks`,
       plus `persistent` when `durability == "authoritative"`) AND linked SQLite
       `>= 3.51.3` (unless an explicitly attested vendor backport was opted into) BEFORE
       opening `data.sqlite` in SQLite.
       If `local_locks == false` (or `durability ==
       "authoritative"` with `persistent == false`) OR linked SQLite `< 3.51.3`,
       implementations MUST NEVER open `data.sqlite` in SQLite or create `-wal`/`-shm`
       sidecars:
       - `open()`, `validate()`, and admission-gated `recognize()` MUST fail closed
         immediately with `NonLocalMountError` or `UnsupportedSqliteVersionError`
         (`exit 1`).
       - Diagnostic `info` and `doctor` MUST report the mount-locality or SQLite-version
         violation explicitly using strictly read-only descriptor and 100-byte SQLite
         header inspection (`O_NOFOLLOW`) WITHOUT opening live WAL in SQLite.
     - Verify the 100-byte SQLite header (magic `"SQLite format 3\0"`, big-endian
       `application_id == 1179865420` at bytes `68..72`, valid page size), and (once the
       mount and SQLite version gates pass) verify `fsqlite_meta` (`format == "f2.0"`,
       `store_id == descriptor.store_id`, `engine == "wal"`,
       `blobs_mode == descriptor.blobs_mode`) and `fsqlite_revision` row `id = 1`. Any
       mismatch or SQLite format error (`SQLITE_CORRUPT`, `SQLITE_NOTADB`) -> `corrupt`.
   - **For `engine == "snapshot"`:**
     - `recognize()` and `info` MUST remain **strictly read-only**: they MUST NOT create
       files in `leases/`, clock probe files in `locks/`, or any other files inside
       `<store_dir>`.
     - If `commits/` or `snapshots/` is missing -> `corrupt`.
     - Resolve head generation `H` (including probing `commits/000000000001.json` if
       `readdir` is empty, and forward `H + 1` probing).
       If no committed manifest exists -> `corrupt`.
     - Parse `commits/<H>.json` strictly (`<= 16 KiB`, `O_NOFOLLOW`), verify
       `version == H`, `store_id == descriptor.store_id`, `snapshot` filename validity,
       `lstat` regular non-symlink `snapshots/<snapshot>` with exact
       `st_size == manifest.bytes`, read the 100-byte SQLite header (magic
       `"SQLite format 3\0"`, `application_id == 1179865420`, big-endian `user_version`
       at bytes `60..64` equal to `manifest.schema_version`), and verify `fsqlite_meta`
       matches `fsqlite.json`. Do NOT read the entire snapshot file to hash SHA-256 or
       run full B-tree `quick_check`.
     - **Strictly read-only retry on superseded `ENOENT`:** Because `recognize()` and
       `info` do not hold reader leases, if `snapshots/<snapshot>` returns `ENOENT`
       because concurrent GC collected superseded generation `H`, re-resolve head `H'`:
       if `H' > H`, retry structural inspection against `H'` up to a bounded retry limit
       without reporting `corrupt`. Classify as `corrupt` (`exit 3`) ONLY if
       `snapshots/<snapshot>` is still missing while `H` remains current head, or if any
       manifest, size, header, or `fsqlite_meta` check fails.
     - Concurrent `.tmp-*` staging files alongside a valid head `H` are normal live
       activity and classify as `healthy`.
4. If all structural checks pass -> **`healthy` (`exit 0`)**, reporting
   `"depth": "structural"` and `"checks": {"verified_checksums": false,
   "verified_sqlite_integrity": false, "foreign_key_violations": null}`.

#### Deep Verification (`validate(deep=True)` / CLI `validate [--deep] [--blobs]`; `depth: "deep"`)

CLI invocation is `fsqlite validate <dir> [--deep] [--blobs]`: by default
(`validate(deep=False)`), `validate` runs Fast Structural Recognition
(`depth: "structural"`); `--deep` (`validate(deep=True)`) executes all structural checks
above PLUS full data-integrity checks (`depth: "deep"`); `--blobs` additionally
validates `fsqlite_blob_refs` and verifies every referenced
`blobs/cas/<h[0:2]>/<sha256>` file when `blobs_mode == "cas"`.

1. **Cryptographic checksum verification (`snapshot` and optional `--blobs`):** Stream
   the complete head snapshot file (and any retained/protected snapshots in
   `list_protected_snapshots()`) to verify exact SHA-256 matches `manifest.sha256`.
   Retired, unpinned generations `K < H` whose `snapshots/<K>-*.sqlite` payloads were
   reclaimed by GC while keeping their gap-free `commits/<K>.json` receipts are normal
   post-GC history and MUST NOT be classified as `corrupt`. When `blobs_mode == "cas"`
   and `--blobs` is enabled, verify `fsqlite_blob_refs` and confirm every referenced
   blob in `blobs/cas/<h[0:2]>/<sha256>` exists (`O_NOFOLLOW`, regular file) and hashes
   to its filename. Any byte mismatch or missing required payload -> `corrupt`
   (`exit 3`).
2. **SQLite structural integrity (`PRAGMA quick_check`):** Execute `PRAGMA quick_check;`
   on the target database (`data.sqlite` for `wal`, head snapshot for `snapshot`). It
   MUST return a single row `"ok"`; any error or non-`"ok"` diagnostic -> `corrupt`
   (`exit 3`).
3. **Distinct foreign-key reporting (`PRAGMA foreign_key_check`):** Execute
   `PRAGMA foreign_key_check;` and report the count (and rows when requested) in the
   distinct `"checks.foreign_key_violations"` field.
   Caller-schema foreign-key violations MUST NEVER be misclassified as storage or file
   `corrupt` (`exit 3`) when SQLite B-tree integrity, headers, `fsqlite_meta`, and
   checksums are valid.
4. Report `"depth": "deep"` and, inside the `"checks"` object,
   `"verified_checksums": true` (for `snapshot`, or when `--blobs` verifies `CasBlobs`;
   `null` when `wal` has no external file manifest hash and `--blobs` is not enabled),
   `"verified_sqlite_integrity": true`, and `"foreign_key_violations": <count>`.

### Normative State and Exit-Code Table

| Recognition State / Outcome | CLI Exit Code | Meaning |
| --- | --- | --- |
| `healthy` | `0` | Valid `f2.0` store passing descriptor and engine checks at the requested `depth` |
| Operational / typed error | `1` | Any operational, admission, concurrency, lock, schema, I/O, or CLI argument error listed in the Error Taxonomy below |
| `in-flight` | `2` | `fsqlite.json` is absent, but initialization markers (`locks/init.lock/`, `fsqlite.json.tmp.*`) or orphaned baseline files (`data.sqlite`, `commits/000000000001.json`, `.tmp-*`) are present |
| `corrupt` | `3` | Valid `f2.0` `fsqlite.json` exists, but required engine baseline is missing or header, `fsqlite_meta`, manifest, SHA-256, or `PRAGMA quick_check` invariants fail |
| `not-a-store` | `4` | Path does not exist, is not a directory (after following `<dir>` symlink), or contains neither `fsqlite.json` nor initialization/baseline artifacts |
| `invalid` | `4` | `fsqlite.json` exists but is a symlink, exceeds `64 KiB`, contains malformed/duplicate-key JSON, unknown `f2.0` fields, or violates field constraints |
| `unsupported` | `4` | `fsqlite.json` is valid duplicate-free JSON object with a string `format` other than `"f2.0"` |

```mermaid
stateDiagram-v2
    [*] --> CheckDir: stat target path
    CheckDir --> OperationalError: EACCES or EIO (exit 1)
    CheckDir --> NotAStore: ENOENT or non-dir (exit 4)
    CheckDir --> CheckDescriptor: Dir accessible

    CheckDescriptor --> OperationalError: EACCES or EIO (exit 1)
    CheckDescriptor --> InFlight: No fsqlite.json with init or baseline markers (exit 2)
    CheckDescriptor --> NotAStore: No fsqlite.json and no markers (exit 4)
    CheckDescriptor --> Invalid: Symlink, >64 KiB, bad/dup JSON, unknown/invalid f2.0 fields (exit 4)
    CheckDescriptor --> Unsupported: Valid JSON object, format != f2.0 (exit 4)
    CheckDescriptor --> VerifyEngine: Valid f2.0 descriptor

    VerifyEngine --> Corrupt: Missing baseline, meta/header/checksum/quick_check failure (exit 3)
    VerifyEngine --> Healthy: All checks pass at requested depth (exit 0)
```

### Normative Error Taxonomy

Every language binding MUST expose typed error classes/variants with canonical machine
error codes and CLI exit-code mappings:

| Typed Error Name | Canonical `error.code` | CLI Exit Code | Normative Trigger |
| --- | --- | --- | --- |
| `NonLocalMountError` | `NON_LOCAL_MOUNT` | `1` | Authoritative store on non-local, volatile (`tmpfs`/`ramfs`), or unknown mount; or `wal` cache with no verified local root and `allow_memory_fallback=False` |
| `NewerSchemaError` | `NEWER_SCHEMA` | `1` | `PRAGMA user_version > handle.schema_version` observed on open, read, write, or snapshot retry |
| `StoreAlreadyExistsError` | `STORE_ALREADY_EXISTS` | `1` | Non-idempotent `init()` targeting an existing or already-initializing store |
| `IncompatibleStoreOptionsError` | `INCOMPATIBLE_STORE_OPTIONS` | `1` | `open_or_create()` or resume requested with options conflicting against existing `fsqlite.json` or `locks/init.lock/` intent |
| `UnsupportedSqliteVersionError` | `UNSUPPORTED_SQLITE_VERSION` | `1` | Concurrent `wal` admission attempted on linked SQLite `< 3.51.3` without an explicitly verified vendor backport |
| `WriteConflictError` | `WRITE_CONFLICT` | `1` | Post-callback transaction conflict in single-invocation `write()`, exhausted retries in `write_retryable()`, or proven CAS race loss (`attempt_id` mismatch) |
| `CommitOutcomeUnknownError` | `COMMIT_OUTCOME_UNKNOWN` | `1` | Indeterminate snapshot CAS commit outcome (post-link `sync_dir` failure or unreadable/ambiguous `EEXIST` target); MUST include `attempt_id` and `version` in `details` |
| `GuestReadRequiresExportError` | `GUEST_READ_REQUIRES_EXPORT` | `1` | `read_only_guest()` on a live `wal` store in a strictly read-only directory where coordinated SQLite reads are unavailable |
| `LockTimeoutError` | `LOCK_TIMEOUT` | `1` | Advisory `DirLock` acquisition or SQLite `BEGIN IMMEDIATE` acquisition exceeded caller deadline |
| `HandleOwnershipError` | `HANDLE_OWNERSHIP_VIOLATION` | `1` | Post-`fork()` inherited handle invocation (`current_pid != creator_pid`) or cross-thread/concurrent access to a connection owned by an active callback |
| `IoError` | `IO_ERROR` | `1` | OS permission/hardware/filesystem error (`EACCES`, `EPERM`, `EIO`, `ENOSPC`, `EOPNOTSUPP` on required `link(2)`, invalid CLI arguments) |

### CLI `--json` Output Schema and Golden Normalization Rules

CLI commands emitting `--json` (`info`, `validate`, `stats`, `doctor`, `fsinspect`,
`compact`, `gc`, `seal`) MUST emit a single UTF-8 JSON object to stdout matching this
envelope (with `verified_checksums`, `verified_sqlite_integrity`, and
`foreign_key_violations` nested inside the `"checks"` object):

```json
{
  "ok": true,
  "state": "healthy",
  "depth": "structural",
  "path": "<requested_path>",
  "effective_path": "<actual_backing_path>",
  "relocated": false,
  "sharing_scope": "shared-local",
  "descriptor": {
    "format": "f2.0",
    "store_id": "550e8400-e29b-41d4-a716-446655440000",
    "engine": "wal",
    "durability": "authoritative",
    "blobs_mode": "cas",
    "app_id": 1179865420,
    "created_at": "2026-12-15T23:00:00.000Z"
  },
  "checks": {
    "verified_checksums": false,
    "verified_sqlite_integrity": false,
    "foreign_key_violations": null
  },
  "error": null
}
```

On any operational or typed error (`exit 1`), `"ok"` MUST be `false`, `"state"` MUST be
`"error"`, and `"error"` MUST be:

```json
{
  "code": "COMMIT_OUTCOME_UNKNOWN",
  "name": "CommitOutcomeUnknownError",
  "message": "Human-readable diagnostic message.",
  "details": {
    "attempt_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "version": 43
  }
}
```

**Golden comparison normalization rules (cross-language conformance):** When comparing
outputs from Python, TypeScript, and Rust against golden fixtures, the harness MUST
validate dynamic fields structurally first and then normalize them deterministically:

- **UUIDv4 values** (`store_id`, `epoch`, `attempt_id`, `token`, temp/lease names):
  validate RFC 4122 UUIDv4 format, then replace with positional placeholders
  (`<UUID_1>`, `<UUID_2>`, ...) preserving intra-fixture identity equality.
- **RFC 3339 timestamps** (`created_at`, `heartbeat_at`, `applied_at`, `indexed_at`):
  validate strict UTC `Z` format, then replace with `<TIMESTAMP>`.
- **Filesystem paths** (`path`, `effective_path`, staging directories): replace the test
  fixture temporary root prefix with `<ROOT>` and normalize path separators to `/`.
- **Host/process metadata** (`host`, `pid`, `boot_id`, `pid_namespace`, `pid_start`,
  `writer_id`): validate schema type and bounds, then normalize to `<HOST>`, `<PID>`,
  `<BOOT_ID>`, `<PID_NS>`, `<PID_START>`, `<WRITER_ID>`.
- **Error messages:** Assert exact equality on CLI exit code, `state`, `error.code`,
  `error.name`, and structured `error.details` keys/values; assert `error.message` is a
  non-empty string without requiring identical English wording.

## Durability Barriers Contract

Every durable file publication in `fsqlite` MUST follow this POSIX barrier sequence:

1. Create and write the complete payload into a temporary file in the SAME directory as
   the final destination (guaranteeing same mount/device), mode `0600`.
2. Execute `sync_file(fd)` on the open file descriptor.
3. Close the file descriptor and verify close succeeded (propagating `EIO` or `ENOSPC`).
4. Publish atomically into the target name:
   - **Create-only / CAS publication:** `link(tmp_path, dest_path)` followed by
     `unlink(tmp_path)` (after directory durability is established when required by the
     protocol).
   - **Atomic replacement:** `rename(tmp_path, dest_path)`.
5. Open the parent directory with `O_RDONLY | O_DIRECTORY`, execute `sync_dir(dir_fd)`,
   and close `dir_fd`. Whenever a new subdirectory is created (such as `blobs/cas/<xx>`
   or `locks/<name>.lock`), execute `sync_dir` on its parent directory as well.

### Normative Apple / Darwin Durability Requirement

On Apple/Darwin operating systems (macOS, iOS), POSIX `fsync(2)` flushes kernel buffers
to the storage controller’s volatile write cache without issuing a physical disk flush
command; committed files can be lost or zero-filled upon sudden power failure.
Therefore, **bare Python `os.fsync()` (and bare `fsync(2)` in any language) does NOT
satisfy this specification on macOS.**

On Apple/Darwin platforms, Python and Rust implementations MUST implement this exact
fallback ladder for BOTH `sync_file(fd)` and `sync_dir(dir_fd)`:

1. Attempt `fcntl(fd, F_FULLFSYNC)` (constant `51` on Darwin).
2. Fall back ONLY when `errno` is `ENOTSUP`, `EOPNOTSUPP`, `EINVAL`, or `ENOTTY` (as
   occurs on certain virtual, external, or network filesystems): attempt
   `fcntl(fd, F_BARRIERFSYNC)` (constant `85` on Darwin).
3. If `F_BARRIERFSYNC` also fails with `ENOTSUP`, `EOPNOTSUPP`, `EINVAL`, or `ENOTTY`,
   fall back to `fsync(2)`.
4. Any other error (`EIO`, `ENOSPC`, `EBADF`, `EACCES`, `EROFS`) MUST propagate
   immediately as `IoError` and MUST NOT be masked or retried with a weaker barrier.

**Node.js / libuv macOS Known Runtime Gap:** Node.js `fs.fsyncSync(fd)` delegates to
bundled libuv (`uv__fs_fsync`), which attempts `F_FULLFSYNC`, then `F_BARRIERFSYNC`,
then `fsync(2)`, falling through on **any** non-zero error from the earlier `fcntl`
calls. Because JavaScript cannot observe or recover an initial `EIO` from `F_FULLFSYNC`
if a subsequent fallback returns `0`, stock Node.js `fs.fsyncSync(fd)` does NOT satisfy
the `EIO`-preservation requirement in Step 4 above.
This limitation is recorded as a **known runtime gap**: before freezing Phase 3
(TypeScript/Node.js parity), the project MUST either verify an approved runtime
mechanism that preserves initial `EIO` without violating packaging constraints OR
explicitly narrow macOS authoritative durability support for the Node.js binding.

On Linux and other POSIX platforms, `sync_file(fd)` and `sync_dir(dir_fd)` MUST invoke
`fsync(fd)` (or `fdatasync(fd)` only when file size and metadata are unchanged;
`fsync(fd)` is REQUIRED for newly created files and directories).

## Mount Locality, Persistence Separation, and Cache Relocation

Every store open, initialization, recognition, validation, `info`, or `doctor` operation
MUST classify the target mount BEFORE opening SQLite or publishing files.
Mount classification produces two independent booleans:

- **`local_locks: bool`:** Whether local kernel byte-range locks and shared-memory WAL
  (`-shm`) operate safely on one kernel (`true` for local kernel filesystems such as
  `ext4`, `xfs`, `btrfs`, `apfs`, `hfs`, `zfs`, `tmpfs`, `ramfs`, and Linux `overlay`
  ONLY when its backing filesystem is explicitly verified local; `false` for `nfs`,
  `nfs4`, `smbfs`, `cifs`, `afpfs`, `webdav`, `fuse`, `fuseblk`, `macfuse`, `osxfuse`,
  `fusefs`, `virtiofs`, `9p`, `sshfs`, `autofs`, unverified `overlay`, and `unknown`).
- **`persistent: bool`:** Whether synced data survives host reboot (`true` for
  disk-backed local filesystems and persistent network filesystems such as `nfs`/`nfs4`;
  `false` for memory-backed volatile filesystems such as `tmpfs`, `ramfs`, `devtmpfs`,
  unverified `overlay`, and `unknown`).

### OS-Specific Mount Resolution

Resolve the store path (or nearest existing ancestor) via `realpath`:

- **Linux:** Implementations MUST NOT rely on flat longest textual prefix matching over
  `/proc/self/mountinfo` (which breaks when a later over-mount at `/mnt` hides a longer
  child mount at `/mnt/sub`). Instead, resolve the effective mount via either:
  1. `statx(AT_FDCWD, resolved_path, 0, STATX_MNT_ID, ...)` (or `STATX_MNT_ID_UNIQUE`
     when available), matching the returned `mount_id` directly to field 1 of
     `/proc/self/mountinfo`, OR
  2. Reconstructing the visible mount tree from `(mount_id, parent_id, mount_point)` in
     `/proc/self/mountinfo` (unescaping octal mount-point escapes) and walking path
     components downward from the root mount through visible child mounts only.
     Because Linux records an over-mount at the same mount point with `parent_id` equal
     to the shadowed mount’s `mount_id` (not the grandparent’s), at every mount node the
     traversal MUST first follow same-mount-point child over-mounts (advancing
     repeatedly to the topmost stacked mount, which shadows deeper submounts attached to
     the shadowed mount) BEFORE inspecting child mounts at deeper path components.
     (Option 1 via `statx(STATX_MNT_ID)` avoids manual over-mount reconstruction on
     Linux 5.8+.) Classify the filesystem type after `" - "`; if resolution is uncertain
     or the fstype is unrecognized (including unverified `overlay`), fail closed as
     `unknown` (`local_locks=false, persistent=false`).
- **macOS:**
  - Python and Rust MUST call native `statfs(2)` on the resolved ancestor (zero
    subprocess forks, zero writes, zero `flock` probes).
    Classify `local_locks=true` ONLY when `(f_flags & MNT_LOCAL) != 0` AND
    `f_fstypename` is not on the network/FUSE/virtual denylist (`nfs`, `smbfs`, `afpfs`,
    `webdav`, `fuse`, `macfuse`, `osxfuse`, `fusefs`, `virtiofs`, `9p`, `sshfs`, `cifs`,
    `autofs`).
  - Runtimes without native `statfs(2)` flags and fstype fields (specifically Node.js)
    are explicitly permitted to query `/sbin/mount` read-only with process-wide caching
    keyed by `stat().dev` (`st_dev`), performing zero writes and zero `flock` probes,
    and failing closed (`unknown`) if `/sbin/mount` cannot be executed or parsed.

### Mount Admission Matrix

| Mount Class | `local_locks` | `persistent` | `wal` + `authoritative` | `wal` + `cache` | `snapshot` + `authoritative` | `snapshot` + `cache` |
| --- | --- | --- | --- | --- | --- | --- |
| Local disk (`ext4`, `apfs`, `xfs`, verified local-backed `overlay`, etc.) | `true` | `true` | Allowed | Allowed | Allowed | Allowed |
| Volatile local (`tmpfs`, `ramfs`) | `true` | `false` | Refused (`NonLocalMountError`) | Allowed | Refused (`NonLocalMountError`) | Allowed |
| Persistent shared (`nfs4`, etc.) | `false` | `true` | Refused (`NonLocalMountError`) | Auto-relocate to local root | Allowed on qualified coherence profile | Allowed on qualified coherence profile |
| Unknown / unverified FUSE / unverified `overlay` / uncertain | `false` | `false` | Refused (`NonLocalMountError`) | Auto-relocate to local root | Refused (`NonLocalMountError`) | Refused unless explicitly allowed |

`tmpfs` and `ramfs` (`local_locks=true, persistent=false`) are permitted ONLY for
`durability == "cache"` and MUST be refused with `NonLocalMountError` (`exit 1`) for
`durability == "authoritative"` on BOTH `wal` and `snapshot` engines.
Linux `overlay` (`overlayfs`) MUST classify as `unknown` and fail closed unless its
backing upper filesystem is explicitly verified as a local persistent mount.

### Canonical Cache Relocation and Sharing Scope

When `engine == "wal"` and `durability == "cache"` targets a mount with
`local_locks == false`:

1. **Canonical relocation hash:** Resolve the canonical target path consistently with
   mount resolution even when `<store_dir>` does not yet exist: convert `<store_dir>` to
   an absolute path, resolve its nearest existing ancestor via `realpath`, and append
   the remaining normalized non-existent path segments with any trailing slash stripped
   (except `/`). Compute `reloc_hash = sha256(utf8(canonical_path)).hexdigest()[:32]`
   (32 lowercase hexadecimal characters).
   Resolving the nearest existing ancestor guarantees symlinked parents (such as
   `/var/...` vs. `/private/var/...` on macOS or a symlinked `$HOME`) yield identical
   hashes before and after directory creation.
2. **Candidate local root fallback order:** Evaluate candidates in exact priority order,
   selecting the first candidate residing on a verified `local_locks == true` mount:
   1. `FSQLITE_LOCAL_CACHE_ROOT` (optional explicit shared local root directory; allows
      multiple processes with different session environments to share one relocated
      cache deterministically).
   2. `$XDG_RUNTIME_DIR/fsqlite-cache` (when set and non-empty).
   3. `$XDG_CACHE_HOME/fsqlite-cache` (or `$HOME/.cache/fsqlite-cache` when unset;
      skipped automatically if on a non-local mount).
   4. `$TMPDIR/fsqlite-cache-<euid>` (when set and non-empty).
   5. `/tmp/fsqlite-cache-<euid>`.
3. **Strict `0700` verification (`O_NOFOLLOW | O_DIRECTORY`):** For both the candidate
   parent root and `<local_root>/<reloc_hash>`, create with mode `0700` if absent, open
   with `O_RDONLY | O_NOFOLLOW | O_DIRECTORY`, and verify via `fstat(fd)`:
   - Regular directory,
   - `st_uid == geteuid()`, AND
   - `(st_mode & 0o777) == 0o700`. If an existing directory fails symlink, ownership, or
     `0700` mode verification (collision or pre-squatting), MUST NOT use it: advance to
     the next candidate root, or fall back to a fresh owner-only `0700` `mkdtemp`
     directory on a verified local mount while emitting a clear diagnostic warning
     (noting reduced cross-process sharing).
4. **Relocated store completeness:** The ENTIRE relocated store (including
   `fsqlite.json`, `data.sqlite`, `locks/`, and `blobs/`) lives strictly at the verified
   local target `<local_root>/<reloc_hash>`. Nothing is written to the requested
   non-local path.
5. **Surfaced identity and opt-in `:memory:` degradation:** Every store handle and
   `info` output MUST expose `effective_path`, `relocated` (`bool`), and `sharing_scope`
   (`"shared-local"` or `"process-memory"`). Because degrading to `:memory:` eliminates
   cross-process sharing, if no verified `local_locks == true` mount exists on the host,
   implementations MUST fail closed with `NonLocalMountError` by default; degrading to
   `:memory:` (`effective_path=":memory:"`, `sharing_scope="process-memory"`) is
   permitted ONLY when the caller explicitly sets `allow_memory_fallback=True`.

## WAL Engine Contract

### SQLite Version Requirement (`>= 3.51.3`)

Before admitting or opening a `wal` store in SQLite (`init()`, `open()`, `recognize()`,
`validate()`, `info`, or `doctor`), implementations MUST inspect the actual SQLite
library version linked into the running language binding (for example, Python’s
`sqlite3.sqlite_version_info`, Node.js’s linked SQLite version, or Rust’s linked
`libsqlite3` version; not merely the language runtime version):

- Concurrent `wal` admission REQUIRES linked SQLite `>= 3.51.3` (which contains the
  upstream WAL-reset race fix) OR an explicitly attested vendor backport opted into by
  the caller.
- On older SQLite versions (`< 3.51.3`) without an attested backport, `init()`,
  `open()`, and `validate()` MUST fail closed immediately with
  **`UnsupportedSqliteVersionError`** (`exit 1`) without opening `data.sqlite` in
  SQLite; diagnostic `info` and `doctor` MUST report the SQLite version violation using
  header-only inspection without opening live WAL.

### PRAGMA Profile and Soft WAL Bounds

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
PRAGMA journal_size_limit = 67108864; -- 64 MiB soft target
```

Implementations MUST enable `SQLITE_DBCONFIG_DEFENSIVE` whenever exposed by the SQLite
binding, and MUST verify `PRAGMA application_id == 1179865420` and `fsqlite_meta`.

**Soft target honesty:** Both `wal_autocheckpoint = 1000` and
`journal_size_limit = 67108864` (64 MiB) are **soft targets**, NOT hard WAL size caps.
Any open read transaction pins a WAL read mark and prevents SQLite from resetting or
truncating the WAL past that frame, allowing `data.sqlite-wal` to grow past 64 MiB until
pinned readers close.
Implementations SHOULD expose `wal_bytes` telemetry in `info`, and applications needing
bounded growth MUST bound read-transaction lifetimes or apply caller-level write
backpressure.

### Transaction Semantics, Single-Invocation `write`, Threading, and `fork()`

- Implicit language-driver transactions MUST be disabled (`isolation_level = None` in
  Python; explicit SQL transaction statements in TypeScript and Rust).
- `fsqlite` owns transaction boundaries (`BEGIN DEFERRED` for reads, `BEGIN IMMEDIATE`
  for writes, `COMMIT`, `ROLLBACK`). Callbacks MUST NOT issue raw `BEGIN`, `COMMIT`,
  `ROLLBACK`, or `DETACH` statements (nested caller work MAY use `SAVEPOINT`, `RELEASE`,
  and `ROLLBACK TO`).
- Every cursor or prepared statement created inside a callback MUST be finalized before
  the callback returns and MUST NOT escape the transaction scope.
- **`read(fn)`:** Begins a read transaction, verifies
  `PRAGMA user_version <= handle.schema_version` inside that transaction BEFORE invoking
  `fn(tx)`, executes `fn(tx)`, and ends the transaction cleanly.
- **`write(fn)` (default, single-invocation):**
  1. Acquires `BEGIN IMMEDIATE` (NEVER `BEGIN` or `BEGIN DEFERRED`), freely retrying
     acquisition with full-jitter exponential backoff (RECOMMENDED defaults: base
     `10 ms`, cap `250 ms`, deadline `10_000 ms`) on `SQLITE_BUSY` (`5`) or
     `SQLITE_BUSY_SNAPSHOT` (`517`) BEFORE invoking `fn`.
  2. Inside the acquired transaction, verifies
     `PRAGMA user_version <= handle.schema_version` BEFORE invoking `fn` (raising
     `NewerSchemaError` after `ROLLBACK` on mismatch).
  3. Invokes `fn(tx)` at most ONCE.
  4. On any post-callback conflict (`SQLITE_BUSY`, `SQLITE_BUSY_SNAPSHOT`) during
     callback execution or `COMMIT`, issues `ROLLBACK` (if active) and raises
     **`WriteConflictError`** without re-invoking `fn`. On any caller exception, issues
     `ROLLBACK` and propagates the caller exception.
  5. **NEVER retry `SQLITE_LOCKED` (`6`):** `SQLITE_LOCKED` indicates an
     intra-connection or shared-cache conflict (such as an unfinalized statement on the
     same connection) requiring caller action.
     Issue `ROLLBACK` if active and fail immediately without backoff retry.
- **`write_retryable(fn, max_retries=...)` (opt-in):** Explicitly documented as
  requiring pure/idempotent callbacks (no irreversible external side effects and no
  destructive consumption of one-shot iterators).
  On `WriteConflictError`, rolls back, sleeps with full-jitter backoff, re-acquires
  `BEGIN IMMEDIATE`, re-verifies `PRAGMA user_version <= handle.schema_version`, and
  re-invokes `fn` up to `max_retries` / deadline, returning strictly the return value of
  the sole committing invocation.
  MUST NEVER retry `SQLITE_LOCKED` or `NewerSchemaError`.
- **Whole-callback thread ownership:** While a read or write callback is executing on a
  connection, that connection MUST be exclusively owned by the invoking thread/task for
  the entire callback duration including `COMMIT` or `ROLLBACK`. Any cross-thread or
  concurrent access attempt to a connection owned by an active callback MUST fail closed
  immediately with **`HandleOwnershipError`** (`HANDLE_OWNERSHIP_VIOLATION`, `exit 1`).
- **Post-`fork()` handle rejection:** Every store handle MUST record its creator PID
  (`os.getpid()` / `getpid(2)`) at creation and verify `current_pid == creator_pid`
  before every operation.
  If a child process inherits an open handle across `fork()`, every method MUST fail
  closed immediately with **`HandleOwnershipError`** (`HANDLE_OWNERSHIP_VIOLATION`,
  `exit 1`) without touching the inherited SQLite connection or closing its file
  descriptors.

### Per-Process Connection Guard and `fcntl` Close-Drops-Lock Hazard

Under POSIX `fcntl(2)` record locking, closing ANY file descriptor referring to an inode
releases every `fcntl` lock held by the calling process on that inode.
Inside a single linked SQLite library instance, SQLite’s Unix VFS (`unixInodeInfo`)
coordinates ordinary SQLite connections to defer closing underlying file descriptors
while locks exist. However, **raw file-descriptor opens** (for example,
`open()`/`close()` to read a SQLite header, inspect metadata, or copy bytes) and
**separately linked SQLite libraries in the same process** bypass that VFS coordination
and WILL drop live locks held by open connections.

Therefore, implementations MUST maintain a process-wide registry keyed by
`(st_dev, st_ino)` for open `wal` stores, reuse the open registry connection for
in-process `recognize()` / `info` / metadata inspections, serialize connection closure
against active handles on that inode, and MUST NOT perform ad-hoc raw `open()`/`close()`
operations on an active `wal` `data.sqlite`.

### Built-In `fsqlite_revision` Counter and `cached_projection` Contract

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
- `epoch` MUST rotate to a fresh UUIDv4 on any restore, full non-incremental rebuild, or
  `VACUUM` compaction (rotating BOTH before `VACUUM` for crash safety AND immediately
  after `VACUUM` to close the concurrent read window).
- **`cached_projection` invariants:**
  - Any projection cache keyed by `(epoch, revision)` MUST read BOTH the projected
    domain rows AND `(epoch, revision)` from `fsqlite_revision` inside ONE single read
    transaction (snapshot), never across two separate transactions.
  - Cacheable projections MUST key entries strictly by **stable explicit primary keys**
    (NEVER implicit SQLite `rowid`, which `VACUUM` may renumber).
  - If an implementation pairs `(epoch, revision)` with SQLite’s `PRAGMA data_version`
    as a local skip check, it MUST account for `data_version` being connection-local
    (unchanged by writes on the same connection, reset on reconnect, and incremented by
    external `bump_revision=False` writes) by tracking a connection-local write counter
    and reconnect generation alongside `data_version`.

### `read_only_guest()`, `compact(vacuum=False)`, and `seal(dest)`

- **`read_only_guest()`:**
  - SQLite’s `immutable=1` URI parameter is reserved STRICTLY for frozen, immutable
    files (such as committed `snapshot` `.sqlite` files or `seal()` exports).
    Implementations MUST NEVER open a live mutable `wal` `data.sqlite` with
    `immutable=1`, even when `data.sqlite-wal` is absent or has `st_size == 0` (a
    concurrent writer and `TRUNCATE` checkpoint can expose torn cross-table reads under
    `immutable=1`).
  - On a live `wal` store, `read_only_guest()` MUST use ONLY SQLite-coordinated reads:
    - When normal WAL/SHM coordination is permitted on `<store_dir>`, open a normal
      SQLite `mode=ro` connection with `PRAGMA query_only = ON;` and execute reads
      inside normal SQLite read transactions, OR materialize a private `0700` copy via
      the SQLite Online Backup API (`sqlite3_backup_*`).
    - When `<store_dir>` is strictly read-only and SQLite cannot establish a coordinated
      WAL read transaction, fail closed with **`GuestReadRequiresExportError`**
      (`exit 1`), directing the store owner to produce a frozen export via `seal(dest)`.
  - Implementations MUST NEVER copy raw `data.sqlite` and `data.sqlite-wal` files using
    filesystem copy primitives on a live `wal` store.
- **`compact(vacuum=False)`:**
  1. Acquire advisory `locks/maintenance.lock/` (`DirLock`).
  2. Execute `PRAGMA optimize;` BEFORE checkpointing (so any `sqlite_stat1` writes
     produced by `optimize` are checkpointed in Step 3).
  3. Execute `PRAGMA wal_checkpoint(TRUNCATE);` and inspect the returned 3-tuple
     `(busy, log, checkpointed)`. Report `(busy, log, checkpointed)` and
     `"checkpoint_complete": (busy == 0 and checkpointed == log)` explicitly in the
     return payload so partial/busy outcomes caused by pinned readers are visible to
     callers.
  4. When `vacuum=True`:
     - **Crash-safe pre-`VACUUM` invalidation:** Inside a committed `BEGIN IMMEDIATE`
       transaction BEFORE executing `VACUUM`, rotate `fsqlite_revision.epoch` to a fresh
       UUIDv4 (`E_pre`) and increment `revision`. Even if the process crashes during or
       immediately after `VACUUM` before any post-vacuum write, every surviving cache
       observes `E_pre` and invalidates safely.
     - Execute `VACUUM;`.
     - **Post-`VACUUM` window-closing invalidation:** Immediately after `VACUUM`
       completes, inside a committed `BEGIN IMMEDIATE` transaction, rotate
       `fsqlite_revision.epoch` a second time to a fresh UUIDv4 (`E_post`) and increment
       `revision`. Because SQLite cannot execute `VACUUM` inside a transaction, this
       second rotation invalidates any concurrent reader that cached pre-`VACUUM` state
       under `E_pre` during the window between `E_pre` commit and `VACUUM`.
     - Execute a **second `PRAGMA wal_checkpoint(TRUNCATE);`** (reclaiming the WAL
       frames generated by `VACUUM` and the post-`VACUUM` revision commit), inspect its
       `(busy, log, checkpointed)` tuple, and report post-compaction `db_bytes`,
       `wal_bytes`, and `checkpoint_complete`.
  5. Release `locks/maintenance.lock/`. Fail closed on any error without deleting live
     data.
- **`seal(dest)`:**
  - Verify `lstat(dest)` returns `ENOENT` (fail closed if `dest` already exists).
  - Verify `dest` does not equal `<store_dir>` and does not resolve inside
    `<store_dir>`: resolve `<store_dir>` and `dirname(dest)` via `realpath`, walk EVERY
    ancestor of `dirname(dest)` up to and **including the filesystem root** (`/`), and
    assert that NO node’s `(st_dev, st_ino)` equals `<store_dir>`'s `(st_dev, st_ino)`.
  - Create an owner-only `0700` staging subdirectory inside `dirname(dest)` (for
    example, `<dest_parent>/.fsqlite-seal-<uuid>/`), pre-create a 0-byte staged file
    inside it with `O_CREAT | O_EXCL | O_WRONLY` and mode `0600` BEFORE invoking
    `VACUUM INTO` (preventing permissive-`umask` exposure), execute `VACUUM INTO` into
    that pre-created `0600` file, verify `PRAGMA quick_check == "ok"` and
    `PRAGMA journal_mode == "delete"`, run `PRAGMA foreign_key_check` (reporting any
    caller FK rows distinctly), execute `sync_file(staged_fd)`, publish via create-only
    `link(staged, dest)`, unlink `staged` and remove the staging subdir, and execute
    `sync_dir(dest_parent)`.
  - **Export scope:** `seal(dest)` produces a **database-only** export (external
    `blobs/cas/` and `blobs/cache/` payloads are NOT bundled).
    The return value and CLI `--json` output MUST include
    `"export_scope": "database-only"` and `"has_external_blobs": (blobs_mode == "cas")`;
    when `blobs_mode == "cas"`, implementations MUST emit a warning diagnostic informing
    the caller that external content-addressed blobs must be archived separately.

## Snapshot Engine Contract

### Commit Manifest Schema (`commits/<12-digit>.json`)

Every committed generation `N` is represented by an immutable UTF-8 JSON file at
`<store_dir>/commits/<12-digit-N>.json` (`<= 16384` bytes, mode `0600`, `O_NOFOLLOW`,
conforming to the Strict JSON Acceptance Rules with no unknown keys):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `version` | `integer` | Exact JSON integer matching the `<12-digit>.json` filename (`1 .. 999999999999`). |
| `attempt_id` | `string` | Lowercase canonical UUIDv4 uniquely identifying the winning commit attempt (used for `EEXIST` and lost-reply reconciliation). |
| `snapshot` | `string` | Single-segment filename inside `snapshots/` matching `^[0-9]{12}-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.sqlite$`, whose leading 12-digit prefix MUST equal `version`. |
| `parent_snapshot` | `string \| null` | Single-segment filename of the base snapshot from which this generation was derived (same regex, leading prefix `< version`), or `null` strictly when `version == 1`. |
| `store_id` | `string` | MUST equal `fsqlite.json.store_id`. |
| `schema_version` | `integer` | Exact JSON 32-bit signed integer matching the snapshot’s `PRAGMA user_version` at commit time. |
| `sha256` | `string` | Lowercase 64-hex SHA-256 digest of the snapshot file bytes. |
| `bytes` | `integer` | Exact JSON positive integer (`> 0`) equal to the snapshot file byte length. |
| `created_at` | `string` | RFC 3339 UTC timestamp ending in `Z`. |
| `writer_id` | `string` | Non-empty opaque diagnostic identifier (RECOMMENDED format `<host>:<pid>:<uuid-prefix>`). |

Example `commits/000000000043.json`:

```json
{
  "version": 43,
  "attempt_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "snapshot": "000000000043-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d.sqlite",
  "parent_snapshot": "000000000042-1f4e8c90-7a3b-4c2d-9e1f-8a7b6c5d4e3f.sqlite",
  "store_id": "550e8400-e29b-41d4-a716-446655440000",
  "schema_version": 3,
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "bytes": 65536,
  "created_at": "2026-12-15T23:00:00.000Z",
  "writer_id": "worker-01:4821:9b1deb4d"
}
```

### Head Resolution, Gap-Free Receipts, and Freshness Profiles

To determine the current committed head generation `H`:

1. List `<store_dir>/commits/` and collect all entries strictly matching
   `^[0-9]{12}\.json$` (ignoring `.tmp-*.json` and any other temporary names).
2. Let `H` be the numeric maximum of matching filenames, or `0` if none matched.
3. **Empty cached `readdir` and forward freshness probe:** If `H == 0`, explicitly probe
   `stat("<store_dir>/commits/000000000001.json")` (guarding against a stale cached
   empty directory listing on shared mounts); if it exists, set `H = 1`. While `H >= 1`,
   iteratively call `stat("<store_dir>/commits/<12-digit-(H+1)>.json")`, incrementing
   `H = H + 1` until `ENOENT`.
4. Open and strictly parse `commits/<12-digit-H>.json`.

**Gap-free commit receipts invariant:** Commit manifest receipts
`commits/<12-digit-N>.json` MUST be retained gap-free monotonically from generation `1`
through `H` (or from an atomic monotonic floor receipt when offline archival pruning is
explicitly performed under quiescence).
Normal `snapshot` GC reclaims large `snapshots/<12-digit-K>-<attempt_id>.sqlite` payload
files while keeping the small `commits/<12-digit-K>.json` receipts intact.
Retaining gap-free receipts guarantees:

- No paused zombie writer can resurrect an already-occupied slot `K < H` (any late
  `link()` into slot `K` hits `EEXIST` and reconciles cleanly against `attempt_id`).
- Forward `H + 1` probing from a stale cached directory listing never stops prematurely
  at a GC-induced `ENOENT` gap.

**Read freshness guarantees (`read()` vs.
`read_latest()`):**

- **`read()`:** Returns a consistent committed snapshot (always respecting
  pin-then-revalidate and `schema_version` ceiling checks), but MAY observe a recently
  superseded generation within the underlying mount’s directory/attribute caching
  window.
- **`read_latest()`:** Guarantees observing every generation committed before
  `read_latest()` began.
  `read_latest()` REQUIRES either a local kernel filesystem or a **tested mount
  coherence profile** whose directory and negative-lookup revalidation behavior has been
  verified (for example, NFSv4.1 with verified lookup revalidation such as
  `lookupcache=pos` / close-to-open validation so negative `ENOENT` probes are not
  served stale).
- **Mount qualification boundary:** A passing two-host NFSv4.1 conformance run qualifies
  ONLY that exact tested mount configuration and coherence profile.
  It does NOT qualify SMB/CIFS, 9p, VirtioFS, sshfs, or arbitrary FUSE filesystems.

### Local Private Staging and Irrevocable CAS Commit Sequence

Implementations MUST **NEVER open a mutable SQLite connection directly on a shared or
network mount** (ordinary SQLite `PRAGMA locking_mode = EXCLUSIVE` still issues POSIX
filesystem lock-manager calls).
A mutating `snapshot` transaction MUST execute these steps in exact order:

1. **Resolve and pin base:** Resolve current head `N` and base snapshot
   `snapshots/<base_snapshot>` using the Pin-Then-Revalidate protocol below.
   Verify `manifest.schema_version == PRAGMA user_version` and
   `PRAGMA user_version <= handle.schema_version` BEFORE invoking caller code.
2. **Stage mutable base on verified local private storage:** Generate a fresh attempt
   UUIDv4 `<attempt_id>`.
   - If `<store_dir>` resides on a verified `local_locks == true` filesystem,
     implementations SHOULD stage in a private `0700` temporary directory (`0600` file)
     on the same local filesystem, attempting copy-on-write reflink cloning
     (`clonefile(2)` on macOS APFS, `ioctl(FICLONE)` on Linux) with transparent fallback
     to byte copy on `ENOTSUP`, `EXDEV`, `EINVAL`, or `EOPNOTSUPP`.
   - If `<store_dir>` resides on a non-local/shared mount, copy
     `snapshots/<base_snapshot>` into a verified local `0700` private temporary
     directory (`0600` file).
   - Release the base read lease once the private copy is complete.
3. **Execute mutable SQLite transaction locally:** Open the local private copy in SQLite
   with `PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;`. Verify
   `PRAGMA application_id == 1179865420`,
   `fsqlite_meta.store_id == descriptor.store_id`, and
   `PRAGMA user_version <= handle.schema_version` inside the write transaction BEFORE
   invoking the caller callback `fn(tx)`.
   - Under single-invocation `write(fn)`, `fn` is invoked at most once.
     Under opt-in `write_retryable(fn)`, retries re-run from Step 1 (including
     re-verifying `schema_version`).
   - After commit, verify `PRAGMA application_id == 1179865420`, `fsqlite_meta`, and
     `PRAGMA quick_check == "ok"`, read `PRAGMA user_version` as `schema_version`, and
     close SQLite completely (confirming no `-journal` or `-wal` sidecars remain and
     zero file descriptors remain open).
4. **Transfer, verify, and publish snapshot payload on destination mount:** Transfer the
   closed local `.sqlite` file to `<store_dir>/snapshots/.tmp-<attempt_id>.sqlite`
   (`0600`) on the destination mount (using same-FS reflink/rename when already local,
   or streaming copy across mounts while computing SHA-256 and exact `bytes`). Verify
   size and SHA-256 on the destination file, execute `sync_file` and close cleanly,
   rename to `snapshots/<12-digit-(N+1)>-<attempt_id>.sqlite`, and execute
   `sync_dir(snapshots/)`. Remove the local private temp file.
5. **Stage commit manifest:** Write `commits/.tmp-<attempt_id>.json` (`0600`) with
   `version = N + 1`, `attempt_id`, `snapshot`, `parent_snapshot = <base_snapshot>`,
   `store_id`, `schema_version`, `sha256`, `bytes`, `created_at`, and `writer_id`;
   execute `sync_file` and close cleanly.
6. **Irrevocable slot publication via `link(2)` and reconciliation:** Execute
   `link("commits/.tmp-<attempt_id>.json", "commits/<12-digit-(N+1)>.json")`.
   - **Hard-link requirement:** If `link(2)` fails with `EOPNOTSUPP`, `ENOSYS`, or
     `EXDEV`, clean up own temp/snapshot files and fail closed (`IoError`, `exit 1`).
     Implementations MUST NEVER fall back to `rename(2)`.
   - Visibility (`link(2)`) is distinct from durability acknowledgement
     (`sync_dir(commits/)`). Once slot `N + 1` is linked with this attempt’s manifest,
     publication is **IRREVOCABLE**: a writer MUST NEVER delete generation `N + 1` or
     replay its callback merely because head later advanced to `H > N + 1`.
   - **Outcome A (`link()` returns `0`, proven winner):** Execute `sync_dir(commits/)`.
     - If `sync_dir(commits/)` succeeds: unlink `commits/.tmp-<attempt_id>.json` and
       return committed generation `N + 1` (even if another writer has already published
       `N + 2`).
     - If `sync_dir(commits/)` fails: **preserve all files** (do NOT unlink
       `commits/<N+1>.json` or `snapshots/<N+1>-<attempt_id>.sqlite`) and raise
       **`CommitOutcomeUnknownError(attempt_id, version=N+1)`**.
   - **Outcome B (`link()` returns `EEXIST` or an ambiguous error / lost RPC reply such
     as `ETIMEDOUT`, `EIO`, `ESTALE`):** Open and strictly parse
     `commits/<12-digit-(N+1)>.json`:
     - **Own attempt won:** If `manifest.attempt_id == my_attempt_id` AND
       `manifest.snapshot == my_snapshot` AND
       `manifest.store_id == descriptor.store_id`: execute `sync_dir(commits/)` (raising
       `CommitOutcomeUnknownError` if `sync_dir` fails), unlink
       `commits/.tmp-<attempt_id>.json`, and return committed generation `N + 1`.
     - **Proven loser:** If `commits/<N+1>.json` parses validly AND
       `manifest.attempt_id != my_attempt_id`: safely unlink ONLY this attempt’s own
       `commits/.tmp-<attempt_id>.json` and
       `snapshots/<12-digit-(N+1)>-<attempt_id>.sqlite` (NEVER touching
       `commits/<N+1>.json` or the winner’s snapshot).
       In `write(fn)`, raise `WriteConflictError`. In `write_retryable(fn)`, wait with
       bounded jitter and retry from Step 1 up to `max_retries` / deadline.
     - **Indeterminate outcome:** If `commits/<N+1>.json` is unreadable, fails to parse,
       is missing after an ambiguous RPC error, or has an inconsistent state: **preserve
       all files**, do NOT replay, and raise
       **`CommitOutcomeUnknownError(attempt_id, version=N+1)`**.

### Reader Leases, Pin-Then-Revalidate, and Retirement-Based GC

#### Filesystem Clock (`fs_now` / `fs_now_ms`)

Every grace-period and cross-host lease/lock expiry check (performed by writers, lock
contenders, and GC) MUST use the **store filesystem’s own clock (`fs_now`)** rather than
local host wall clocks (eliminating cross-host clock skew).
Implementations obtain `fs_now` (in seconds) and `fs_now_ms` (in integer milliseconds:
`st_mtime_ns // 1_000_000`, or `int(st_mtime * 1000)` where sub-second precision is
unavailable) by creating a small unique 0-byte probe file inside
`<store_dir>/locks/.clock-<uuid>` (`0600`), reading its `fstat(fd)` modification
timestamp, closing it, and unlinking it immediately.
Similarly, `mtime_ms(path)` denotes `stat(path).st_mtime` converted to milliseconds
(`st_mtime_ns // 1_000_000`, or `int(st_mtime * 1000)`). Read-only inspection commands
(`recognize()`, `info`, `validate()`) MUST NOT create clock probe files.

#### Reader Lease Schema (`leases/<uuid>.json`)

Readers pin a snapshot generation by atomically writing
(`leases/.tmp-<uuid>.json -> sync_file -> rename -> sync_dir(leases/)`)
`<store_dir>/leases/<lease_uuid>.json` (`<= 16384` bytes, mode `0600`, `O_NOFOLLOW`,
strict JSON with no unknown keys):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `version` | `integer` | Exact JSON positive integer (`>= 1`) pinned by this reader. |
| `host` | `string` | Non-empty reader hostname. |
| `pid` | `integer` | Exact JSON positive OS process ID of the reader. |
| `created_at` | `string` | RFC 3339 UTC timestamp when lease was created. |
| `heartbeat_at` | `string` | RFC 3339 UTC timestamp refreshed periodically by the reader. |
| `ttl_ms` | `integer` | Exact JSON positive lease lifetime in milliseconds (`>= 1000`). |

#### Mandatory Pin-Then-Revalidate Protocol

Every reader (`read()`, `read_latest()`, writer base copy, `seal()`, and `CasBlobs`
reader) MUST pin BEFORE opening and revalidate post-pin retirement status AFTER pinning:

1. Resolve candidate head `K` and parse `commits/<K>.json`.
2. Publish `leases/<lease_uuid>.json` pinning `version = K` (syncing file and
   `leases/`).
3. **Revalidate post-pin retirement status and open:** Immediately AFTER syncing
   `leases/<lease_uuid>.json`, verify that `K` could NOT already have been marked
   collectible by an in-flight GC scan before the lease became visible:
   - Check `stat("commits/<12-digit-(K+1)>.json") == ENOENT` (proving `K` was still head
     strictly after the lease landed, so retirement has not started), OR
   - If `commits/<12-digit-(K+1)>.json` exists (bounded non-head read under continuous
     writes), obtain `fs_now_ms` and verify
     `(fs_now_ms - mtime_ms("commits/<12-digit-(K+1)>.json")) < grace_ms - safety_margin`
     (equivalently
     `(fs_now - stat("commits/<12-digit-(K+1)>.json").st_mtime) * 1000 < grace_ms - safety_margin`;
     RECOMMENDED default `safety_margin = 10_000` ms when `grace_ms = 60_000` ms).
   - Once post-pin retirement safety holds, verify `commits/<K>.json` still resolves to
     `snapshots/<snap>` and open `snapshots/<snap>` with `O_NOFOLLOW` (SQLite
     `mode=ro&immutable=1` is safe for committed snapshot files because published
     snapshots are strictly immutable).
4. **Retry retired-past-margin or superseded `ENOENT` selection:** If `K` is already
   retired past the safe margin
   (`(fs_now_ms - mtime_ms("commits/<12-digit-(K+1)>.json")) >= grace_ms - safety_margin`)
   OR `snapshots/<snap>` returns `ENOENT` because `K` was superseded and collected just
   before the lease landed, do NOT report `corrupt` and do NOT read `snapshots/<snap>`.
   Unlink `leases/<lease_uuid>.json`, re-resolve head `H' > K`, and retry up to a
   bounded attempt limit.
   Report `corrupt` ONLY if the current head `H` itself is missing its snapshot or fails
   validation.
5. Refresh lease `mtime` (`utimensat(..., UTIME_NOW)`) and `heartbeat_at` strictly below
   `ttl_ms / 2` (`refresh_interval < ttl_ms / 2`) for long-lived operations; unlink
   `leases/<lease_uuid>.json` on close.

**Explicit protocol lifetime assumptions:** Pin-Then-Revalidate safety against in-flight
cross-host GC relies on two explicit timing bounds that deployment configurations and GC
implementations MUST maintain:
`mount_dir_cache_ttl + max_gc_scan_to_rename < safety_margin < grace_ms`, and lease
refresh interval `< ttl_ms / 2`.

#### Retirement-Based Grace and Quiescent Orphan GC

**Protected snapshot set (`list_protected_snapshots()`):** Garbage collection records
`scan_start_ms` before scanning `leases/` and computes the union of committed
generations whose `snapshots/<K>-<attempt_id>.sqlite` payloads MUST be retained:

1. Current head generation `H` (unconditional).
2. The `retain` most recent committed generations (`max(1, H - retain + 1) .. H`, where
   `retain >= 1`, default `retain = 2`).
3. Every generation `version` referenced by any lease in `leases/*.json` whose
   filesystem age `(fs_now_ms - mtime_ms(lease_file)) <= ttl_ms` (equivalently
   `(fs_now - stat(lease_file).st_mtime) * 1000 <= ttl_ms`). **Fail-closed rule:** If
   any non-temp file in `leases/` cannot be read or parsed (other than `ENOENT` from
   concurrent release), GC MUST fail closed and abort with zero deletions.
4. **Retirement-based grace window:** Every retired generation `K < H` whose superseding
   manifest `commits/<12-digit-(K+1)>.json` has
   `(fs_now_ms - mtime_ms("commits/<12-digit-(K+1)>.json")) < grace_ms` (equivalently
   `(fs_now - stat("commits/<12-digit-(K+1)>.json").st_mtime) * 1000 < grace_ms`;
   default `grace_ms = 60_000`). Retirement time is measured strictly from the
   superseding manifest `commits/<K+1>.json` `st_mtime`, NEVER from the creation `mtime`
   of `snapshots/<K>-*.sqlite`.

**GC deletion rules:**

- Acquire advisory `locks/gc.lock/` (`DirLock`).
- **Scan-to-rename safety bound:** Before renaming each unprotected retired
  `snapshots/<12-digit-K>-<attempt_id>.sqlite` into `snapshots/.trash/`, check the
  elapsed duration since `leases/` scan start (`scan_start_ms`). If scan-to-rename
  duration exceeds `safety_margin`, GC MUST abort the batch or re-scan `leases/`
  (recomputing `list_protected_snapshots()` with a fresh `scan_start_ms`) BEFORE calling
  `rename()`.
- For each unprotected retired generation `K < H`: keep `commits/<12-digit-K>.json` as a
  gap-free receipt, move `snapshots/<12-digit-K>-<attempt_id>.sqlite` via `rename` into
  `snapshots/.trash/`, execute `sync_dir(snapshots/)`, unlink from `snapshots/.trash/`,
  and execute `sync_dir(snapshots/.trash/)`.
- Expired lease files (`(fs_now_ms - mtime_ms(lease_file)) > lease.ttl_ms`) and stale
  unreferenced `.tmp-*` staging files (`commits/.tmp-*.json`, `snapshots/.tmp-*.sqlite`,
  `inbox/.tmp-*.json`, `locks/.tmp-*/`) strictly older than `grace_ms`
  (`(fs_now_ms - mtime_ms(path)) > grace_ms`) MUST be directly unlinked (followed by
  `sync_dir` on their containing directory).
  Format `f2.0` defines NO top-level `<store_dir>/.trash/` directory; two-phase
  `.trash/` directories exist ONLY at `snapshots/.trash/` and `blobs/.trash/`.
- **Final-name orphans (`snapshots/<N>-<attempt_id>.sqlite` without a manifest
  referencing them):** Because a live writer paused between `snapshots/` rename and
  `commits/` `link()` is indistinguishable on disk from an abandoned writer, destructive
  collection of final-name orphans (and any archival pruning of `commits/` receipts)
  REQUIRES **explicit quiescence (`quiescent=True`)** in `f2.0` (caller guarantees zero
  active writers or readers).
  Online GC (`quiescent=False`) MUST NOT delete final-name orphans.

### Optional `inbox/` Coalescing Envelope Contract

When used for bursty multi-writer batching, producers write immutable UTF-8 JSON
envelopes to `<store_dir>/inbox/<ulid>-<rand>.json` (`<ulid>` is a 26-char Crockford
Base32 ULID; `<rand>` is 8 lowercase hex chars) via
`inbox/.tmp-<uuid>.json -> sync_file -> rename` and `sync_dir(inbox/)`.

Envelope bounds and validation:

- Regular non-symlink file (`O_NOFOLLOW`), strictly **`<= 1 MiB` (`1048576` bytes)**,
  mode `0600`.
- Strict JSON root object with no duplicate keys and no unknown top-level keys: `id`,
  `created_at`, `producer`, `kind`, and `payload` (caller-defined JSON value).
- `id` MUST equal the filename stem `<ulid>-<rand>` (without `.json`).
- **Malformed envelopes:** Envelopes exceeding `1 MiB`, failing symlink/JSON/schema
  checks, or mismatching `id` vs.
  filename MUST NOT be silently discarded.
  By default, coalescing MUST fail closed; when quarantine mode is explicitly enabled by
  the caller, malformed envelopes are atomically moved via `rename` into
  `<store_dir>/inbox/.quarantine/<filename>-<uuid>.json` and reported in the batch
  result.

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

1. Read pending `inbox/*.json` files (ignoring `.tmp-*` and `.quarantine/`) in
   lexicographical filename order up to configured batch limits (`max_batch_envelopes`,
   RECOMMENDED default `1000`, and `max_batch_bytes`). Note that ULID lexicographical
   ordering provides deterministic ordering **per coalescing batch**, not strict global
   causal ordering across hosts with clock skew or late-arriving files.
2. Check pending envelope IDs against
   `fsqlite_inbox_applied(envelope_id TEXT PRIMARY KEY, applied_at TEXT NOT NULL)` in
   the current head snapshot:
   - **Fast-path idempotent unlink:** If every pending envelope in the batch is already
     recorded in `fsqlite_inbox_applied` (for example, crash recovery after CAS commit
     succeeded before inbox cleanup), unlink those already-applied `inbox/*.json` files
     directly without publishing an empty new snapshot generation.
3. Otherwise, inside one staged local snapshot transaction, ensure
   `fsqlite_inbox_applied` exists, skip any already-present envelope IDs, apply new
   envelopes deterministically, insert their IDs into `fsqlite_inbox_applied`, and
   optionally prune rows in `fsqlite_inbox_applied` older than the configured retention
   window (RECOMMENDED default 7 days, strictly greater than maximum replay/recovery
   lag) ONLY for envelopes already confirmed absent from `inbox/`.
4. Publish the staged snapshot using the standard irrevocable `link()` CAS protocol.
5. ONLY after the CAS commit succeeds, unlink the consumed `inbox/<ulid>-<rand>.json`
   files and execute `sync_dir(inbox/)`.

### `seal(dest)` on `snapshot` Stores

`SnapshotStore.seal(dest)` MUST enforce the identical destination non-existence,
ancestor `(st_dev, st_ino)` containment (including filesystem root), `0700` staging
subdirectory + `0600` staged file creation, `PRAGMA quick_check == "ok"`, distinct
`PRAGMA foreign_key_check` reporting, `PRAGMA journal_mode == "delete"`, `sync_file`,
create-only `link(staged, dest)`, `sync_dir(dest_parent)`, and `"export_scope":
"database-only"` / `"has_external_blobs"` rules as `wal` `seal(dest)`. It MUST acquire a
reader lease via Pin-Then-Revalidate on head generation `H` and verify `sha256` and
`bytes` of `snapshots/<snapshot>` before staging the sealed export.

## Directory Lock Contract

Coarse directory locks live under `<store_dir>/locks/<name>.lock/` where `<name>` MUST
match `^[a-z0-9][a-z0-9._-]{0,63}$`. `DirLock` MUST NOT use `flock(2)`.

### Advisory Classification and Quiescence Rule

`DirLock` is explicitly an **advisory coordination lock**, NOT a strict fencing lock.
Because POSIX filesystems cannot atomically fence a suspended remote holder out of
unrelated mutable paths after TTL takeover, `fsqlite` MUST NEVER rely on `DirLock` TTL
takeover alone for strict mutual exclusion over unfenced mutable resources.
Destructive maintenance and offline garbage collection (`CasBlobs` GC on authoritative
stores, `snapshot` final-name orphan GC, offline receipt archival) MUST require
**explicit quiescence (`quiescent=True`)** unless the protected resource enforces its
own atomic monotonic fence (such as SQLite’s local `BEGIN IMMEDIATE` write lock or
create-only `link(2)` publication).

### `owner-<token>.json` Schema and Cross-Language Wire Identity

Each lock acquisition generates a unique lowercase UUIDv4 `<token>` and writes its
ownership metadata to `owner-<token>.json` (`<= 16384` bytes, mode `0600`, `O_NOFOLLOW`,
strict JSON with no duplicate keys and no unknown fields):

| Field | JSON Type | Normative Wire Contract |
| --- | --- | --- |
| `host` | `string` | Non-empty host identifier (`uname -n` / `gethostname`). |
| `boot_id` | `string \| null` | Lowercased canonical UUID identifying the OS boot session: on **Linux**, trimmed lowercased `/proc/sys/kernel/random/boot_id`; on **macOS**, trimmed lowercased `sysctlbyname("kern.bootsessionuuid")` (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`); `null` if unavailable. |
| `pid_namespace` | `string \| null` | On **Linux**, decimal inode string parsed from `readlink("/proc/self/ns/pid")` (for example, `"4026531836"` from `pid:[4026531836]`); on **macOS**, `null`. |
| `pid` | `integer` | Exact JSON positive OS process ID (`>= 1`). |
| `pid_start` | `integer \| null` | Exact JSON integer process start time in the unit declared by `pid_start_unit`: on **Linux**, field 22 (`starttime`) of `/proc/<pid>/stat` parsed strictly AFTER the last `')'` character (handling process `comm` names with spaces or parentheses); on **macOS**, `kp_proc.p_starttime` (`struct timeval`) from `KERN_PROC_PID` encoded as exact integer microseconds `tv_sec * 1_000_000 + tv_usec`; `null` if unavailable. |
| `pid_start_unit` | `string \| null` | `"linux_jiffies"` (Linux field 22 ticks), `"darwin_epoch_us"` (macOS integer microseconds), or `null`. MUST be non-null if and only if `pid_start` is non-null. |
| `token` | `string` | Lowercase UUIDv4 identical to `<token>` in the `owner-<token>.json` filename. |
| `created_at` | `string` | RFC 3339 UTC timestamp of initial acquisition. |
| `heartbeat_at` | `string` | RFC 3339 UTC timestamp updated periodically by the holder. |
| `ttl_ms` | `integer` | Exact JSON positive cross-host stale timeout in milliseconds (`>= 1000`, RECOMMENDED default `60_000`). |
| `intent` | `object \| null` | Optional initialization intent object (`store_id`, `format`, `engine`, `durability`, `blobs_mode`, `app_id`); REQUIRED for `locks/init.lock/`, `null` or omitted for other locks. |

### Atomic Publication, Heartbeat, Compare-and-Delete Release, and Reclaim

1. **Atomic non-empty directory publication (acquire):**
   - Create staging directory `<store_dir>/locks/.tmp-<token>/` (mode `0700`).
   - Write `<store_dir>/locks/.tmp-<token>/owner-<token>.json` (`0600`), execute
     `sync_file`, close, and execute `sync_dir("locks/.tmp-<token>")`.
   - Publish atomically via **`rename("locks/.tmp-<token>", "locks/<name>.lock")`** and
     execute `sync_dir("locks/")`.
   - Because POSIX `rename(dirA, dirB)` fails atomically with `ENOTEMPTY` or `EEXIST`
     whenever `dirB` is a non-empty directory, and succeeds cleanly if `dirB` does not
     exist or is an empty leftover directory, every published lock directory is born
     non-empty with its owner token file intact.
2. **Heartbeat:** The holder refreshes liveness by calling
   `utimensat(AT_FDCWD, "locks/<name>.lock/owner-<token>.json", [UTIME_NOW, UTIME_NOW], AT_SYMLINK_NOFOLLOW)`
   (well below `ttl_ms / 2`). Because the path is scoped to `<token>`, a suspended
   holder’s heartbeat fails cleanly with `ENOENT` if reclaimed and can NEVER refresh a
   successor’s lock.
3. **Atomic compare-and-delete release:** The holder executes:
   - **`unlink("locks/<name>.lock/owner-<token>.json")`** (atomic conditional delete:
     removes ONLY this holder’s token file; returns `ENOENT` if already reclaimed, NEVER
     touching a successor’s `owner-<new_token>.json`).
   - **`rmdir("locks/<name>.lock")`**, ignoring `ENOTEMPTY` and `ENOENT` (if a successor
     already published into the directory, `rmdir` safely leaves it intact).
   - `sync_dir("locks/")`.
4. **Stale determination (when `rename` returns `EEXIST` or `ENOTEMPTY`):** Inspect
   `locks/<name>.lock/` for an entry matching
   `^owner-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json$`,
   parse it strictly, and verify `owner.token == <stale_token>` from the filename:
   - **Same-host dead-process proof (instant reclaim):** Applies ONLY when
     `owner.host == local_host`:
     - **Reboot proof (`local_locks == true` ONLY):** If **`local_locks == true`** AND
       BOTH `owner.boot_id` and `local_boot_id` are non-null AND
       `owner.boot_id != local_boot_id` -> proven dead (the sole local host rebooted).
       On shared or non-local mounts (`local_locks == false`), distinct live hosts,
       containers, or sandboxes routinely share a generic hostname with distinct kernel
       `boot_id` values; therefore when `local_locks == false`,
       `owner.boot_id != local_boot_id` MUST be treated as **inconclusive** (distinct or
       rebooted host) and MUST require cross-host `fs_now_ms` TTL expiry.
     - **Same-boot PID proof (valid on both local and shared mounts):** Else if BOTH
       `owner.boot_id` and `local_boot_id` are non-null and equal
       (`owner.boot_id == local_boot_id`), AND (on Linux) BOTH `owner.pid_namespace` and
       `local_pid_namespace` are non-null and equal:
       - Call `kill(owner.pid, 0)`: `ESRCH` -> proven dead.
         Return `0` or **`EPERM`** -> process is **ALIVE** (`EPERM` MUST NEVER be
         treated as dead).
       - If alive AND `owner.pid_start` is non-null AND `local_observed_pid_start` is
         non-null AND `owner.pid_start_unit == local_pid_start_unit` AND
         `owner.pid_start != local_observed_pid_start` -> proven dead (PID recycled).
     - **Incomparable or `null` identity rule:** Any `null` field,
       `owner.boot_id != local_boot_id` when `local_locks == false`, missing/mismatched
       `pid_namespace`, mismatched `pid_start_unit`, or unreadable `/proc/<pid>/stat` is
       inconclusive and MUST NEVER be treated as proof of death; fall back to cross-host
       filesystem-clock expiry.
   - **Cross-host expiry (filesystem clock):** When `owner.host != local_host` or
     same-host proof is inconclusive, treat as stale ONLY when
     **`(fs_now_ms - mtime_ms("locks/<name>.lock/owner-<stale_token>.json")) > owner.ttl_ms`**
     (equivalently
     `(fs_now - stat("locks/<name>.lock/owner-<stale_token>.json").st_mtime) * 1000 > owner.ttl_ms`),
     where `fs_now_ms` is measured from the store filesystem clock (NEVER local host
     wall clock minus `heartbeat_at`).
5. **Atomic compare-and-reclaim:** To reclaim a confirmed stale
   `owner-<stale_token>.json`, a contender MUST NOT `rename` or `rm -rf`
   `locks/<name>.lock` by pathname.
   Instead:
   - Execute **`unlink("locks/<name>.lock/owner-<stale_token>.json")`** (if another
     reclaimer already removed `<stale_token>` and a fresh owner entered with
     `<fresh_token>`, this `unlink` returns `ENOENT` and leaves `<fresh_token>`
     untouched).
   - Call `rmdir("locks/<name>.lock")` ignoring `ENOTEMPTY` and `ENOENT`.
   - Retry **`rename("locks/.tmp-<my_token>", "locks/<name>.lock")`** (POSIX `rename`
     guarantees at most one contender claims the lock).
6. **Wait polling and cleanup:** Contenders waiting on an active lock MUST poll with
   bounded jitter (RECOMMENDED `25 ms` to `250 ms`), checking caller deadlines
   (`LockTimeoutError`) and cancellation signals on every cycle.
   On timeout or error, remove `locks/.tmp-<my_token>/`.

## Hybrid Blobs Contract

Authoritative content-addressed blobs and evictable cache blobs MUST reside in separate
subtrees so cache keys and content hashes can never collide in the same pathname:

- **`blobs/cas/<h[0:2]>/<sha256>`:** Authoritative content-addressed blobs
  (`blobs_mode == "cas"`).
- **`blobs/cache/<shard>/<key>`:** Non-authoritative cache blobs
  (`blobs_mode == "cache"`).
- **`blobs/.tmp-<uuid>` and `blobs/.trash/`:** Unified staging files (`0600`) and
  two-phase deletion staging directory (`0700`).

### `CacheBlobs` (`blobs/cache/<shard>/<key>`)

- `<shard>` MUST match `^[0-9a-f]{2}$` (first 2 lowercase hex characters of
  `sha256(key)` or caller-supplied 2-hex bucket).
- `<key>` MUST be a single safe path segment matching `^[a-z0-9][a-z0-9._-]{0,199}$` (no
  leading dot, no path separators, no `..`).
- Writes stage to `<store_dir>/blobs/.tmp-<uuid>` (`0600`), execute durability barriers
  (when `durability == "authoritative"` or durable cache writes are requested), ensure
  `blobs/cache/<shard>/` exists (`0700`, syncing parents on creation), and publish via
  atomic `rename("blobs/.tmp-<uuid>", "blobs/cache/<shard>/<key>")` + `sync_dir`.
- Missing cache files MUST be treated as cache misses rather than store corruption.
  Optional SQLite freshness tables (`etag`, `expires_at`, `size_bytes`,
  `last_accessed_at`) MAY drive LRU or TTL eviction.

### `CasBlobs` (`blobs/cas/<h[0:2]>/<sha256>`)

Content-addressed blobs are immutable regular files stored at
`<store_dir>/blobs/cas/<H[0:2]>/<H>`, where `H` is the lowercase 64-hex SHA-256 of the
blob’s exact bytes.

#### Persisted Reference Registry (`fsqlite_blob_refs`)

Every store with `blobs_mode == "cas"` MUST maintain the versioned reference registry
inside SQLite (in `data.sqlite` for `wal`, and inside every committed snapshot database
for `snapshot`):

```sql
CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
    PRIMARY KEY (table_name, column_name)
);
```

- Callers MUST register, update, or remove `(table_name, column_name)` entries inside
  the SAME SQLite migration transaction that creates, alters, or drops those columns,
  ensuring every historical snapshot carries the exact registry valid for its schema.
- Independent CLIs and foreign-language runtimes discover live references strictly by
  reading `fsqlite.json.blobs_mode` and consulting `fsqlite_blob_refs` in every
  protected generation.
- **Fail-closed rule:** If `fsqlite_blob_refs` is missing, malformed, contains an
  unsupported `registry_version != 1`, or references a missing table/column in ANY
  protected database, `gc()` MUST abort immediately with **zero deletions**.

#### 3-Step Write-Ahead Blob / Pointer-Last Commit Protocol

1. **Stage and hash:** Stream blob bytes to `<store_dir>/blobs/.tmp-<uuid>` (`0600`)
   while computing SHA-256 `H` and exact byte length `L`. Execute `sync_file` on the
   open temp descriptor and close cleanly.
   `init()` pre-creates and durably syncs `blobs/`, `blobs/.trash/`, and `blobs/cas/`;
   writers MUST ensure `blobs/cas/<H[0:2]>/` (`0700`) exists (and recreate any missing
   directory in the `blobs/` -> `blobs/cas/` -> `blobs/cas/<H[0:2]>/` chain), executing
   `sync_dir` on its parent directory (`<store_dir>`, `blobs/`, and `blobs/cas/`)
   whenever creating a directory.
2. **Publish and establish durability on BOTH link and dedup paths:** Attempt
   `link("blobs/.tmp-<uuid>", "blobs/cas/<H[0:2]>/<H>")`. **RETAIN `blobs/.tmp-<uuid>`
   intact until after Step 3 completes.**
   - **On `link() == 0`:** Execute `sync_dir("blobs/cas/<H[0:2]>")` AND
     `sync_dir("blobs/cas/")`. Proceed to Step 3.
   - **On `EEXIST` (deduplication hit):** Do NOT assume an earlier writer synced the
     target or its shard parent.
     Execute ALL of the following before Step 3:
     1. Open `blobs/cas/<H[0:2]>/<H>` with `O_RDONLY | O_NOFOLLOW` and verify via
        `fstat` that it is a regular non-symlink file.
        (If `ENOENT`, retry `link()`.)
     2. Verify exact byte length `== L` and full SHA-256 of the opened file `== H` (fail
        closed as `corrupt` on byte mismatch; never silently overwrite).
     3. Execute **`sync_file(target_fd)`** on the verified target and close it.
     4. Execute **`sync_dir("blobs/cas/<H[0:2]>")`** AND **`sync_dir("blobs/cas/")`** so
        both the blob entry and its shard directory entry are durably persisted before
        any SQLite pointer commits.
3. **Pointer-Last SQLite commit:** Execute the `wal` or `snapshot` transaction inserting
   the database row referencing `H`.
   - **Unconditional `wal` `BEGIN IMMEDIATE` re-link guard:** On EVERY `wal` store with
     `blobs_mode == "cas"`, writers MUST unconditionally verify inside Step 3’s
     `BEGIN IMMEDIATE` transaction BEFORE `COMMIT` that
     `lstat("blobs/cas/<H[0:2]>/<H>")` exists (regular file, non-symlink); if `ENOENT`
     (for example, swept by optional online `wal` GC before entering `BEGIN IMMEDIATE`),
     immediately re-link from the retained `blobs/.tmp-<uuid>`, execute
     `sync_dir("blobs/cas/<H[0:2]>")`, and then commit.
     Making this check unconditional for all `wal` `CasBlobs` writes eliminates any
     unpersisted writer toggle ambiguity.
   - ONLY after Step 3 commits durably (or fails terminally), unlink
     `blobs/.tmp-<uuid>`.

#### Safe `CasBlobs` Mark-and-Sweep GC Contract

- **Default mode (Quiescent GC, `quiescent=True`):** Authoritative `CasBlobs` GC on BOTH
  `wal` and `snapshot` stores REQUIRES explicit quiescence (`quiescent=True`) by default
  (no active writers or readers).
  Under `locks/gc.lock/`:
  1. Validate `fsqlite_blob_refs` in the live `wal` database or in EVERY protected
     snapshot returned by `list_protected_snapshots()`. Abort with zero deletions on any
     missing, unreadable, or unsupported metadata.
  2. Collect the complete union of non-null SHA-256 hashes referenced by all registered
     `(table_name, column_name)` columns across all protected databases.
  3. Walk `blobs/cas/<xx>/<sha256>` across all 256 hex shards: move any unreferenced
     blob via `rename` to `blobs/.trash/<sha256>-<uuid>`, execute
     `sync_dir("blobs/cas/<xx>")`, then unlink from `blobs/.trash/` and execute
     `sync_dir("blobs/.trash/")`. Directly unlink any leftover `blobs/.tmp-*` staging
     files and execute `sync_dir("blobs/")`.
- **Optional `wal`-only online mode (`quiescent=False`, opt-in):** Permitted ONLY on
  `wal` stores (`quiescent=True` remains the default for authoritative `CasBlobs` GC).
  Optional online `wal` GC protects **ONLY blobs opened inside an active SQLite WAL read
  transaction** (`wal` stores have no reader lease files; hashes copied out of a closed
  read transaction and opened later are NOT protected by online `wal` GC, and callers
  requiring post-transaction blob access MUST use `quiescent=True` GC or open blobs
  before ending the read transaction):
  1. Acquire `locks/gc.lock/` and perform an initial unlocked candidate scan to identify
     potentially unreferenced hashes.
  2. Enter `BEGIN IMMEDIATE` on `data.sqlite`, validate `fsqlite_blob_refs`, re-verify
     inside that serialized write transaction that each candidate hash `<H>` is STILL
     unreferenced in SQLite, and atomically
     `rename("blobs/cas/<xx>/<H>", "blobs/.trash/<H>-<uuid>")` and
     `sync_dir("blobs/cas/<xx>")` BEFORE releasing `BEGIN IMMEDIATE`. (Serializing final
     eligibility and move-to-trash inside `BEGIN IMMEDIATE` against Step 3’s
     unconditional `BEGIN IMMEDIATE` `lstat`+re-link check closes the concurrent
     dedup-writer and fresh-publisher races.)
  3. Defer final `unlink` of `blobs/.trash/<H>-<uuid>` (and `sync_dir("blobs/.trash/")`)
     until every SQLite WAL read transaction active prior to the move has closed, proven
     by a subsequent zero-busy `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0` and
     `checkpointed == log`) after the move commits.
     While inside an active WAL read transaction, if `blobs/cas/<xx>/<H>` returns
     `ENOENT`, the reader falls back to opening `blobs/.trash/<H>-*` (`O_NOFOLLOW`,
     regular file, SHA-256 verified against `H`), protecting readers of older WAL
     snapshots that open `<H>` inside that active read transaction.
- Online `CasBlobs` GC is NOT permitted on `snapshot` stores in `f2.0` (`quiescent=True`
  is REQUIRED).

### `ProjectionManifest` (`fsqlite_source_manifest`)

When caller-owned disk files are authoritative and SQLite stores a derived index
(`blobs_mode == "projection"`), implementations MUST maintain the reserved manifest
table:

```sql
CREATE TABLE IF NOT EXISTS fsqlite_source_manifest (
    rel_path TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    indexed_at TEXT NOT NULL
);
```

Normative indexing rules:

- **Normalized POSIX relative paths:** `rel_path` MUST use `/` separators with no
  leading `/`, no `.` or `..` segments, and no NUL bytes.
- **No-follow symlink default:** Source-tree traversal MUST NOT follow symlinks by
  default (`follow_symlinks=False`, verified via `lstat()` and `O_NOFOLLOW`).
- **1-second racy-mtime guard:** Walking the source tree MAY skip re-reading and
  re-hashing a file whose `(size_bytes, mtime_ns)` matches `fsqlite_source_manifest`
  ONLY when `fs_now_ns - mtime_ns >= 1_000_000_000` (at least 1 second has elapsed since
  modification, preventing missed same-second same-size edits).
  Files modified within the last 1 second MUST be re-read and re-hashed.
- **Pre/post `stat` stability loop:** For every new, modified, or racy-mtime file:
  1. Open the file with `O_RDONLY | O_NOFOLLOW` and record pre-read `fstat(fd)` tuple
     `(st_dev, st_ino, st_size, st_mtime_ns)` (verifying regular file).
  2. Read exact file bytes from `fd`, computing `content_sha256` AND building derived
     domain/FTS5 records strictly from those exact in-memory/streamed bytes (never
     re-opening the path for indexing).
  3. Execute post-read `lstat(path)` and `fstat(fd)` and assert that
     `(st_dev, st_ino, st_size, st_mtime_ns)` STILL matches the pre-read tuple AND
     `len(bytes_read) == st_size`.
  4. If the file changed or was replaced mid-read, retry up to a bounded retry count
     (RECOMMENDED `max_file_retries = 3`). If still unstable after retries, fail closed
     (or defer the file with an explicit diagnostic) without committing a mismatched
     digest or partial derived rows.
  5. Commit derived domain/FTS5 updates, `fsqlite_source_manifest` upserts, and
     deletions of removed `rel_path` entries atomically inside one `BEGIN IMMEDIATE` (or
     staged `snapshot`) transaction.

## Conformance Requirements

Every conforming `fsqlite` implementation (Python, TypeScript, and Rust) MUST pass the
complete language-neutral black-box conformance suite (`conformance/`). At minimum, the
suite MUST verify all categories and schedules below with identical normalized `--json`
outputs, error codes, and exit codes:

| Category | Required Black-Box Verification Vectors and Schedules |
| --- | --- |
| **1. Strict JSON, recognition, and error taxonomy** | Shared raw-byte fixtures for duplicate object keys (`{"format":"f3.0","format":"f2.0"}`), non-integer `app_id` encodings (`"1179865420"`, `1179865420.0`, `1.17986542e9`), unknown fields in `f2.0`, UTF-8 BOM, symlink/`>64 KiB` `fsqlite.json` (`invalid`, `4`), unknown `format` (`unsupported`, `4`), symlinked `<dir>` resolved via `stat(<dir>)`, orphaned baseline (`data.sqlite`, `commits/000000000001.json`) without `fsqlite.json` (`in-flight`, `2`), present `fsqlite.json` with missing baseline (`corrupt`, `3`), and golden normalization of UUIDs, timestamps, paths, and every error code in the Error Taxonomy. |
| **2. Structural vs. deep verification** | Verify `recognize()` / `open()` / `info` report `depth: "structural"`, `checks.verified_checksums: false`, `checks.verified_sqlite_integrity: false`, reuse the in-process `(st_dev, st_ino)` connection, enforce mount-locality and SQLite `>= 3.51.3` gates on `wal` BEFORE opening SQLite (header-only diagnostic reporting on `info`/`doctor`, fail-closed on `open()`/`validate()`), perform strictly read-only retry on superseded `snapshot` `ENOENT` (zero `leases/` or clock probes), and keep bytes read `O(1)` as store size scales (for example, 1 MiB vs. 100 MiB). Verify `validate [--deep] [--blobs]` (`validate(deep=True)`) reports `depth: "deep"`, checks full SHA-256 (and referenced `CasBlobs` with `--blobs`) and `PRAGMA quick_check`, and surfaces caller `PRAGMA foreign_key_check` rows distinctly in `checks.foreign_key_violations` without misclassifying them as `corrupt`. |
| **3. OS error propagation (`EACCES`) and Apple durability** | Mode-`000` `fsqlite.json` and unreadable directory MUST return `IoError` (`exit 1`, gated on non-root permission-bit enforcement). Darwin barrier fault injection verifying Python and Rust propagate `EIO`, `ENOSPC`, `EBADF`, `EACCES`, and `EROFS` immediately while falling back `F_FULLFSYNC -> F_BARRIERFSYNC -> fsync` ONLY on `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` for both files and directories; explicit verification gate for the Node.js libuv `fsyncSync` `EIO` gap prior to Phase 3 freeze. |
| **4. Mount topology, persistence, and cache relocation** | Linux hidden-child mount fixture (local `/mnt/sub` shadowed by NFS over-mount at `/mnt`) resolved via `statx(STATX_MNT_ID)` / visible parent-ID mount topology (including same-mount-point child over-mount traversal); octal-escaped mount paths; unverified `overlay` classified as `unknown` (fail-closed) unless verified local; `tmpfs`/`ramfs` (`local_locks=true, persistent=false`) accepted ONLY for `durability="cache"` and refused with `NonLocalMountError` for `durability="authoritative"` on BOTH `wal` and `snapshot`; macOS APFS/NFS/FUSE admission (including Node.js cached `/sbin/mount` lookup); nearest-existing-ancestor `realpath` relocation hash on non-existent symlinked paths; two processes with distinct `XDG_RUNTIME_DIR`/`TMPDIR` sharing via `FSQLITE_LOCAL_CACHE_ROOT`, strict `0700` `fstat` on `O_NOFOLLOW \| O_DIRECTORY`, surfaced `effective_path`/`relocated`/`sharing_scope`, and `:memory:` refused unless `allow_memory_fallback=True`. |
| **5. Initialization ownership and crash matrix** | Kill initializer at every boundary (after `init.lock`, after `data.sqlite` or gen-1 snapshot, before `fsqlite.json`); verify `in-flight` (`2`) vs. `corrupt` (`3`), `fsqlite_meta.store_id` binding, post-lock `fsqlite.json` re-check preventing a delayed loser (same or conflicting engine) from creating artifacts in a live store, `EEXIST` reconciliation on `data.sqlite`, `commits/000000000001.json`, and `fsqlite.json` preserving `store_id` equality on compatible resume, `blobs/` + `blobs/.trash/` + `blobs/cas/` (or `blobs/cache/`) pre-creation and `sync_dir` in `init()`, compatible resume vs. conflicting-option refusal (`IncompatibleStoreOptionsError` / `StoreAlreadyExistsError`), and resuming a racing loser after the winner has accepted application writes verifying zero corruption of winner data. |
| **6. `wal` version guard, transactions, threading, and `fork()`** | Verify linked SQLite `< 3.51.3` admission fails closed with `UnsupportedSqliteVersionError` against each binding’s actual linked SQLite; force post-callback conflict asserting single-invocation `write(fn)` runs `fn` once and raises `WriteConflictError` while opt-in `write_retryable(fn)` retries cleanly with one committed result; verify `SQLITE_LOCKED` fails immediately without backoff; hold a v1 handle through v2 migration asserting `NewerSchemaError` before callback entry on reads and writes; verify whole-callback thread ownership and immediate post-`fork()` handle rejection (`os.getpid()`) raising `HandleOwnershipError` (`HANDLE_OWNERSHIP_VIOLATION`, `exit 1`). |
| **7. `wal` guest reads, compaction, and `seal()`** | Live `read_only_guest()` with (a) empty `-wal` + concurrent `(0, 0) -> (1, 1)` + `TRUNCATE` checkpoint and (b) active `-wal` + concurrent checkpoint, permitting ONLY a committed pair or `GuestReadRequiresExportError`; WAL growth past `journal_size_limit` under a pinned reader verifying `compact(vacuum=False)` executes `PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` and reports partial `(busy, log, checkpointed)`, followed by reader release and `compact(vacuum=True)` verifying BOTH pre-`VACUUM` (crash safety) and post-`VACUUM` (concurrent window closure) `epoch` rotations, second `TRUNCATE` checkpoint, bounded `wal_bytes`, and `cached_projection` single-tx read + stable explicit primary keys; `seal(dest)` failing closed on existing, inside-store, symlink-into-store, and root-ancestor dests, staging `0600` inside `0700`, and reporting `export_scope` + `has_external_blobs`. |
| **8. `snapshot` irrevocable publication and `EEXIST` reconciliation** | Irrevocable-win schedule: from gen 42 (counter 0), Writer A links gen 43 (val 1) and pauses before post-link check; Writer B reads 43 and commits 44 (val 2); Writer A resumes, finishes `sync_dir`, returns 43 without deleting 43 or replaying; assert counter == 2 and pinned reader on 43 retains access. Test zombie ABA attempt against gap-free `commits/<K>.json` separately. Inject lost-reply `EEXIST` (own `attempt_id` finishes `sync_dir` and returns `N+1`), foreign `attempt_id` (cleans own artifacts only), unreadable destination, and post-link `sync_dir` failure (`CommitOutcomeUnknownError` preserving all files). Verify `schema_version` ceiling on every retry and manifest/DB `user_version` agreement. |
| **9. `snapshot` local staging, shared mounts, and retirement GC** | Verify zero shared-mount lock calls during mutable `snapshot` writes (local private SQLite staging) and fail-closed on `link(2)` `EOPNOTSUPP`. Two-host NFSv4.1 harness covering GC-gap-free forward probing (cached listing at leased gen 10 with head at 50), stale empty `readdir` probing `commits/000000000001.json`, and negative-lookup revalidation for `read_latest()` vs. `read()`. Retirement-grace and pin-then-revalidate schedules: reader selects yesterday’s head `K` and pauses while two rapid commits (`retain=2`) retire `K`, verifying grace starts at `commits/<K+1>.json` `mtime_ms` via `fs_now_ms`, post-pin `commits/<K+1>.json` retirement/safety-margin revalidation rejects late leases past `grace_ms - safety_margin` and retries head `H' > K`, GC aborts or re-scans `leases/` if scan-to-rename exceeds `safety_margin`, superseded `ENOENT` retries instead of reporting `corrupt`, expired leases and stale `.tmp-*` files are directly unlinked (no top-level `.trash/`), and final-name orphans are preserved online and swept only under `quiescent=True`. |
| **10. `inbox/` coalescing** | Concurrent producers appending envelopes; `<= 1 MiB`, `O_NOFOLLOW`, `id == filename stem`, malformed envelope fail-closed/quarantine, batch limit and `fsqlite_inbox_applied` pruning, and crash between CAS commit and unlink verifying fast-path idempotent unlink without publishing an empty generation. |
| **11. `DirLock` safety and cross-language wire identity** | Multi-process mutual exclusion via atomic non-empty `rename`; delayed double-reclaim race proving `unlink(owner-<stale_token>.json)` cannot touch a fresh successor; holder suspended past TTL proving stale release cannot remove successor’s lock; `owner.boot_id != local_boot_id` with matching `host` instant-reclaiming ONLY on `local_locks == true` while falling back to `fs_now_ms` TTL expiry on `local_locks == false`; shared golden vectors with nonzero-subsecond `darwin_epoch_us`, Linux `linux_jiffies` (with spaces and `)` in `comm`), `boot_id`, `pid_namespace`, `EPERM` alive, `null`/incomparable fallback to `fs_now_ms` TTL, and live cross-runtime contention before testing PID reuse. |
| **12. `CasBlobs` durability, GC, and `ProjectionManifest`** | Crash model pausing W1 after `link(H)` before `sync_dir(shard)` (and on new shard before `sync_dir(blobs/cas)`) while W2 hits `EEXIST`, verifying W2 syncs target bytes, shard, and `blobs/cas/` before pointer commit. Verify unconditional Step 3 `BEGIN IMMEDIATE` `lstat`+re-link guard on `wal` `CasBlobs` writes; pause GC after marking old `H` unreferenced while concurrent dedup writer, slow fresh publisher, and active WAL read-transaction blob reader operate, verifying zero lost blobs under quiescent default (`quiescent=True`) and optional `wal` online serialized mode (`quiescent=False`, protecting in-transaction blob opens). Cross-language GC after publisher exit with 1 live hash, 1 orphan, and malformed/missing `fsqlite_blob_refs` (must delete zero blobs), plus `blobs/cas/` vs. `blobs/cache/` separation and unified `blobs/.tmp-<uuid>` / `blobs/.trash/` paths. `ProjectionManifest` mid-read replacement stability retry loop, 1 s racy-mtime re-hash guard, POSIX relative paths, and no-follow symlinks. |
| **13. Cross-language round-trips** | Matrix of `init -> write -> read -> validate -> compact/gc -> seal` across Python, TypeScript, and Rust on shared `wal`, `snapshot`, `DirLock`, `CasBlobs`, and `ProjectionManifest` stores verifying identical SQLite rows, manifests, exit codes, and normalized CLI `--json` outputs. |

## References

- [System Architecture](architecture.md)
- [Core Principles, Goals, and Guidelines](design-principles.md)
- [Polyglot Engineering Guidelines](polyglot-guidelines.md)
- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
