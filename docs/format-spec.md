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
  Internal file opens (`fsqlite.json`, `init.intent.json`, `data.sqlite`, manifests,
  snapshots, lock owner files, blobs, and inbox envelopes) MUST refuse symlinks
  (`O_NOFOLLOW` or `lstat()` regular-file verification).
- **Modes and permissions:** Store directories, subdirectories, lock directories, and
  private temporary directories MUST be created with mode `0700` (owner
  read/write/execute only).
  Store files, staging files, manifests, leases, lock owner files, and blobs MUST be
  created with mode `0600` (owner read/write only).

### Strict JSON Acceptance Rules

To guarantee identical cross-language recognition and parsing across Python, TypeScript,
and Rust, ALL `f2.0` JSON files (`fsqlite.json`, `init.intent.json`,
`commits/<12-digit>.json`, `locks/<name>.lock/owner-<token>.json`, and
`inbox/<ulid>-<rand>.json`) MUST satisfy every rule below:

1. **Regular non-symlink bounded read:** Open with `O_NOFOLLOW` (verifying regular file
   via `fstat`). Enforce the per-artifact byte bound BEFORE parsing (`<= 65536` bytes
   for `fsqlite.json`, `<= 16384` bytes for `init.intent.json`, commit manifests, and
   lock owner files, and `<= 1048576` bytes for inbox envelopes).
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
   when `format == "f2.0"`, `init.intent.json`, commit manifests, lock owner files, and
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
  init.intent.json                   # Immutable transient init intent (<= 16 KiB, removed only after fsqlite.json sync)
  data.sqlite                        # Primary SQLite WAL database
  data.sqlite-wal                    # SQLite-managed WAL sidecar (transient)
  data.sqlite-shm                    # SQLite-managed SHM index (transient)
  locks/                             # Advisory DirLock directory
    init.lock/                       # Transient initialization coordination lock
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
  init.intent.json                   # Immutable transient init intent (<= 16 KiB, removed only after fsqlite.json sync)
  commits/                           # Immutable gap-free CAS commit manifests (from gen 1)
    <12-digit>.json                  # Committed manifest / receipt (<= 16 KiB)
    .tmp-<attempt_id>.json           # Staging manifest before link(2)
  snapshots/                         # Immutable published SQLite files
    <12-digit>-<attempt_id>.sqlite   # Committed snapshot file
    .tmp-<attempt_id>.sqlite         # Staging file on destination mount
    .trash/                          # Two-phase deletion staging directory
  leases/                            # Reserved for future online-GC protocols (unused in f2.0)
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

### Initialization Ownership, Immutable `init.intent.json`, and Create-Only Publication

Store initialization MUST persist an immutable, create-only initialization intent at
`<store_dir>/init.intent.json` **independent of `locks/init.lock/`** BEFORE creating or
modifying any shared payload path (`data.sqlite`, `commits/`, `snapshots/`, `inbox/`,
`blobs/`, `fsqlite.json`). Separating durable intent (`init.intent.json`) from transient
lock ownership (`locks/init.lock/`) guarantees that even if a first initializer crashes
and a second initializer reclaims `locks/init.lock/` and crashes before completing, the
original `store_id`, `engine`, `durability`, `blobs_mode`, `schema_version`, and
`attempt_id` remain intact on disk until `fsqlite.json` is durably synced.

#### `init.intent.json` Schema

`<store_dir>/init.intent.json` MUST be a UTF-8 JSON object (`<= 16384` bytes, mode
`0600`, `O_NOFOLLOW`, Strict JSON Acceptance Rules, no unknown keys):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `format` | `string` | MUST equal `"f2.0"`. |
| `store_id` | `string` | Canonical lowercase UUIDv4 string immutable for the store lifetime. |
| `engine` | `string` | MUST be `"wal"` or `"snapshot"`. |
| `durability` | `string` | MUST be `"authoritative"` or `"cache"`. |
| `blobs_mode` | `string` | MUST be `"none"`, `"cache"`, `"cas"`, or `"projection"`. |
| `app_id` | `integer` | MUST be the exact JSON integer `1179865420` (`0x4653514C`). |
| `schema_version` | `integer \| null` | Exact JSON 32-bit signed integer requested by the initializer, or `null` if unspecified. |
| `attempt_id` | `string` | Canonical lowercase UUIDv4 identifying the originating initialization attempt. |
| `created_at` | `string` | Valid RFC 3339 UTC timestamp ending in `Z`. |

`init.intent.json` MUST be created strictly via create-only publication
(`init.intent.json.tmp.<uuid>` -> `sync_file` ->
`link("init.intent.json.tmp.<uuid>", "init.intent.json")` -> `unlink` temp ->
`sync_dir(<store_dir>)`, or `O_CREAT | O_EXCL` with `sync_file` and
`sync_dir(<store_dir>)`). It MUST NEVER be overwritten or deleted during lock reclaims
or crash recovery, and MUST be unlinked (`unlink("<store_dir>/init.intent.json")`
followed by `sync_dir(<store_dir>)`) **ONLY AFTER** `<store_dir>/fsqlite.json` has been
linked and durably synced via `sync_dir(<store_dir>)`.

#### Initialization and Recovery Sequence

1. **Pre-check existing store (with mandatory adoption sync barriers):** If
   `<store_dir>/fsqlite.json` already exists:
   - Non-idempotent `init()` MUST fail closed with `StoreAlreadyExistsError` (`exit 1`)
     without modifying any file.
   - Idempotent `open_or_create()` MUST parse and validate `fsqlite.json`:
     - If any requested option (`engine`, `durability`, `blobs_mode`, `app_id`)
       conflicts with the existing descriptor (or if `schema_version` ceiling is
       violated), fail closed with `StoreConfigConflictError` (`STORE_CONFIG_CONFLICT`,
       `exit 1`) (or `NewerSchemaError` if `PRAGMA user_version > schema_version`).
     - If all options match, verify the baseline payload’s `fsqlite_meta.store_id` (and
       for `snapshot`, verify HEAD / generation-1 snapshot SHA-256 against its commit
       manifest), AND unconditionally execute `sync_dir(snapshots/)` +
       `sync_dir(commits/)` (for `snapshot`) and `sync_dir(<store_dir>)` (for both `wal`
       and `snapshot`, covering `data.sqlite` and `fsqlite.json`) BEFORE returning
       success. (This prevents a concurrent `open_or_create()` from returning success
       after another initializer linked `fsqlite.json` but before directory durability
       completed.)
2. **Acquire advisory `locks/init.lock/` and execute mandatory post-lock re-check:**
   Ensure `<store_dir>` (`0700`) and `<store_dir>/locks/` (`0700`) exist (syncing
   parents on creation).
   Acquire `locks/init.lock/` using the atomic `DirLock` publication protocol (defined
   under Directory Lock Contract below) BEFORE publishing `init.intent.json` or creating
   any shared payload name.
   **IMMEDIATELY after acquiring `locks/init.lock/`**:
   - **Re-check `<store_dir>/fsqlite.json`:** If `fsqlite.json` now exists (a racing
     winner completed initialization between Step 1 and Step 2), release
     `locks/init.lock/` cleanly (compare-and-delete plus `sync_dir(locks/)`) without
     creating or modifying any files, then apply Step 1 (including the mandatory
     baseline verification and directory sync barriers before returning from
     `open_or_create()`).
   - **Inspect `<store_dir>/init.intent.json`:**
     - **If `init.intent.json` exists:** Parse it strictly (`O_NOFOLLOW`, `<= 16 KiB`,
       Strict JSON Acceptance Rules; fail closed with `CorruptStoreError` or `IoError`
       if malformed or unreadable).
       - For strict `init()`: release `locks/init.lock/` cleanly and fail closed with
         `StoreAlreadyExistsError` (`exit 1`) without modifying or removing
         `init.intent.json`.
       - For idempotent `open_or_create()`: verify ALL caller options (`engine`,
         `durability`, `blobs_mode`, `schema_version`, `app_id`) against
         `init.intent.json`. On ANY mismatch, release `locks/init.lock/` cleanly and
         fail closed with **`StoreConfigConflictError`** (`STORE_CONFIG_CONFLICT`,
         `exit 1`) without mutating or deleting `init.intent.json` or any baseline
         files. On full match, adopt `init.intent.json.store_id` and proceed to Step 4
         while keeping `init.intent.json` intact.
     - **If `init.intent.json` is absent:** Check `<store_dir>` for pre-existing
       orphaned baseline artifacts (`data.sqlite`, `commits/`, `snapshots/`,
       `commits/000000000001.json`). If ANY exist without `fsqlite.json` or
       `init.intent.json`, release `locks/init.lock/` cleanly and fail closed
       (`StoreAlreadyExistsError` for strict `init()`; `CorruptStoreError` for
       `open_or_create()` because original `durability`/`schema_version` intent cannot
       be proven). Otherwise, generate a fresh `store_id` (UUIDv4) and `attempt_id`
       (UUIDv4), publish `<store_dir>/init.intent.json` via create-only `link()` (or
       `O_CREAT | O_EXCL`), and execute `sync_dir(<store_dir>)` BEFORE creating any
       engine directory, blob directory, or payload file.
       (If `link()` returns `EEXIST`, unlink the temp file and re-run the
       existing-`init.intent.json` branch above.)
3. **Contention on `locks/init.lock/`:** If `locks/init.lock/` already exists:
   - If held by a live initializer, wait up to the caller’s deadline (`LockTimeoutError`
     if exceeded), then re-check `fsqlite.json` per Step 1.
   - If `locks/init.lock/` is confirmed stale and `fsqlite.json` is still absent:
     reclaim `locks/init.lock/` via atomic compare-and-reclaim, then immediately run
     Step 2’s mandatory post-lock re-check against `fsqlite.json` and the surviving
     immutable `<store_dir>/init.intent.json`.
4. **Pre-create blob directories and publish or adopt engine baseline via create-only
   `link()`:**
   - **Pre-create `blobs/` directories (`blobs_mode` in `{"cas", "cache"}`):** Whenever
     `blobs_mode` is `"cas"` or `"cache"`, pre-create (`0700`) and durably sync parent
     directories for `<store_dir>/blobs/` (`sync_dir(<store_dir>)`),
     `<store_dir>/blobs/.trash/` (`sync_dir(blobs/)`), and `<store_dir>/blobs/cas/`
     (when `blobs_mode == "cas"`) or `<store_dir>/blobs/cache/` (when
     `blobs_mode == "cache"`) (`sync_dir(blobs/)`) before publishing `fsqlite.json`.
   - **For `wal` stores:**
     - **If `data.sqlite` already exists (crash adoption path):** Verify the 100-byte
       SQLite header (`application_id == 1179865420`), `PRAGMA quick_check == "ok"`,
       `fsqlite_meta` (`format == "f2.0"`, `store_id == intent.store_id`,
       `engine == "wal"`, `blobs_mode == intent.blobs_mode`), `fsqlite_revision` row
       `id = 1`, and `PRAGMA user_version` (matching `intent.schema_version` if
       non-null). On mismatch or corruption, release `locks/init.lock/` cleanly and fail
       closed (`CorruptStoreError`, `exit 3`). On match, unconditionally execute
       `sync_file` on `data.sqlite` and `sync_dir(<store_dir>)` BEFORE proceeding to
       Step 5.
     - **If `data.sqlite` is absent:** Initialize `<store_dir>/data.sqlite.tmp.<uuid>`
       (`0600`) with `PRAGMA application_id = 1179865420;`, `PRAGMA user_version` (when
       `intent.schema_version` is non-null), `fsqlite_meta` (carrying
       `intent.store_id`), `fsqlite_revision` (`id = 1, epoch = <uuidv4>, revision = 0,
       vacuum_state = 0`), and `fsqlite_blob_refs` (when `blobs_mode == "cas"`). Close
       SQLite cleanly (no orphan sidecars), execute `sync_file`, and publish via
       **create-only
       `link("<store_dir>/data.sqlite.tmp.<uuid>", "<store_dir>/data.sqlite")`**
       followed by `unlink` of the temp file and `sync_dir(<store_dir>)`.
       Implementations MUST NOT use `rename()` to publish `data.sqlite`.
       - **On `EEXIST`:** Unlink ONLY `<store_dir>/data.sqlite.tmp.<uuid>` without
         touching the existing `data.sqlite`. Re-check `fsqlite.json` (if present,
         release `locks/init.lock/` cleanly and apply Step 1). Otherwise adopt existing
         `data.sqlite` using the verification + `sync_file` + `sync_dir(<store_dir>)`
         path above (failing closed with `StoreAlreadyExistsError` for strict `init()`
         or `CorruptStoreError` on mismatch/invalid baseline).
   - **For `snapshot` stores (explicit branches on BOTH sides of the generation-1
     link):** Create `commits/` and `snapshots/` (`0700`) with `sync_dir(<store_dir>)`.
     - **Branch A (`commits/000000000001.json` already exists, adoption path):**
       Strictly parse `commits/000000000001.json` (`O_NOFOLLOW`, `<= 16 KiB`), verify
       `version == 1`, `parent_snapshot == null`, `store_id == intent.store_id`, valid
       `snapshot` filename, regular non-symlink `snapshots/<snapshot>` matching exact
       `bytes` and full SHA-256 `manifest.sha256`,
       `PRAGMA application_id == 1179865420`, `PRAGMA quick_check == "ok"`,
       `fsqlite_meta` matching `intent` (`format`, `store_id`, `engine == "snapshot"`,
       `blobs_mode`), and `manifest.schema_version == PRAGMA user_version` (matching
       `intent.schema_version` if non-null).
       Unconditionally execute `sync_file` on `snapshots/<snapshot>`,
       **`sync_dir(snapshots/)`**, and **`sync_dir(commits/)`** BEFORE proceeding to
       Step 5. On any mismatch or corruption, release `locks/init.lock/` cleanly and
       fail closed (`CorruptStoreError`, `exit 3`, or `IoError`, `exit 1`).
     - **Branch B (`commits/000000000001.json` is absent, fresh or pre-link crash
       path):** While `locks/init.lock/` is held and `commits/000000000001.json` is
       confirmed absent, any unlinked/orphaned `snapshots/000000000001-*.sqlite`,
       `snapshots/.tmp-*.sqlite`, or `commits/.tmp-*.json` from an earlier crashed
       attempt MAY be unlinked (followed by `sync_dir`). Generate a fresh attempt UUIDv4
       `<my_attempt_id>` (or use `intent.attempt_id` on the initial attempt, never
       reusing a different attempt’s snapshot filename), build the generation-1 database
       locally (with `PRAGMA application_id = 1179865420;`, `PRAGMA user_version` when
       `intent.schema_version` is non-null, `fsqlite_meta` carrying `intent.store_id`,
       and `fsqlite_blob_refs` when `blobs_mode == "cas"`), transfer and `sync_file` to
       `snapshots/<my_snapshot>` (`000000000001-<my_attempt_id>.sqlite`) +
       `sync_dir(snapshots/)`, write and `sync_file` `commits/.tmp-<my_attempt_id>.json`
       (`parent_snapshot: null`, `store_id: intent.store_id`), and publish via
       create-only
       `link("commits/.tmp-<my_attempt_id>.json", "commits/000000000001.json")`:
       - **On `link()` success:** Execute `sync_dir(commits/)` (on failure, preserve ALL
         files and raise `CommitOutcomeUnknownError(attempt_id=my_attempt_id,
         version=1)`), then unlink `commits/.tmp-<my_attempt_id>.json`.
       - **On `EEXIST` or ambiguous error / lost RPC reply (`ETIMEDOUT`, `EIO`,
         `ESTALE`) linking `commits/000000000001.json`:** **Parse
         `commits/000000000001.json` FIRST** BEFORE unlinking ANY snapshot file, and
         compare `manifest.attempt_id`, `manifest.snapshot`, and `manifest.store_id`:
         - **Own attempt won (`manifest.attempt_id == my_attempt_id` AND
           `manifest.snapshot == my_snapshot` AND
           `manifest.store_id == intent.store_id`):** DO NOT unlink `my_snapshot`.
           Verify `snapshots/<my_snapshot>` SHA-256 and `sync_dir(snapshots/)`, execute
           `sync_dir(commits/)` (raising `CommitOutcomeUnknownError` on failure), unlink
           `commits/.tmp-<my_attempt_id>.json`, and proceed to Step 5.
         - **Proven other attempt won (`commits/000000000001.json` parses validly AND
           `manifest.attempt_id != my_attempt_id`):** Unlink ONLY this attempt’s own
           `commits/.tmp-<my_attempt_id>.json` and, strictly when
           `my_snapshot != manifest.snapshot`, unlink `snapshots/<my_snapshot>` (NEVER
           touching `commits/000000000001.json` or `snapshots/<manifest.snapshot>`).
           Re-check `fsqlite.json` (if present, release `locks/init.lock/` cleanly and
           apply Step 1). Otherwise validate and adopt the winning generation-1 baseline
           via Branch A above (including full SHA-256 verification,
           `sync_dir(snapshots/)`, and `sync_dir(commits/)`) before proceeding to Step 5
           (failing closed with `StoreAlreadyExistsError` for strict `init()`,
           `StoreConfigConflictError` on option conflict, or `CorruptStoreError` on
           invalid baseline).
         - **Unreadable, missing after ambiguous error, or inconsistent receipt:**
           **Preserve ALL files** (do NOT unlink `commits/.tmp-<my_attempt_id>.json` or
           `snapshots/<my_snapshot>`), release `locks/init.lock/` cleanly if still held,
           and raise **`CommitOutcomeUnknownError(attempt_id=my_attempt_id,
           version=1)`**.
5. **Publish `fsqlite.json` strictly LAST, then clean up `init.intent.json`:** Write
   serialized `fsqlite.json` (matching `intent.store_id`, `intent.engine`,
   `intent.durability`, `intent.blobs_mode`, `intent.app_id`) to
   `<store_dir>/fsqlite.json.tmp.<uuid>` (`0600`), execute `sync_file` and close, call
   create-only `link("<store_dir>/fsqlite.json.tmp.<uuid>", "<store_dir>/fsqlite.json")`
   (NEVER `rename()`), and unlink the temp file regardless of outcome:
   - **On `link()` success:** Execute **`sync_dir(<store_dir>)`** FIRST (making
     `fsqlite.json` durable).
     **ONLY AFTER** `sync_dir(<store_dir>)` succeeds, unlink
     `<store_dir>/init.intent.json` (ignoring `ENOENT`), execute a second
     `sync_dir(<store_dir>)`, and release `locks/init.lock/` cleanly.
   - **On `EEXIST`:** Execute `sync_dir(<store_dir>)` (ensuring the winning
     `fsqlite.json` is durable), remove `<store_dir>/init.intent.json` +
     `sync_dir(<store_dir>)` ONLY after verifying the existing `fsqlite.json` is valid
     and durably synced, release `locks/init.lock/` cleanly without modifying
     `fsqlite.json`, and apply Step 1 (`StoreAlreadyExistsError` for strict `init()`;
     open existing store with baseline verification and sync barriers on matching
     options or raise `StoreConfigConflictError` on conflicting options for
     `open_or_create()`).
   - **On any other error:** Preserve `init.intent.json` and all baseline files, release
     `locks/init.lock/` cleanly (if still held by this token), and propagate the error.

## Store Recognition, Deep Verification, and Error Taxonomy

### Structural Recognition vs. Deep Verification

Implementations MUST separate fast structural recognition (`depth: "structural"`) from
deep cryptographic and B-tree verification (`depth: "deep"`), and MUST report `depth`
and explicit verification flags in all structured results so unchecked data is NEVER
presented as verified.

#### Fast Structural Recognition (`recognize()`, `open()`, `info`, `doctor`; `depth: "structural"`)

Structural recognition performs `O(1)` metadata checks whose bytes read do NOT scale
linearly with database or snapshot size.

**Mandatory pre-lock post-`fork()` guard (ALL path-based entry points):** Before
acquiring any process-global mutex, opening any file, or touching any SQLite connection,
EVERY path-based entry point (`open()`, `open_or_create()`, `recognize_store()` /
`recognize()`, `validate_store()` / `validate()`, `read_only_guest()`, `compact()`,
`gc()`, `seal()`) MUST verify the process-global connection registry’s
`creator_pid == os.getpid()` (`getpid(2)`). If the registry was initialized or populated
in a parent process before `fork()` (`creator_pid != os.getpid()`), the call MUST fail
closed immediately with **`HandleOwnershipError`** (`HANDLE_OWNERSHIP_VIOLATION`,
`exit 1`) without attempting to acquire any inherited mutex, touching any inherited
SQLite connection, or closing inherited file descriptors.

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
     initialization markers OR orphaned baseline files: `init.intent.json`,
     `init.intent.json.tmp.*`, `locks/init.lock/`, `fsqlite.json.tmp.*`, `data.sqlite`,
     `data.sqlite.tmp.*`, `commits/000000000001.json`, any `commits/<12-digit>.json`,
     `commits/.tmp-*.json`, `snapshots/<12-digit>-*.sqlite`, or
     `snapshots/.tmp-*.sqlite`.
     - If ANY initialization marker or orphaned baseline file is present without
       `fsqlite.json` -> **`in-flight` (`exit 2`)**.
     - Otherwise -> **`not-a-store` (`exit 4`)**.
   - Present: parse strictly -> may terminate immediately as `unsupported` (`exit 4`) or
     `invalid` (`exit 4`). (A leftover `init.intent.json` alongside a valid
     `fsqlite.json` and valid baseline is harmless post-crash cleanup and classifies as
     `healthy`.)
3. **Structural engine baseline check (valid `f2.0` descriptor):** Because
   `fsqlite.json` is published strictly LAST, any missing required engine baseline when
   `fsqlite.json` is present MUST classify as **`corrupt` (`exit 3`)** (never
   `in-flight`):
   - **For `engine == "wal"`:**
     - If `data.sqlite` is missing, a symlink, or not a regular file -> `corrupt`.
     - **In-process `fcntl` safety:** After passing the post-`fork()` guard above, if
       the current process already holds an open `wal` connection for `data.sqlite`’s
       `(st_dev, st_ino)` in the process connection registry, structural checks MUST
       reuse that open connection (never opening and closing a separate raw file
       descriptor or second SQLite library connection on the same inode).
     - **Pre-SQLite mount-locality and SQLite version gates:** Whenever no
       already-admitted in-process registry connection exists, `recognize()`, `open()`,
       `validate()`, `info`, and `doctor` MUST evaluate mount locality (`local_locks`,
       plus `persistent` when `durability == "authoritative"`) AND linked SQLite
       `>= 3.51.3` (unless an explicitly attested vendor backport was opted into) BEFORE
       opening `data.sqlite` in SQLite.
       If `local_locks == false` (or `durability == "authoritative"` with
       `persistent == false`) OR linked SQLite `< 3.51.3`, implementations MUST NEVER
       open `data.sqlite` in SQLite or create `-wal`/`-shm` sidecars:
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
       mismatch or SQLite format error (`SQLITE_CORRUPT`, `SQLITE_NOTADB`) -> `corrupt`
       (`exit 3`); any OS/I/O error (`SQLITE_IOERR`, `EACCES`, `EIO`, `ENOSPC`) ->
       `IoError` (`exit 1`).
   - **For `engine == "snapshot"`:**
     - `recognize()`, `info`, `validate()`, `read()`, and `read_latest()` MUST remain
       **100% read-only**: they MUST NOT create files in `leases/`, clock probe files in
       `locks/`, or any other files inside `<store_dir>`.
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
     - Because `f2.0` prohibits concurrent online deletion of committed snapshots, a
       missing HEAD snapshot `snapshots/<snapshot>` for current head `H` MUST ALWAYS
       classify as **`corrupt` (`exit 3`)**.
     - Concurrent `.tmp-*` staging files (or leftover `init.intent.json`) alongside a
       valid head `H` are normal live activity and classify as `healthy`.
4. If all structural checks pass -> **`healthy` (`exit 0`)**, reporting
   `"depth": "structural"` and `"checks": {"verified_checksums": false,
   "verified_sqlite_integrity": false, "verified_blobs": null,
   "foreign_key_violations": null, "present_snapshots": null,
   "reclaimed_snapshots": null}`.

#### Deep Verification (`validate(deep=..., blobs=...)` / CLI `validate [--deep] [--blobs]`; `depth: "deep"`)

CLI invocation is `fsqlite validate <dir> [--deep] [--blobs]`, corresponding to core API
`validate(path, deep=False, blobs=False)`. All four `(deep, blobs)` flag combinations
MUST obey this normative contract:

| `(deep, blobs)` | CLI Flags | Behavior and Admission | `depth` | `verified_checksums` | `verified_sqlite_integrity` | `verified_blobs` | `foreign_key_violations` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `(false, false)` | *(default)* | Fast Structural Recognition (`O(1)` only) | `"structural"` | `false` | `false` | `null` | `null` |
| `(true, false)` | `--deep` | Structural checks PLUS deep DB integrity, snapshot SHA-256 (on `snapshot`), `PRAGMA quick_check`, `PRAGMA foreign_key_check`, and mandatory `fsqlite_blob_refs` schema/target validation whenever `blobs_mode == "cas"` | `"deep"` | `true` (`snapshot`) / `null` (`wal`) | `true` | `false` (`blobs_mode == "cas"`) / `null` (otherwise) | `<count>` |
| `(true, true)` | `--deep --blobs` | Requires `blobs_mode == "cas"` (otherwise fails closed with `InvalidArgumentError` / `INVALID_ARGUMENT`, `exit 1`). Runs all `(true, false)` checks PLUS opens (`O_NOFOLLOW`, regular file) and hashes every CAS blob referenced by `fsqlite_blob_refs` | `"deep"` | `true` (`snapshot`) / `null` (`wal`) | `true` | `true` | `<count>` |
| `(false, true)` | `--blobs` *(without `--deep`)* | Rejected unconditionally with **`InvalidArgumentError`** (`INVALID_ARGUMENT`, `exit 1`: `--blobs` requires `--deep`) | `null` *(error)* | `null` | `null` | `null` | `null` |

Normative `validate(deep=True)` checks:

1. **OS/I/O error vs. corruption separation:** OS, permission, and filesystem I/O errors
   encountered during deep validation or `PRAGMA quick_check` (`SQLITE_IOERR`, `EACCES`,
   `EPERM`, `EIO`, `ENOSPC`, `EMFILE`, `ENFILE`) MUST propagate as operational
   **`IoError`** (`IO_ERROR`, `exit 1`) and MUST **NEVER** be downgraded or
   misclassified as `corrupt` (`exit 3`). Classify as `corrupt` (`exit 3`) ONLY on
   genuine format, header, `fsqlite_meta`, receipt, SHA-256, `fsqlite_blob_refs`,
   missing-payload, or SQLite integrity (`SQLITE_CORRUPT`, `SQLITE_NOTADB`, non-`"ok"`
   `PRAGMA quick_check` rows) failures.
2. **Gap-free receipts and snapshot checksums (`snapshot` engine):**
   - Verify gap-free `commits/000000000001.json .. commits/<12-digit-H>.json` receipts
     from generation `1` through head `H` (every receipt MUST parse strictly and match
     its `version`, `store_id`, and filename constraints; any gap or malformed receipt
     -> `corrupt`, `exit 3`).
   - Require HEAD snapshot `H` (`snapshots/<manifest_H.snapshot>`) to exist
     (`O_NOFOLLOW`, regular file), match exact `manifest_H.bytes`, pass full SHA-256
     verification against `manifest_H.sha256`, pass `fsqlite_meta` and
     `manifest_H.schema_version == PRAGMA user_version`, and pass
     `PRAGMA quick_check == "ok"`. A missing or damaged HEAD snapshot `H` is **ALWAYS
     `corrupt` (`exit 3`)**.
   - For historical generations `1 .. H-1`: verify exact `bytes`, full SHA-256,
     `fsqlite_meta`, `manifest.schema_version == PRAGMA user_version`, and
     `PRAGMA quick_check == "ok"` for **every still-present historical snapshot file**
     (any mismatch on a present historical snapshot -> `corrupt`, `exit 3`).
   - Treat absent historical snapshot payloads `snapshots/<K>-*.sqlite` for `K < H`
     (whose `commits/<K>.json` receipt is intact) as **legally reclaimed** by
     `gc(dry_run=False, quiescent=True)` and NEVER classify them as `corrupt`. Report
     `"present_snapshots": <count>` (counting HEAD plus all present historical
     snapshots) and `"reclaimed_snapshots": <count>` (counting absent historical
     snapshots in `1 .. H-1`) inside `"checks"` (and `null` for `wal` stores or
     structural checks).
3. **Mandatory CAS registry validation (`blobs_mode == "cas"`, with OR without
   `--blobs`):** Whenever `blobs_mode == "cas"`, `validate(deep=True)` MUST **ALWAYS**
   verify that `fsqlite_blob_refs` exists, matches the normative schema
   (`registry_version == 1`), and that every registered `(table_name, column_name)`
   actually exists in the validated database (`data.sqlite` on `wal`; HEAD and every
   present historical snapshot on `snapshot`). Missing `fsqlite_blob_refs`, unsupported
   `registry_version`, or a registered `(table_name, column_name)` referencing a missing
   table or column MUST classify as **`corrupt` (`exit 3`)** even when `--blobs` is NOT
   enabled.
4. **Optional referenced CAS blob hashing (`deep=True, blobs=True`):** Requires
   `blobs_mode == "cas"` (otherwise fail closed with `InvalidArgumentError`, `exit 1`).
   For every non-null SHA-256 hash referenced via `fsqlite_blob_refs` in `data.sqlite`
   (`wal`) or across HEAD and all present snapshots (`snapshot`), verify
   `blobs/cas/<h[0:2]>/<sha256>` exists (`O_NOFOLLOW`, regular file) and hashes to
   `<sha256>`. Any missing blob, non-regular file, or digest mismatch -> **`corrupt`
   (`exit 3`)** (OS permission/hardware error -> `IoError`, `exit 1`).
5. **SQLite structural integrity (`PRAGMA quick_check`):** Execute `PRAGMA quick_check;`
   on the target database(s) (`data.sqlite` for `wal`; HEAD and all present snapshots
   for `snapshot`). Each MUST return a single row `"ok"`; any non-`"ok"` diagnostic or
   `SQLITE_CORRUPT`/`SQLITE_NOTADB` -> `corrupt` (`exit 3`); any `SQLITE_IOERR` ->
   `IoError` (`exit 1`).
6. **Distinct foreign-key reporting (`PRAGMA foreign_key_check`):** Execute
   `PRAGMA foreign_key_check;` on `data.sqlite` (`wal`) or HEAD snapshot (`snapshot`)
   and report the violation count (and rows when requested) in the distinct
   `"checks.foreign_key_violations"` field.
   Caller-schema foreign-key violations MUST NEVER be misclassified as storage or file
   `corrupt` (`exit 3`) when SQLite B-tree integrity, headers, `fsqlite_meta`, and
   checksums are valid.

### Normative State and Exit-Code Table

| Recognition State / Outcome | CLI Exit Code | Meaning |
| --- | --- | --- |
| `healthy` | `0` | Valid `f2.0` store passing descriptor and engine checks at the requested `depth` |
| Operational / typed error | `1` | Any operational, admission, concurrency, lock, quiescence, transaction, schema, I/O, or CLI argument error listed in the Error Taxonomy below |
| `in-flight` | `2` | `fsqlite.json` is absent, but initialization markers (`init.intent.json`, `init.intent.json.tmp.*`, `locks/init.lock/`, `fsqlite.json.tmp.*`) or orphaned baseline files (`data.sqlite`, `commits/000000000001.json`, `.tmp-*`) are present |
| `corrupt` | `3` | Valid `f2.0` `fsqlite.json` exists, but required engine baseline is missing or header, `fsqlite_meta`, receipt, `fsqlite_blob_refs`, SHA-256, or `PRAGMA quick_check` invariants fail |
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

    VerifyEngine --> OperationalError: SQLITE_IOERR, EACCES, or EIO (exit 1)
    VerifyEngine --> Corrupt: Missing baseline, meta/header/receipt/blob_refs/checksum/quick_check failure (exit 3)
    VerifyEngine --> Healthy: All checks pass at requested depth (exit 0)
```

### Normative Error Taxonomy

Every language binding MUST expose typed error classes/variants with canonical machine
error codes and CLI exit-code mappings:

| Typed Error Name | Canonical `error.code` | CLI Exit Code | Normative Trigger |
| --- | --- | --- | --- |
| `NonLocalMountError` | `NON_LOCAL_MOUNT` | `1` | Authoritative `wal` on non-local (`local_locks=false`), volatile (`persistent=false`), or unknown mount; authoritative `snapshot` on volatile (`tmpfs`/`ramfs`) or unknown/unverified mount (allowed on qualified persistent shared mounts); or `wal` `cache` when all shared candidate local roots fail verification and neither `allow_private_fallback=True` nor `allow_memory_fallback=True` is set |
| `NewerSchemaError` | `NEWER_SCHEMA` | `1` | `PRAGMA user_version > handle.schema_version` observed on open, read, write, or snapshot retry |
| `StoreAlreadyExistsError` | `STORE_ALREADY_EXISTS` | `1` | Non-idempotent `init()` targeting an existing or already-initializing store |
| `StoreConfigConflictError` | `STORE_CONFIG_CONFLICT` | `1` | `open_or_create()` or initialization recovery requested with options (`engine`, `durability`, `blobs_mode`, `schema_version`, `app_id`) conflicting against existing `fsqlite.json` or immutable `init.intent.json` |
| `UnsupportedSqliteVersionError` | `UNSUPPORTED_SQLITE_VERSION` | `1` | Concurrent `wal` admission attempted on linked SQLite `< 3.51.3` without an explicitly verified vendor backport |
| `WriteConflictError` | `WRITE_CONFLICT` | `1` | Post-callback transaction conflict in single-invocation `write()`, exhausted retries in `write_retryable()`, or proven CAS race loss (`attempt_id` mismatch) |
| `CommitOutcomeUnknownError` | `COMMIT_OUTCOME_UNKNOWN` | `1` | Indeterminate snapshot CAS commit outcome (post-link `sync_dir` failure or unreadable/ambiguous `EEXIST` target); MUST include `attempt_id` and `version` in `details` |
| `TransactionAbortedError` | `TRANSACTION_ABORTED` | `1` | Guarded write `Tx` observed that SQLite terminated the owned transaction (`sqlite3_get_autocommit(db) != 0` / `!conn.in_transaction`), such as after a caught `OR ROLLBACK` clause or `RAISE(ROLLBACK)` trigger; subsequent SQL, revision bumps, and publication are refused |
| `ReadOnlyTransactionError` | `READ_ONLY_TRANSACTION` | `1` | Mutating DML or DDL attempted inside `read(fn)` / `read_latest(fn)` `ReadTx` (enforced via `PRAGMA query_only = ON` or `mode=ro`) |
| `QuiescenceRequiredError` | `QUIESCENCE_REQUIRED` | `1` | Destructive garbage collection (`gc(dry_run=False, quiescent=False)`) invoked without explicit `quiescent=True` (`--quiescent`) |
| `GuestReadRequiresExportError` | `GUEST_READ_REQUIRES_EXPORT` | `1` | `read_only_guest()` on a live `wal` store in a strictly read-only directory where coordinated SQLite reads are unavailable |
| `LockTimeoutError` | `LOCK_TIMEOUT` | `1` | Advisory `DirLock` acquisition or SQLite `BEGIN IMMEDIATE` acquisition exceeded caller deadline |
| `HandleOwnershipError` | `HANDLE_OWNERSHIP_VIOLATION` | `1` | Post-`fork()` inherited handle invocation OR path-based entry point (`open`, `open_or_create`, `recognize_store`, `validate_store`, `read_only_guest`, `compact`, `gc`, `seal`) observing `creator_pid != os.getpid()` on the connection registry; or cross-thread/concurrent access to a connection owned by an active callback |
| `InvalidArgumentError` | `INVALID_ARGUMENT` | `1` | Invalid API or CLI option combination (for example, `validate --blobs` without `--deep`, `validate --deep --blobs` on a store with `blobs_mode != "cas"`, or invalid `retain < 1`) |
| `IoError` | `IO_ERROR` | `1` | OS permission, hardware, or filesystem I/O error (`SQLITE_IOERR`, `EACCES`, `EPERM`, `EIO`, `ENOSPC`, `EMFILE`, `ENFILE`, `EOPNOTSUPP` on required `link(2)`) |
| `CorruptStoreError` | `CORRUPT_STORE` | `3` | Store corruption detected during recognition, deep validation, snapshot write base-copy verification, or quiescent GC pre-check (missing baseline/HEAD, `fsqlite_meta` mismatch, receipt gap, `fsqlite_blob_refs` invalidity, SHA-256 mismatch, or `PRAGMA quick_check` failure) |

### CLI `--json` Output Schemas and Golden Normalization Rules

#### Store Command JSON Envelope (`info`, `validate`, `stats`, `doctor`, `compact`, `gc`, `seal`)

Every store command emitting `--json` MUST emit a single UTF-8 JSON object to stdout
containing **every** top-level key below, setting unavailable fields explicitly to
**`null`** (implementations MUST NEVER omit unavailable keys so Python, TypeScript, and
Rust outputs match identically across all exit codes `0` through `4`):

| State / Exit Code | `ok` | `state` | `depth` | `descriptor` | `checks` | `error` |
| --- | --- | --- | --- | --- | --- | --- |
| `healthy` (`exit 0`) | `true` | `"healthy"` | `"structural"` or `"deep"` (or `null` for non-depth commands) | Valid `f2.0` descriptor object | All 6 keys populated (`boolean`/`integer`/`null` per `(deep, blobs)` table) | `null` |
| Operational error (`exit 1`) | `false` | `"error"` | Requested depth if known, else `null` | Parsed valid `f2.0` descriptor if reached, else `null` | All 6 keys explicitly `null` | `{"code": "<TAXONOMY_CODE>", "name": "<TypedError>", "message": "...", "details": {...}}` |
| `in-flight` (`exit 2`) | `false` | `"in-flight"` | `"structural"` or `"deep"` | `null` | All 6 keys explicitly `null` | `{"code": "STORE_IN_FLIGHT", "name": "StoreInFlightError", "message": "...", "details": {}}` |
| `corrupt` (`exit 3`) | `false` | `"corrupt"` | `"structural"` or `"deep"` | Valid `f2.0` descriptor object | Evaluated check keys populated; unevaluated keys explicitly `null` | `{"code": "CORRUPT_STORE", "name": "CorruptStoreError", "message": "...", "details": {}}` |
| `not-a-store` (`exit 4`) | `false` | `"not-a-store"` | `"structural"` or `"deep"` | `null` | All 6 keys explicitly `null` | `{"code": "NOT_A_STORE", "name": "NotAStoreError", "message": "...", "details": {}}` |
| `invalid` (`exit 4`) | `false` | `"invalid"` | `"structural"` or `"deep"` | `null` | All 6 keys explicitly `null` | `{"code": "INVALID_DESCRIPTOR", "name": "InvalidDescriptorError", "message": "...", "details": {}}` |
| `unsupported` (`exit 4`) | `false` | `"unsupported"` | `"structural"` or `"deep"` | `null` | All 6 keys explicitly `null` | `{"code": "UNSUPPORTED_FORMAT", "name": "UnsupportedFormatError", "message": "...", "details": {"format": "<observed_format>"}}` |

The `"checks"` object MUST always contain all six keys (`verified_checksums`,
`verified_sqlite_integrity`, `verified_blobs`, `foreign_key_violations`,
`present_snapshots`, `reclaimed_snapshots`), using explicit `null` whenever a check was
not run or does not apply.

Example `healthy` structural envelope (`exit 0`):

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
    "verified_blobs": null,
    "foreign_key_violations": null,
    "present_snapshots": null,
    "reclaimed_snapshots": null
  },
  "error": null
}
```

Example `in-flight` (`exit 2`), `invalid` (`exit 4`), and `corrupt` (`exit 3`) envelopes
(showing mandatory explicit `null` fields):

```json
{
  "ok": false,
  "state": "invalid",
  "depth": "structural",
  "path": "<requested_path>",
  "effective_path": "<requested_path>",
  "relocated": false,
  "sharing_scope": null,
  "descriptor": null,
  "checks": {
    "verified_checksums": null,
    "verified_sqlite_integrity": null,
    "verified_blobs": null,
    "foreign_key_violations": null,
    "present_snapshots": null,
    "reclaimed_snapshots": null
  },
  "error": {
    "code": "INVALID_DESCRIPTOR",
    "name": "InvalidDescriptorError",
    "message": "Duplicate key in fsqlite.json.",
    "details": {}
  }
}
```

Example operational error envelope (`exit 1`, with `"ok": false`, `"state": "error"`):

```json
{
  "ok": false,
  "state": "error",
  "depth": null,
  "path": "<requested_path>",
  "effective_path": null,
  "relocated": null,
  "sharing_scope": null,
  "descriptor": null,
  "checks": {
    "verified_checksums": null,
    "verified_sqlite_integrity": null,
    "verified_blobs": null,
    "foreign_key_violations": null,
    "present_snapshots": null,
    "reclaimed_snapshots": null
  },
  "error": {
    "code": "COMMIT_OUTCOME_UNKNOWN",
    "name": "CommitOutcomeUnknownError",
    "message": "Human-readable diagnostic message.",
    "details": {
      "attempt_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "version": 43
    }
  }
}
```

#### `fsinspect` Mount-Only JSON Envelope (`exit 0`, Zero Writes)

`fsqlite fsinspect <path> --json` inspects mount locality, persistence, and cache
relocation resolution for ANY target path (including an empty directory or a
non-existent child path under an existing ancestor), MUST perform **zero filesystem
writes**, and MUST return **`exit 0`** with `"store": null` when no store exists at
`<path>`:

```json
{
  "ok": true,
  "path": "<requested_path>",
  "resolved_ancestor": "<realpath_of_nearest_existing_ancestor>",
  "path_exists": false,
  "mount": {
    "fstype": "apfs",
    "local_locks": true,
    "persistent": true,
    "mount_point": "/",
    "resolution_method": "statfs"
  },
  "relocation": {
    "would_relocate_wal_cache": false,
    "effective_path": "<requested_path>",
    "reloc_hash": "0123456789abcdef0123456789abcdef",
    "sharing_scope": "shared-local"
  },
  "store": null,
  "error": null
}
```

When `<path>` contains a recognizable store, `"store"` MAY carry its read-only
structural recognition summary (still performing zero writes).
When `<path>` is an empty directory or non-existent child path, `"store"` MUST be
explicitly `null`. On OS/I/O errors inspecting ancestors (for example, `EACCES`),
`fsinspect` MUST exit `1` with `"ok": false`, `"mount": null`, `"relocation": null`,
`"store": null`, and `"error": {"code": "IO_ERROR", "name": "IoError", ...}`.

#### Golden Comparison Normalization Rules

When comparing outputs from Python, TypeScript, and Rust against golden fixtures, the
harness MUST validate dynamic fields structurally first and then normalize them
deterministically:

- **UUIDv4 values** (`store_id`, `epoch`, `attempt_id`, `token`, temp names): validate
  RFC 4122 UUIDv4 format, then replace with positional placeholders (`<UUID_1>`,
  `<UUID_2>`, ...) preserving intra-fixture identity equality.
- **RFC 3339 timestamps** (`created_at`, `heartbeat_at`, `applied_at`, `indexed_at`):
  validate strict UTC `Z` format, then replace with `<TIMESTAMP>`.
- **Filesystem paths** (`path`, `effective_path`, `resolved_ancestor`, staging
  directories): replace the test fixture temporary root prefix with `<ROOT>` and
  normalize path separators to `/`.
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
  child mount at `/mnt/sub`). Instead, resolve the effective mount via one of:
  1. `statx(AT_FDCWD, resolved_path, 0, STATX_MNT_ID, ...)` using **`STATX_MNT_ID`
     (`0x00001000`, 32-bit mount ID)** and matching the returned `stx_mnt_id` directly
     to field 1 of `/proc/self/mountinfo`, OR
  2. `statx(AT_FDCWD, resolved_path, 0, STATX_MNT_ID_UNIQUE, ...)` using
     **`STATX_MNT_ID_UNIQUE` (`0x00004000`, 64-bit unique mount ID)** ONLY when querying
     `statmount(2)` directly (Linux 6.8+). Implementations MUST **NEVER** join
     `STATX_MNT_ID_UNIQUE` against field 1 of `/proc/self/mountinfo` (they belong to
     different mount-ID namespaces and joining them falsely rejects valid mounts), OR
  3. Reconstructing the visible mount tree from `(mount_id, parent_id, mount_point)` in
     `/proc/self/mountinfo` (unescaping octal mount-point escapes) and walking path
     components downward from the root mount through visible child mounts only.
     Because Linux records an over-mount at the same mount point with `parent_id` equal
     to the shadowed mount’s `mount_id` (not the grandparent’s), at every mount node the
     traversal MUST first follow same-mount-point child over-mounts (advancing
     repeatedly to the topmost stacked mount, which shadows deeper submounts attached to
     the shadowed mount) BEFORE inspecting child mounts at deeper path components.
     (Options 1 and 2 avoid manual over-mount reconstruction on Linux 5.8+ / 6.8+.)
     Classify the filesystem type after `" - "` (or from `statmount(2)`); if resolution
     is uncertain or the fstype is unrecognized (including unverified `overlay`), fail
     closed as `unknown` (`local_locks=false, persistent=false`).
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
     `0700` mode verification (collision or pre-squatting), implementations MUST NOT use
     it and MUST advance to the next candidate root in priority order.
     If ALL shared candidate roots fail strict `0700`/ownership verification (or none
     reside on a verified `local_locks == true` mount), implementations MUST **fail
     closed with `NonLocalMountError` (`exit 1`) by default** and MUST NOT silently
     degrade to a private directory or report `"shared-local"` for a private directory.
4. **Relocated store completeness:** The ENTIRE relocated store (including
   `fsqlite.json`, `data.sqlite`, `locks/`, and `blobs/`) lives strictly at the verified
   local target `<local_root>/<reloc_hash>`. Nothing is written to the requested
   non-local path.
5. **Surfaced identity and opt-in private-disk / `:memory:` degradation:** Every store
   handle and `info` output MUST expose `effective_path`, `relocated` (`bool`), and
   `sharing_scope` (`"shared-local"`, `"process-private-disk"`, or `"process-memory"`):
   - **Shared local relocation (default success):** Verified candidate root succeeds ->
     `sharing_scope="shared-local"`.
   - **Opt-in private disk fallback (`allow_private_fallback=True`):** Permitted ONLY
     when all shared candidate roots fail `0700`/ownership verification AND the caller
     explicitly passes `allow_private_fallback=True`. Creates a fresh owner-only `0700`
     `mkdtemp` directory on a verified `local_locks == true` mount, MUST report
     `sharing_scope="process-private-disk"` (NEVER `"shared-local"`), and MUST emit a
     diagnostic noting process-private disk scope (no cross-process sharing).
   - **Opt-in `:memory:` degradation (`allow_memory_fallback=True`):** Permitted ONLY
     when no verified local disk root is usable under the active policy AND the caller
     explicitly passes `allow_memory_fallback=True`, reporting
     `effective_path=":memory:"` and `sharing_scope="process-memory"`.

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

### Transaction Semantics, Guarded Handles, Single-Invocation `write`, Threading, and `fork()`

- Implicit language-driver transactions MUST be disabled (`isolation_level = None` in
  Python; explicit SQL transaction statements in TypeScript and Rust).
- `fsqlite` owns transaction boundaries (`BEGIN DEFERRED` for reads, `BEGIN IMMEDIATE`
  for writes, `COMMIT`, `ROLLBACK`). Callbacks MUST NOT issue raw `BEGIN`, `COMMIT`,
  `ROLLBACK`, or `DETACH` statements (nested caller work MAY use `SAVEPOINT`, `RELEASE`,
  and `ROLLBACK TO`).
- Every cursor or prepared statement created inside a callback MUST be finalized before
  the callback returns and MUST NOT escape the transaction scope.
- **`read(fn)` (enforced read-only `ReadTx`):** Passes a read-only **`ReadTx`** handle
  to `fn(read_tx)`:
  - Implementations MUST enforce read-only execution at the SQLite layer by either
    executing `read(fn)` on a dedicated `mode=ro` SQLite connection OR executing
    `PRAGMA query_only = ON;` BEFORE entering `fn(read_tx)` inside the `BEGIN DEFERRED`
    transaction and restoring `PRAGMA query_only = OFF;` in a guaranteed `finally` block
    after ending the read transaction (`ROLLBACK`).
  - Inside that read transaction, verify `PRAGMA user_version <= handle.schema_version`
    BEFORE invoking `fn(read_tx)` (raising `NewerSchemaError` on mismatch).
  - Any mutating DML (`INSERT`, `UPDATE`, `DELETE`) or DDL (`CREATE`, `ALTER`, `DROP`,
    `VACUUM`, `REINDEX`, mutating `PRAGMA`) attempted through `ReadTx` MUST be rejected
    immediately with **`ReadOnlyTransactionError`** (`READ_ONLY_TRANSACTION`, `exit 1`),
    leaving all database rows and `(epoch, revision)` completely unchanged.
- **Guarded write transaction handle (`Tx`):** Both `write(fn)` and
  `write_retryable(fn)` (on `wal` AND during `snapshot` local staging) MUST pass a
  guarded **`Tx`** handle rather than a raw SQLite connection:
  - **Pre-statement and post-callback ownership check:** Before executing EVERY SQL
    statement on `Tx` AND after `fn(tx)` returns (BEFORE bumping `fsqlite_revision`,
    executing `COMMIT`, or transferring/publishing a snapshot), `Tx` MUST verify that
    SQLite is still inside the transaction owned by `fsqlite`
    (`!sqlite3_get_autocommit(db)` in C/Rust/Node SQLite bindings, or
    `conn.in_transaction` in Python `sqlite3`).
  - **Immediate invalidation on SQLite rollback:** If a statement inside `fn(tx)`
    terminated SQLite’s transaction (for example, via an `INSERT OR ROLLBACK` /
    `UPDATE OR ROLLBACK` conflict clause or a `RAISE(ROLLBACK, ...)` trigger, even when
    user code caught the resulting SQL error), `Tx` MUST immediately mark itself
    **invalidated**, refuse any subsequent SQL statement on `Tx` with
    **`TransactionAbortedError`** (`TRANSACTION_ABORTED`, `exit 1`), skip any
    `fsqlite_revision` bump, skip `COMMIT` and snapshot publication, and leave zero
    committed changes. If user code caught the SQL error and returned from `fn(tx)`
    without issuing further SQL, the post-callback ownership check MUST still detect
    that the transaction ended and raise **`TransactionAbortedError`** with zero
    committed changes.
- **`write(fn)` (default, single-invocation):**
  1. Acquires `BEGIN IMMEDIATE` (NEVER `BEGIN` or `BEGIN DEFERRED`), freely retrying
     acquisition with full-jitter exponential backoff (RECOMMENDED defaults: base
     `10 ms`, cap `250 ms`, deadline `10_000 ms`) on `SQLITE_BUSY` (`5`) or
     `SQLITE_BUSY_SNAPSHOT` (`517`) BEFORE invoking `fn`.
  2. Inside the acquired transaction, verifies
     `PRAGMA user_version <= handle.schema_version` BEFORE invoking `fn` (raising
     `NewerSchemaError` after `ROLLBACK` on mismatch).
  3. Invokes `fn(tx)` at most ONCE with the guarded `Tx` handle.
  4. Verifies `Tx` is still valid and `!sqlite3_get_autocommit(db)` /
     `conn.in_transaction` BEFORE bumping `fsqlite_revision` and executing `COMMIT`
     (otherwise raising `TransactionAbortedError` with zero committed changes).
  5. On any post-callback conflict (`SQLITE_BUSY`, `SQLITE_BUSY_SNAPSHOT`) during
     callback execution or `COMMIT`, issues `ROLLBACK` (if active) and raises
     **`WriteConflictError`** without re-invoking `fn`. On any caller exception, issues
     `ROLLBACK` (if active) and propagates the caller exception.
  6. **NEVER retry `SQLITE_LOCKED` (`6`):** `SQLITE_LOCKED` indicates an
     intra-connection or shared-cache conflict (such as an unfinalized statement on the
     same connection) requiring caller action.
     Issue `ROLLBACK` if active and fail immediately without backoff retry.
- **`write_retryable(fn, max_retries=...)` (opt-in):** Explicitly documented as
  requiring pure/idempotent callbacks (no irreversible external side effects and no
  destructive consumption of one-shot iterators).
  On `WriteConflictError`, rolls back, sleeps with full-jitter backoff, re-acquires
  `BEGIN IMMEDIATE`, re-verifies `PRAGMA user_version <= handle.schema_version`, and
  re-invokes `fn` with a fresh guarded `Tx` up to `max_retries` / deadline, returning
  strictly the return value of the sole committing invocation.
  MUST NEVER retry `SQLITE_LOCKED`, `NewerSchemaError`, or `TransactionAbortedError`.
- **Whole-callback thread ownership:** While a read or write callback is executing on a
  connection, that connection MUST be exclusively owned by the invoking thread/task for
  the entire callback duration including `COMMIT` or `ROLLBACK`. Any cross-thread or
  concurrent access attempt to a connection owned by an active callback MUST fail closed
  immediately with **`HandleOwnershipError`** (`HANDLE_OWNERSHIP_VIOLATION`, `exit 1`).
- **Post-`fork()` handle and registry rejection:** Every store handle AND the
  process-global connection registry MUST record `creator_pid` (`os.getpid()` /
  `getpid(2)`). BOTH every method on an inherited handle AND EVERY path-based entry
  point (`open()`, `open_or_create()`, `recognize_store()`, `validate_store()`,
  `read_only_guest()`, `compact()`, `gc()`, `seal()`) MUST verify
  `current_pid == creator_pid` **BEFORE acquiring any mutex or touching any SQLite
  connection**. If a child process forked after the registry or handle was created
  (`current_pid != creator_pid`), the call MUST fail closed immediately with
  **`HandleOwnershipError`** (`HANDLE_OWNERSHIP_VIOLATION`, `exit 1`) without acquiring
  inherited mutexes, touching inherited SQLite connections, or closing inherited file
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
`(st_dev, st_ino)` for open `wal` stores (recording `creator_pid` atomically outside the
registry mutex so post-`fork()` callers fail closed before locking any inherited mutex),
reuse the open registry connection for in-process `recognize()` / `info` / metadata
inspections, serialize connection closure against active handles on that inode, and MUST
NOT perform ad-hoc raw `open()`/`close()` operations on an active `wal` `data.sqlite`.

### Built-In `fsqlite_revision` Counter and `cached_projection` Contract

Every `wal` store MUST initialize and maintain the 1-row revision table:

```sql
CREATE TABLE IF NOT EXISTS fsqlite_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    vacuum_state INTEGER NOT NULL DEFAULT 0 CHECK (vacuum_state IN (0, 1))
);
```

- Row `id = 1` MUST be inserted during store initialization with `epoch = <UUIDv4>`,
  `revision = 0`, and `vacuum_state = 0`.
- Default write transactions MUST execute
  `UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;` inside the same
  `BEGIN IMMEDIATE ... COMMIT` transaction (only after `Tx` passes its post-callback
  ownership check).
- Write transactions explicitly opting out (`bump_revision=False`) for high-churn
  operational tables MAY skip incrementing `revision`.
- `epoch` MUST rotate to a fresh UUIDv4 (and `revision` increment) on any restore, full
  non-incremental rebuild, or `VACUUM` compaction.
  During `VACUUM`, `vacuum_state` MUST be set to `1` atomically with the pre-`VACUUM`
  `epoch` rotation and reset to `0` atomically with the post-`VACUUM` `epoch` rotation
  (closing both the concurrent-reader window AND the mid-`VACUUM` crash window).
- **`cached_projection` invariants:**
  - Any projection cache keyed by `(epoch, revision)` MUST read BOTH the projected
    domain rows AND `(epoch, revision, vacuum_state)` from `fsqlite_revision` inside ONE
    single read transaction (snapshot), never across two separate transactions.
  - Whenever **`vacuum_state != 0`** (including during an active `VACUUM` or after a
    crash mid-`VACUUM` before recovery finishes), `cached_projection` MUST **NOT fill or
    reuse cached entries** (executing uncached reads instead) until recovery completes
    and atomically resets `vacuum_state = 0` alongside a fresh `epoch` rotation and
    `revision` increment.
  - Cacheable projections MUST restrict ALL cached query outputs, predicates, joins, and
    ordering strictly to **vacuum-invariant columns** (explicitly declared primary keys
    and column values; NEVER implicit SQLite `rowid`, `_rowid_`, or `oid`, which
    `VACUUM` may renumber).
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
  4. When `vacuum=True` (or when recovering from a prior interrupted `VACUUM` with
     `vacuum_state == 1`):
     - **Crash-safe pre-`VACUUM` maintenance state:** Inside a committed
       `BEGIN IMMEDIATE` transaction BEFORE executing `VACUUM`, atomically set
       `vacuum_state = 1`, rotate `fsqlite_revision.epoch` to a fresh UUIDv4 (`E_pre`),
       and increment `revision`. While `vacuum_state == 1` (including after a crash
       mid-`VACUUM`), `cached_projection` MUST bypass cache fills and reuse completely.
     - Execute `VACUUM;`.
     - **Post-`VACUUM` recovery and window-closing invalidation:** Immediately after
       `VACUUM` completes, inside a committed `BEGIN IMMEDIATE` transaction, atomically
       set `vacuum_state = 0`, rotate `fsqlite_revision.epoch` a second time to a fresh
       UUIDv4 (`E_post`), and increment `revision`.
     - Execute a **second `PRAGMA wal_checkpoint(TRUNCATE);`** (reclaiming the WAL
       frames generated by `VACUUM` and the post-`VACUUM` revision commit), inspect its
       `(busy, log, checkpointed)` tuple, and report post-compaction `db_bytes`,
       `wal_bytes`, and `checkpoint_complete`.
  5. Release `locks/maintenance.lock/`. Fail closed on any error without deleting live
     data (leaving `vacuum_state = 1` intact if `VACUUM` failed or crashed mid-run so
     caches stay safely bypassed until a subsequent recovery resets `vacuum_state = 0`).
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
`commits/000000000001.json` through `commits/<12-digit-H>.json` MUST be retained
gap-free permanently from generation `1` through `H` in `f2.0`. Archival receipt pruning
(and monotonic floor publication) is explicitly deferred out of `f2.0`, so generation
`1` always exists in every initialized `snapshot` store and empty-`readdir` probing of
`commits/000000000001.json` is unconditionally sound.
Quiescent `snapshot` GC reclaims large `snapshots/<12-digit-K>-<attempt_id>.sqlite`
payload files while keeping every small `commits/<12-digit-K>.json` receipt intact.
Retaining gap-free receipts guarantees:

- No paused zombie writer can resurrect an already-occupied slot `K < H` (any late
  `link()` into slot `K` hits `EEXIST` and reconciles cleanly against `attempt_id`).
- Forward `H + 1` probing from a stale cached directory listing never stops prematurely
  at a GC-induced `ENOENT` gap.

**Read freshness guarantees (`read()` vs.
`read_latest()`):**

- **`read(fn)`:** Strictly read-only on `<store_dir>` (zero lease writes, zero clock
  probes). Passes a read-only `ReadTx` backed by SQLite `mode=ro&immutable=1` and
  `PRAGMA query_only = ON;` (rejecting any DML or DDL with `ReadOnlyTransactionError`,
  `exit 1`), always enforcing `manifest.schema_version == PRAGMA user_version` and
  `PRAGMA user_version <= handle.schema_version` before invoking `fn`. MAY observe a
  recently superseded generation within the underlying mount’s directory/attribute
  caching window.
- **`read_latest(fn)`:** Strictly read-only on `<store_dir>` with identical `ReadTx` and
  `schema_version` guarantees, additionally guaranteeing observation of every generation
  committed before `read_latest()` began.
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

1. **Resolve base strictly read-only:** Resolve current head `N` and base manifest
   `commits/<12-digit-N>.json` (`O_NOFOLLOW`, `<= 16 KiB`, zero writes to `leases/` or
   `locks/`). Verify `version == N`, `store_id == descriptor.store_id`, `snapshot`
   filename validity, and regular non-symlink `snapshots/<base_snapshot>` with
   `st_size == manifest.bytes`.
2. **Stage mutable base on verified local private storage and verify unmodified base
   checksum:** Generate a fresh attempt UUIDv4 `<attempt_id>`.
   - If `<store_dir>` resides on a verified `local_locks == true` filesystem,
     implementations SHOULD stage in a private `0700` temporary directory (`0600` file)
     on the same local filesystem, attempting copy-on-write reflink cloning
     (`clonefile(2)` on macOS APFS, `ioctl(FICLONE)` on Linux) with transparent fallback
     to byte copy on `ENOTSUP`, `EXDEV`, `EINVAL`, or `EOPNOTSUPP`.
   - If `<store_dir>` resides on a non-local/shared mount, copy
     `snapshots/<base_snapshot>` into a verified local `0700` private temporary
     directory (`0600` file).
   - **Mandatory unmodified base checksum check (including reflinks):** Compute the full
     SHA-256 digest and byte length of the **unmodified private local base copy** and
     verify exact equality against `parent_receipt.sha256` and `parent_receipt.bytes`
     BEFORE opening the copy for mutation or invoking caller code `fn`. On any mismatch,
     immediately delete the private staging file and abort with **`CorruptStoreError`**
     (`CORRUPT_STORE`, `exit 3`) with **zero callback invocations and zero publication**
     (preventing a write from stamping a fresh checksum over damaged base bytes).
3. **Execute mutable SQLite transaction locally via guarded `Tx`:** Open the verified
   local private copy in SQLite with
   `PRAGMA journal_mode = DELETE; PRAGMA foreign_keys =
   ON;` and implicit driver transactions disabled.
   Start an explicit transaction and verify `PRAGMA application_id == 1179865420`,
   `fsqlite_meta.store_id == descriptor.store_id`,
   `manifest.schema_version == PRAGMA user_version`, and
   `PRAGMA user_version <= handle.schema_version` BEFORE invoking caller callback
   `fn(tx)`.
   - Pass a **guarded `Tx` handle** obeying the identical pre-statement and
     post-callback transaction ownership rule as `wal` (`!sqlite3_get_autocommit(db)` /
     `conn.in_transaction` verified BEFORE every SQL statement AND after `fn(tx)`
     returns before `COMMIT`). If an `OR ROLLBACK` clause or `RAISE(ROLLBACK)` trigger
     ended SQLite’s transaction (even if user code caught the error), `Tx` MUST
     immediately invalidate itself, refuse subsequent SQL with
     **`TransactionAbortedError`** (`TRANSACTION_ABORTED`, `exit 1`), skip `COMMIT` and
     snapshot transfer/publication, delete the local staging file, and leave zero
     committed changes.
   - Under single-invocation `write(fn)`, `fn` is invoked at most once.
     Under opt-in `write_retryable(fn)`, retries re-run from Step 1 (including
     unmodified base checksum verification and `schema_version` checks) on
     `WriteConflictError` only; MUST NEVER retry `NewerSchemaError`,
     `CorruptStoreError`, `SQLITE_LOCKED`, or `TransactionAbortedError`.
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

### Strictly Read-Only Reads and Quiescent-Only Garbage Collection (`f2.0`)

#### Deferred Online GC and Reserved `leases/` Directory

Online concurrent destructive garbage collection (both online `snapshot` lease/grace
sweeping and online `wal` `CasBlobs` sweeping) is **explicitly deferred out of `f2.0`**.
The `<store_dir>/leases/` path is reserved for future online-GC protocols and is unused
by `f2.0` readers and writers.
Because `f2.0` forbids online deletion of committed snapshots, all `snapshot` reads
(`read()`, `read_latest()`, `recognize()`, `info`, `validate()`, `seal()`, and writer
base reads) are **100% read-only** on `<store_dir>` (zero writes to `leases/` or
`locks/`).

#### Mandatory Explicit Quiescence for ALL Destructive GC (`gc()`)

Every destructive garbage collection operation in `f2.0` (historical `snapshot` payload
removal, `snapshot` final-name orphan cleanup, `CasBlobs` blob deletion, and abandoned
`locks/.tmp-<token>/` or `*.tmp-*` staging cleanup) REQUIRES explicit caller quiescence
(`quiescent=True` / CLI `--quiescent`, guaranteeing zero active writers or readers on
the store) AND explicit non-dry-run mode (`dry_run=False`):

- **Safe defaults (`gc(dry_run=True, quiescent=False, retain=2)` / CLI
  `fsqlite gc <dir> [--apply] [--quiescent] [--retain <N>]`):**
  - `quiescent` MUST default to **`False`**.
  - `dry_run` MUST default to **`True`**. A bare no-argument `gc()` or
    `fsqlite gc <dir>` MUST NEVER silently assume quiescence or delete any live,
    historical, or staging file; it inspects and reports reclaimable candidates with
    zero deletions (`exit 0`).
  - Requesting destructive execution with `dry_run=False` while `quiescent=False` (for
    example, `gc(dry_run=False)` or `fsqlite gc <dir> --apply` without `--quiescent`)
    MUST fail closed immediately with **`QuiescenceRequiredError`**
    (`QUIESCENCE_REQUIRED`, `exit 1`) and perform **zero deletions**.
  - Passing `retain < 1` MUST fail closed with **`InvalidArgumentError`**
    (`INVALID_ARGUMENT`, `exit 1`).
  - Destructive deletion executes ONLY when BOTH `dry_run=False` AND `quiescent=True`
    are explicitly supplied.

#### Quiescent `snapshot` GC Protocol (`dry_run=False, quiescent=True`)

Under `locks/gc.lock/` (`DirLock`), quiescent `snapshot` GC MUST execute these steps in
exact order:

1. **Establish durable HEAD receipt and verify all protected snapshots BEFORE any
   deletion:**
   - Resolve current head generation `H` and compute the protected generation set
     `list_protected_snapshots()` = `max(1, H - retain + 1) .. H` (where `retain >= 1`,
     default `retain = 2`; HEAD `H` is unconditionally protected).
   - **Mandatory durable-receipt barrier before deletion:** Execute
     **`sync_dir(commits/)`** AND **`sync_dir(snapshots/)`** FIRST so HEAD generation
     `H`’s manifest receipt and snapshot directory entry are durably persisted on disk
     BEFORE any historical snapshot `< H` is removed (preventing `retain=1` from
     deleting the only durable snapshot if `H` was only visible and unsynced).
   - **Mandatory checksum and integrity verification of HEAD `H` and every protected
     snapshot:** For HEAD `H` and every protected generation `P` in
     `max(1, H - retain + 1) .. H`, verify regular non-symlink `O_NOFOLLOW`, exact
     `bytes == manifest_P.bytes`, full SHA-256 `== manifest_P.sha256`, `fsqlite_meta`,
     `manifest_P.schema_version == PRAGMA user_version`, and
     `PRAGMA quick_check == "ok"`. If HEAD `H` or ANY protected snapshot is missing or
     corrupt, abort immediately with **`CorruptStoreError`** (`CORRUPT_STORE`, `exit 3`)
     and perform **zero deletions**. (Propagate OS/I/O errors as `IoError`, `exit 1`.)
2. **Reclaim unprotected historical snapshot payloads (keeping gap-free receipts):** For
   every historical generation `K < max(1, H - retain + 1)` whose
   `snapshots/<12-digit-K>-<attempt_id>.sqlite` still exists:
   - Keep `commits/<12-digit-K>.json` permanently intact (gap-free from generation `1`).
   - Move `snapshots/<12-digit-K>-<attempt_id>.sqlite` via `rename` into
     `snapshots/.trash/`, execute `sync_dir(snapshots/)`, unlink from
     `snapshots/.trash/`, and execute `sync_dir(snapshots/.trash/)`.
3. **Sweep final-name orphans, abandoned staging files, and abandoned lock staging
   directories (strictly under `quiescent=True`):**
   - **Final-name orphans:** Unlink (via `snapshots/.trash/` + `sync_dir(snapshots/)` +
     unlink + `sync_dir(snapshots/.trash/)`) any `snapshots/<N>-<attempt_id>.sqlite`
     file not referenced by any committed `commits/<12-digit>.json` manifest.
   - **Abandoned regular staging files:** Directly unlink abandoned `.tmp-*` files
     (`commits/.tmp-*.json`, `snapshots/.tmp-*.sqlite`, `inbox/.tmp-*.json`,
     `blobs/.tmp-*`, `fsqlite.json.tmp.*`, `data.sqlite.tmp.*`,
     `init.intent.json.tmp.*`) and execute `sync_dir` on each containing directory.
     Remove any leftover `init.intent.json` ONLY when `<store_dir>/fsqlite.json` is
     valid and durably synced (`sync_dir(<store_dir>)`).
   - **Abandoned lock staging directories (`locks/.tmp-<token>/`):** NEVER call direct
     `unlink()` on a directory.
     Because lock staging directories are non-empty directories containing
     `owner-<token>.json`, remove each abandoned `locks/.tmp-<token>/` ONLY under
     `quiescent=True` by unlinking the `owner-<token>.json` file inside it, calling
     `rmdir("locks/.tmp-<token>")`, and executing `sync_dir(locks/)`.
   - Format `f2.0` defines NO top-level `<store_dir>/.trash/` directory; two-phase
     `.trash/` directories exist ONLY at `snapshots/.trash/` and `blobs/.trash/`.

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
  `<store_dir>/inbox/.quarantine/<filename>-<uuid>.json` (followed by
  `sync_dir(inbox/.quarantine/)` and `sync_dir(inbox/)`) and reported in the batch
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

Coalescing contract (durable receipt strictly BEFORE destructive cleanup):

1. Read pending `inbox/*.json` files (ignoring `.tmp-*` and `.quarantine/`) in
   lexicographical filename order up to configured batch limits (`max_batch_envelopes`,
   RECOMMENDED default `1000`, and `max_batch_bytes`). Note that ULID lexicographical
   ordering provides deterministic ordering **per coalescing batch**, not strict global
   causal ordering across hosts with clock skew or late-arriving files.
2. Check pending envelope IDs against
   `fsqlite_inbox_applied(envelope_id TEXT PRIMARY KEY, applied_at TEXT NOT NULL)` in
   the observed head snapshot `H`:
   - **Fast-path idempotent unlink (durable receipt barrier mandatory):** If every
     pending envelope in the batch is already recorded in `fsqlite_inbox_applied` (for
     example, crash recovery after CAS commit succeeded before inbox cleanup):
     1. **FIRST execute `sync_dir(commits/)`** for the observed head commit receipt `H`
        (ensuring generation `H` containing those applied IDs is durably persisted on
        disk; a crash MUST NOT preserve the inbox unlink while losing receipt `H`).
     2. On ANY error (including `sync_dir(commits/)` failure), **preserve all `inbox/`
        input files** and propagate the error.
     3. ONLY after `sync_dir(commits/)` succeeds, unlink those already-applied
        `inbox/*.json` files without publishing an empty new snapshot generation, and
        **execute `sync_dir(inbox/)`** before returning.
3. Otherwise, inside one staged local snapshot transaction, ensure
   `fsqlite_inbox_applied` exists, skip any already-present envelope IDs, apply new
   envelopes deterministically, and insert their IDs into `fsqlite_inbox_applied`:
   - **Safe `fsqlite_inbox_applied` pruning (default: retain applied IDs):** By default,
     rows in `fsqlite_inbox_applied` are retained to guarantee unbounded replay safety.
     Optional bounded pruning MAY delete a row from `fsqlite_inbox_applied` ONLY when
     ALL of the following hold:
     1. The envelope file `<id>.json` is confirmed absent from `inbox/`,
     2. **`sync_dir(inbox/)` has completed AFTER that absence was observed and strictly
        BEFORE the pruning generation is committed** (so a crash can never lose the
        inbox unlink while retaining the pruning commit, preventing replay of an
        already-applied envelope), AND
     3. The row is older than the configured bounded replay window (RECOMMENDED default
        7 days, strictly greater than maximum recovery lag).
4. Publish the staged snapshot using the standard irrevocable `link()` CAS protocol
   (which executes `sync_dir(commits/)` on receipt `N + 1`). If CAS publication fails,
   conflicts, or raises `CommitOutcomeUnknownError` (including any `sync_dir(commits/)`
   failure), **preserve ALL `inbox/` input files** and propagate the error.
5. **Post-commit cleanup (ONLY after durable `sync_dir(commits/)`):** ONLY after the CAS
   commit’s `sync_dir(commits/)` succeeds, unlink the consumed
   `inbox/<ulid>-<rand>.json` files and **execute `sync_dir(inbox/)`**. Every cleanup
   path (both fast-path unlink and post-commit unlink) MUST execute `sync_dir(inbox/)`.

### `seal(dest)` on `snapshot` Stores

`SnapshotStore.seal(dest)` MUST enforce the identical destination non-existence,
ancestor `(st_dev, st_ino)` containment (including filesystem root), `0700` staging
subdirectory + `0600` staged file creation, `PRAGMA quick_check == "ok"`, distinct
`PRAGMA foreign_key_check` reporting, `PRAGMA journal_mode == "delete"`, `sync_file`,
create-only `link(staged, dest)`, `sync_dir(dest_parent)`, and `"export_scope":
"database-only"` / `"has_external_blobs"` rules as `wal` `seal(dest)`. It reads head
generation `H` strictly read-only (zero writes to `leases/` or `locks/`) and MUST verify
`sha256` and `bytes` of `snapshots/<snapshot>` before staging the sealed export.

## Directory Lock Contract

Coarse directory locks live under `<store_dir>/locks/<name>.lock/` where `<name>` MUST
match `^[a-z0-9][a-z0-9._-]{0,63}$`. `DirLock` MUST NOT use `flock(2)`.

### Advisory Classification and Quiescence Rule

`DirLock` is explicitly an **advisory coordination lock**, NOT a strict fencing lock.
Because POSIX filesystems cannot atomically fence a suspended remote holder out of
unrelated mutable paths after TTL takeover, `fsqlite` MUST NEVER rely on `DirLock` TTL
takeover alone for strict mutual exclusion over unfenced mutable resources.
ALL destructive garbage collection in `f2.0` (`snapshot` historical snapshot removal,
`snapshot` final-name orphan cleanup, `CasBlobs` blob deletion, and abandoned
`locks/.tmp-<token>/` / `*.tmp-*` staging cleanup) MUST require **explicit quiescence
(`quiescent=True`) AND `dry_run=False`** (failing closed with `QuiescenceRequiredError`,
`exit 1` otherwise).
Offline archival pruning of `commits/` receipts is deferred out of `f2.0`.

### Filesystem Clock (`fs_now` / `fs_now_ms`)

Cross-host `DirLock` TTL expiry checks (and `ProjectionManifest` `fs_now_ns` racy-mtime
checks) MUST use the **store filesystem’s own clock (`fs_now`)** rather than local host
wall clocks (eliminating cross-host clock skew).
Implementations obtain `fs_now` (in seconds), `fs_now_ms` (in integer milliseconds:
`st_mtime_ns // 1_000_000`, or `int(st_mtime * 1000)` where sub-second precision is
unavailable), and `fs_now_ns` (in integer nanoseconds) by creating a small unique 0-byte
probe file inside `<store_dir>/locks/.clock-<uuid>` (`0600`), reading its `fstat(fd)`
modification timestamp, closing it, and unlinking it immediately.
Similarly, `mtime_ms(path)` denotes `stat(path).st_mtime` converted to milliseconds
(`st_mtime_ns // 1_000_000`, or `int(st_mtime * 1000)`). Read-only operations
(`recognize()`, `info`, `validate()`, `fsinspect`, `snapshot` `read()` / `read_latest()`
/ `seal()`) MUST NEVER create clock probe files.

### `owner-<token>.json` Schema and Cross-Language Wire Identity

Each lock acquisition generates a unique lowercase UUIDv4 `<token>` and writes its
ownership metadata to `owner-<token>.json` (`<= 16384` bytes, mode `0600`, `O_NOFOLLOW`,
strict JSON with no duplicate keys and no unknown fields).
Initialization intent is persisted immutably in `<store_dir>/init.intent.json`
independent of `locks/init.lock/` and MUST NOT be stored inside `owner-<token>.json`:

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

### Atomic Publication, Heartbeat, Compare-and-Delete Release, and Reclaim

1. **Atomic non-empty directory publication (acquire) and failed-sync reconciliation:**
   - Create staging directory `<store_dir>/locks/.tmp-<token>/` (mode `0700`).
   - Write `<store_dir>/locks/.tmp-<token>/owner-<token>.json` (`0600`), execute
     `sync_file`, close, and execute `sync_dir("locks/.tmp-<token>")`.
   - Publish atomically via **`rename("locks/.tmp-<token>", "locks/<name>.lock")`** and
     execute `sync_dir("locks/")`.
   - Because POSIX `rename(dirA, dirB)` fails atomically with `ENOTEMPTY` or `EEXIST`
     whenever `dirB` is a non-empty directory, and succeeds cleanly if `dirB` does not
     exist or is an empty leftover directory, every published lock directory is born
     non-empty with its owner token file intact.
   - **Mandatory reconciliation on `sync_dir("locks/")` failure (or ambiguous `rename`
     error):** If `sync_dir("locks/")` fails after `rename()` (or `rename()` fails with
     an ambiguous I/O error where publication may have succeeded), the staging path
     `locks/.tmp-<token>/` may already have been published as `locks/<name>.lock/`.
     Before propagating `IoError` (`exit 1`), the contender MUST reconcile by inspecting
     `locks/<name>.lock/owner-<token>.json` and executing the token-scoped
     compare-and-delete release below:
     - `unlink("locks/<name>.lock/owner-<token>.json")` (ignoring `ENOENT`),
     - `rmdir("locks/<name>.lock")` (ignoring `ENOTEMPTY` and `ENOENT`),
     - plus removing any surviving `locks/.tmp-<token>/` (unlinking `owner-<token>.json`
       inside and calling `rmdir("locks/.tmp-<token>")`). This guarantees a failed
       `sync_dir("locks/")` never strands a live process’s lock while that process
       remains alive.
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
   On timeout or error before `rename()` publishes, remove `locks/.tmp-<my_token>/` by
   unlinking `locks/.tmp-<my_token>/owner-<my_token>.json` and calling
   `rmdir("locks/.tmp-<my_token>")` (never deleting another waiter’s staging directory
   online; abandoned `locks/.tmp-*` directories are collected strictly under
   `gc(dry_run=False, quiescent=True)`). On error after `rename()`, apply Step 1’s
   token-scoped reconciliation before returning.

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
   - Retain `blobs/.tmp-<uuid>` intact until AFTER Step 3 commits durably (or fails
     terminally), then unlink `blobs/.tmp-<uuid>`.

#### Safe `CasBlobs` Mark-and-Sweep GC Contract (Quiescent-Only in `f2.0`)

Online concurrent `CasBlobs` garbage collection is **explicitly deferred out of `f2.0`**
on BOTH `wal` and `snapshot` stores.
Destructive `CasBlobs` GC REQUIRES explicit `dry_run=False` AND `quiescent=True`
(`--quiescent`, zero active writers or readers); calling
`gc(dry_run=False, quiescent=False)` MUST fail closed with **`QuiescenceRequiredError`**
(`QUIESCENCE_REQUIRED`, `exit 1`) and perform zero deletions.

Under `locks/gc.lock/` with `dry_run=False` and `quiescent=True`:

1. **Mandatory integrity and checksum verification BEFORE marking references:**
   - **On `snapshot` stores:** Run `sync_dir(commits/)` and `sync_dir(snapshots/)`, and
     verify exact `bytes`, full SHA-256 against `commits/<P>.json`’s `sha256`,
     `fsqlite_meta`, and `PRAGMA quick_check == "ok"` for HEAD `H` and **EVERY protected
     snapshot** in `list_protected_snapshots()` (`max(1, H - retain + 1) .. H`).
   - **On `wal` stores:** Verify `fsqlite_meta` and **`PRAGMA quick_check == "ok"`** on
     `data.sqlite`.
   - If ANY protected database fails checksum, `fsqlite_meta`, or `PRAGMA quick_check`
     verification, abort immediately with **`CorruptStoreError`** (`CORRUPT_STORE`,
     `exit 3`) and perform **zero deletions**. (Propagate OS/I/O errors as `IoError`,
     `exit 1`.)
2. **Validate `fsqlite_blob_refs` and mark live hashes:** Verify `fsqlite_blob_refs`
   exists, has `registry_version == 1`, and references existing `(table_name,
   column_name)` columns in `data.sqlite` (`wal`) or EVERY protected snapshot
   (`snapshot`). Abort with `CorruptStoreError` and zero deletions on any missing,
   malformed, or invalid registry.
   Collect the complete union of non-null SHA-256 hashes referenced across all protected
   databases.
3. **Two-phase sweep and staging cleanup:** Walk `blobs/cas/<xx>/<sha256>` across all
   256 hex shards: move any unreferenced blob via `rename` to
   `blobs/.trash/<sha256>-<uuid>`, execute `sync_dir("blobs/cas/<xx>")`, then unlink
   from `blobs/.trash/` and execute `sync_dir("blobs/.trash/")`. Directly unlink any
   abandoned `blobs/.tmp-*` staging files and execute `sync_dir("blobs/")`.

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
    indexed_at TEXT NOT NULL,
    racy INTEGER NOT NULL DEFAULT 0 CHECK (racy IN (0, 1))
);
```

Normative indexing rules:

- **Normalized POSIX relative paths:** `rel_path` MUST use `/` separators with no
  leading `/`, no `.` or `..` segments, and no NUL bytes.
- **No-follow symlink default:** Source-tree traversal MUST NOT follow symlinks by
  default (`follow_symlinks=False`, verified via `lstat()` and `O_NOFOLLOW`).
- **1-second racy-mtime guard with persistent `racy` flag:**
  - When indexing a file at filesystem clock `fs_now_ns`, record **`racy = 1`** whenever
    the file is indexed within `<= 1` second of its modification timestamp
    (`fs_now_ns - mtime_ns <= 1_000_000_000`), and record `racy = 0` ONLY when strictly
    more than 1 second has already elapsed (`fs_now_ns - mtime_ns > 1_000_000_000`).
  - On any subsequent scan, rows with **`racy == 1` MUST ALWAYS be re-read and re-hashed
    regardless of how much time has since elapsed** (even when `(size_bytes, mtime_ns)`
    are unchanged and `fs_now_ns - mtime_ns > 1_000_000_000`, preventing a delayed scan
    from permanently missing a same-second same-size edit).
  - Clear **`racy = 0`** ONLY after re-reading and re-hashing the file (updating
    `content_sha256` and derived records if bytes changed) once strictly more than 1
    second has elapsed since `mtime_ns` (`fs_now_ns - mtime_ns > 1_000_000_000`).
  - Walking the source tree MAY skip re-reading and re-hashing a file ONLY when ALL
    three conditions hold: `(size_bytes, mtime_ns)` matches `fsqlite_source_manifest`,
    `racy == 0`, AND `fs_now_ns - mtime_ns > 1_000_000_000`.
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
| **1. Strict JSON, recognition, and error taxonomy** | Shared raw-byte fixtures for duplicate object keys (`{"format":"f3.0","format":"f2.0"}`), non-integer `app_id` encodings (`"1179865420"`, `1179865420.0`, `1.17986542e9`), unknown fields in `f2.0`, UTF-8 BOM, symlink/`>64 KiB` `fsqlite.json` (`invalid`, `4`), unknown `format` (`unsupported`, `4`), symlinked `<dir>` resolved via `stat(<dir>)`, `init.intent.json` or orphaned baseline (`data.sqlite`, `commits/000000000001.json`) without `fsqlite.json` (`in-flight`, `2`), leftover `init.intent.json` alongside valid `fsqlite.json` (`healthy`, `0`), present `fsqlite.json` with missing baseline (`corrupt`, `3`), complete normalized JSON envelopes across ALL exits `0` through `4` with explicit `null` for every unavailable field (`C14`), `fsinspect` mount-only success JSON envelope (`exit 0`, zero writes, `store: null`) on empty directories and non-existent child paths (`D7`), and golden normalization of UUIDs, timestamps, paths, and every error code in the Error Taxonomy. |
| **2. Structural vs. deep verification** | Verify `recognize()` / `open()` / `info` report `depth: "structural"`, `checks.verified_checksums: false`, `checks.verified_sqlite_integrity: false`, explicit `null` for unevaluated checks, reuse the in-process `(st_dev, st_ino)` connection, enforce mount-locality and SQLite `>= 3.51.3` gates on `wal` BEFORE opening SQLite (header-only diagnostic reporting on `info`/`doctor`, fail-closed on `open()`/`validate()`), remain 100% read-only on `snapshot` (zero `leases/` or clock probes), and keep bytes read `O(1)` as store size scales (for example, 1 MiB vs. 100 MiB). Verify all four `(deep, blobs)` combinations (`(false, false)`, `(true, false)`, `(true, true)` on CAS vs. non-CAS raising `InvalidArgumentError`, and `(false, true)` rejected with `InvalidArgumentError`, `D6`), OS/I/O errors (`SQLITE_IOERR`, `EACCES`, `EIO`, `ENOSPC`) returning `IoError` (`exit 1`) rather than `corrupt` (`exit 3`) (`C13`), mandatory `fsqlite_blob_refs` schema and target table/column validation on `validate(deep=True)` even without `--blobs` (`C13`), gap-free `commits/1..H` receipt verification permanently from gen 1 (`C17`), missing HEAD `H` always `corrupt` (`exit 3`) vs. legally reclaimed absent historical snapshots `< H` reported in `present_snapshots` and `reclaimed_snapshots` (`C11`), and caller `PRAGMA foreign_key_check` rows reported distinctly in `checks.foreign_key_violations`. |
| **3. OS error propagation (`EACCES`) and Apple durability** | Mode-`000` `fsqlite.json` and unreadable directory MUST return `IoError` (`exit 1`, gated on non-root permission-bit enforcement). Darwin barrier fault injection verifying Python and Rust propagate `EIO`, `ENOSPC`, `EBADF`, `EACCES`, and `EROFS` immediately while falling back `F_FULLFSYNC -> F_BARRIERFSYNC -> fsync` ONLY on `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` for both files and directories; explicit verification gate for the Node.js libuv `fsyncSync` `EIO` gap prior to Phase 3 freeze. |
| **4. Mount topology, persistence, and cache relocation** | Linux hidden-child mount fixture (local `/mnt/sub` shadowed by NFS over-mount at `/mnt`) resolved via `statx(STATX_MNT_ID)` (`0x00001000`, matching `/proc/self/mountinfo` field 1) or `statx(STATX_MNT_ID_UNIQUE)` (`0x00004000`) ONLY with `statmount(2)` (never joining `STATX_MNT_ID_UNIQUE` against `mountinfo`, `C12`) or visible parent-ID mount topology (including same-mount-point child over-mount traversal); octal-escaped mount paths; unverified `overlay` classified as `unknown` (fail-closed) unless verified local; `tmpfs`/`ramfs` (`local_locks=true, persistent=false`) accepted ONLY for `durability="cache"` and refused with `NonLocalMountError` for `durability="authoritative"` on BOTH `wal` and `snapshot`, while qualified persistent shared mounts allow authoritative `snapshot` (`C12`); macOS APFS/NFS/FUSE admission (including Node.js cached `/sbin/mount` lookup); nearest-existing-ancestor `realpath` relocation hash on non-existent symlinked paths; two processes with distinct `XDG_RUNTIME_DIR`/`TMPDIR` sharing via `FSQLITE_LOCAL_CACHE_ROOT`; strict `0700` `fstat` on `O_NOFOLLOW \| O_DIRECTORY` failing closed with `NonLocalMountError` when all shared candidate roots fail unless `allow_private_fallback=True` (reporting `sharing_scope="process-private-disk"`, never `"shared-local"`, `C15`) or `allow_memory_fallback=True` (`sharing_scope="process-memory"`). |
| **5. Initialization ownership, `init.intent.json`, and crash matrix** | Immutable create-only `init.intent.json` independent of `locks/init.lock/`, surviving two sequential initializer crashes across lock reclaim and removed (+ `sync_dir`) ONLY AFTER `fsqlite.json` is durably synced (`C4`); compatible resume vs. conflicting-option refusal (`StoreConfigConflictError` / `StoreAlreadyExistsError`) verifying `engine`, `durability`, `blobs_mode`, `schema_version`, and `app_id` against `init.intent.json` (`C4`); snapshot recovery on BOTH sides of the generation-1 link (absent receipt finishing/rebuilding gen 1 via create-only publication; present receipt verifying payload + executing `sync_dir(snapshots/)` + `sync_dir(commits/)` unconditionally before `fsqlite.json`, `D2`); generation-1 `EEXIST` and lost-reply reconciliation parsing `commits/000000000001.json` FIRST (own win completes `sync_dir` and preserves snapshot, proven foreign win unlinks ONLY own distinct snapshot, unreadable/ambiguous preserves ALL files and raises `CommitOutcomeUnknownError`, `D1`); concurrent `open_or_create()` seeing `fsqlite.json` already linked running baseline verification and `sync_dir` barriers before returning success (`C4`, `D2`); `blobs/` + `blobs/.trash/` + `blobs/cas/` (or `blobs/cache/`) pre-creation and `sync_dir` in `init()`; resuming a racing loser after the winner has accepted writes verifying zero corruption of winner data. |
| **6. `wal` version guard, guarded `Tx`/`ReadTx`, threading, and `fork()`** | Verify linked SQLite `< 3.51.3` admission fails closed with `UnsupportedSqliteVersionError` against each binding’s actual linked SQLite; guarded `Tx` checking `!sqlite3_get_autocommit(db)` / `conn.in_transaction` before every statement and before revision bump/`COMMIT` catching `INSERT OR ROLLBACK` and `RAISE(ROLLBACK)` triggers even when caller catches the SQL error, invalidating `Tx`, raising `TransactionAbortedError`, and leaving zero committed changes (`C3`); `read(fn)` `ReadTx` (`PRAGMA query_only = ON` / `mode=ro`) rejecting DML and DDL with `ReadOnlyTransactionError` leaving rows and `(epoch, revision)` unchanged (`C9`); force post-callback conflict asserting single-invocation `write(fn)` runs `fn` once and raises `WriteConflictError` while opt-in `write_retryable(fn)` retries cleanly with one committed result and never retries `SQLITE_LOCKED`, `NewerSchemaError`, or `TransactionAbortedError`; hold a v1 handle through v2 migration asserting `NewerSchemaError` before callback entry on reads and writes; verify whole-callback thread ownership and immediate post-`fork()` rejection (`creator_pid == os.getpid()` checked BEFORE acquiring any mutex or touching SQLite) on BOTH inherited handles AND every path-based entry point (`open()`, `open_or_create()`, `recognize_store()`, `validate_store()`, `read_only_guest()`, `compact()`, `gc()`, `seal()`) while parent holds an active transaction (`C8`). |
| **7. `wal` guest reads, `VACUUM` state, compaction, and `seal()`** | Live `read_only_guest()` with (a) empty `-wal` + concurrent `(0, 0) -> (1, 1)` + `TRUNCATE` checkpoint and (b) active `-wal` + concurrent checkpoint, permitting ONLY a committed pair or `GuestReadRequiresExportError`; WAL growth past `journal_size_limit` under a pinned reader verifying `compact(vacuum=False)` executes `PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` and reports partial `(busy, log, checkpointed)`, followed by reader release and `compact(vacuum=True)` verifying `fsqlite_revision.vacuum_state = 1` + pre-`VACUUM` `epoch` rotation before `VACUUM`, crash mid-`VACUUM` leaving `vacuum_state == 1` disabling `cached_projection` fills and reuse until recovery resets `vacuum_state = 0` + post-`VACUUM` `epoch` rotation (`C7`), second `TRUNCATE` checkpoint, bounded `wal_bytes`, and `cached_projection` single-tx read restricted strictly to vacuum-invariant explicit primary keys and columns (never `rowid`/`_rowid_`/`oid`, `C7`); `seal(dest)` failing closed on existing, inside-store, symlink-into-store, and root-ancestor dests, staging `0600` inside `0700`, and reporting `export_scope` + `has_external_blobs`. |
| **8. `snapshot` irrevocable publication, base checksum, and `EEXIST` reconciliation** | Unmodified private local base copy SHA-256 verification (including reflinks) before callback entry: inject same-size single-byte alteration in closed base snapshot and require immediate `CorruptStoreError` (`exit 3`) with zero callback invocation and zero publication (`C5`); guarded `Tx` rejecting caught `OR ROLLBACK` / `RAISE(ROLLBACK)` during local staging with `TransactionAbortedError` and zero publication (`C3`); `read(fn)` / `read_latest(fn)` `ReadTx` rejecting DML/DDL with `ReadOnlyTransactionError` (`C9`). Irrevocable-win schedule: from gen 42 (counter 0), Writer A links gen 43 (val 1) and pauses before post-link check; Writer B reads 43 and commits 44 (val 2); Writer A resumes, finishes `sync_dir`, returns 43 without deleting 43 or replaying; assert counter == 2. Test zombie ABA attempt against permanent gap-free `commits/1..H` receipts separately (`C17`). Inject lost-reply `EEXIST` (own `attempt_id` finishes `sync_dir` and returns `N+1`), foreign `attempt_id` (cleans own artifacts only), unreadable destination, and post-link `sync_dir` failure (`CommitOutcomeUnknownError` preserving all files). Verify `schema_version` ceiling on every retry and manifest/DB `user_version` agreement. |
| **9. `snapshot` local staging, shared mounts, and quiescent-only GC** | Verify zero shared-mount lock calls during mutable `snapshot` writes (local private SQLite staging), 100% read-only `snapshot` reads (zero writes to reserved `leases/` or `locks/`), and fail-closed on `link(2)` `EOPNOTSUPP`. Two-host NFSv4.1 harness covering permanent gap-free `commits/1..H` forward probing (`C17`), stale empty `readdir` probing `commits/000000000001.json`, and negative-lookup revalidation for `read_latest()` vs. `read()`. Quiescent-only GC contract (`C1`, `C2`, `C6`, `D3`, `D4`, `D5`): bare `gc()` defaults to `dry_run=True, quiescent=False` (zero deletions); `gc(dry_run=False, quiescent=False)` fails closed with `QuiescenceRequiredError` (`exit 1`); `gc(dry_run=False, quiescent=True)` executes `sync_dir(commits/)` + `sync_dir(snapshots/)` and verifies HEAD `H` SHA-256 + `PRAGMA quick_check` (and all protected snapshots) BEFORE deleting any historical snapshot `< H` (protecting `retain=1` when `H` was unsynced, `C1`, `C5`), keeps gap-free `commits/1..H` intact (`C17`), collects final-name orphans, abandoned `*.tmp-*` staging files, and abandoned `locks/.tmp-<token>/` staging directories via `unlink(owner)` + `rmdir` + `sync_dir(locks/)` (`D5`, never direct directory `unlink`, no top-level `.trash/`). |
| **10. `inbox/` coalescing** | Concurrent producers appending envelopes; `<= 1 MiB`, `O_NOFOLLOW`, `id == filename stem`, malformed envelope fail-closed/quarantine, batch limits, and crash-cut schedules (`C1`): BOTH post-commit unlink AND fast-path already-applied unlink execute `sync_dir(commits/)` for the observed receipt BEFORE unlinking any `inbox/` envelope, preserve `inbox/` inputs on any error, execute `sync_dir(inbox/)` on EVERY cleanup path, and prune `fsqlite_inbox_applied` ONLY after durable absence (`sync_dir(inbox/)` completed strictly before a later committed generation) AND past the bounded replay window, asserting zero lost accepted events and zero double-applied replays. |
| **11. `DirLock` safety and cross-language wire identity** | Multi-process mutual exclusion via atomic non-empty `rename`; inject one-shot `sync_dir("locks/")` failure after `rename()` proving token-scoped reconciliation (`unlink(owner-<token>.json)` + `rmdir`) before surfacing `IoError` so another contender acquires while the original process remains alive (`C10`); delayed double-reclaim race proving `unlink(owner-<stale_token>.json)` cannot touch a fresh successor; holder suspended past TTL proving stale release cannot remove successor’s lock; waiter paused with `locks/.tmp-<token>/` untouched online and swept strictly under `quiescent=True` (`D5`); `owner.boot_id != local_boot_id` with matching `host` instant-reclaiming ONLY on `local_locks == true` while falling back to `fs_now_ms` TTL expiry on `local_locks == false`; shared golden vectors with nonzero-subsecond `darwin_epoch_us`, Linux `linux_jiffies` (with spaces and `)` in `comm`), `boot_id`, `pid_namespace`, `EPERM` alive, `null`/incomparable fallback to `fs_now_ms` TTL, and live cross-runtime contention before testing PID reuse. |
| **12. `CasBlobs` durability, quiescent GC, and `ProjectionManifest`** | Crash model pausing W1 after `link(H)` before `sync_dir(shard)` (and on new shard before `sync_dir(blobs/cas)`) while W2 hits `EEXIST`, verifying W2 syncs target bytes, shard, and `blobs/cas/` before pointer commit (`A6`) and retains `blobs/.tmp-<uuid>` through Step 3 commit. Verify online `CasBlobs` GC is deferred out of `f2.0` (`gc(dry_run=False, quiescent=False)` fails closed with `QuiescenceRequiredError` on BOTH `wal` and `snapshot`, `C2`, `D8`); under `gc(dry_run=False, quiescent=True)`, verify SHA-256 + `PRAGMA quick_check` of every protected snapshot (and `PRAGMA quick_check` on `wal` `data.sqlite`) BEFORE marking `fsqlite_blob_refs` (aborting with `CorruptStoreError` and zero deletions on corrupted DB or malformed/missing `fsqlite_blob_refs`, `C5`); cross-language GC with 1 live hash and 1 orphan; `blobs/cas/` vs. `blobs/cache/` separation and unified `blobs/.tmp-<uuid>` / `blobs/.trash/` paths. `ProjectionManifest` mid-read replacement stability retry loop, persistent `racy` flag (`racy = 1` when indexed within `<= 1 s` of `mtime_ns`, delayed scan after `> 1 s` unconditionally re-hashing `racy == 1` rows and clearing `racy = 0` only after re-hashing once strictly `> 1 s` has elapsed, `C16`), POSIX relative paths, and no-follow symlinks. |
| **13. Cross-language round-trips** | Matrix of `init -> write -> read -> validate -> compact/gc -> seal` across Python, TypeScript, and Rust on shared `wal`, `snapshot`, `DirLock`, `CasBlobs`, and `ProjectionManifest` stores verifying identical SQLite rows, manifests, exit codes, and normalized CLI `--json` outputs. |

## References

- [System Architecture](architecture.md)
- [Core Principles, Goals, and Guidelines](design-principles.md)
- [Polyglot Engineering Guidelines](polyglot-guidelines.md)
- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
